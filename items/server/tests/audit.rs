//! The audit log: one record per control-plane change that succeeded,
//! written in the change's transaction.

mod common;

use axum::http::{Method, StatusCode};
use common::TestApp;
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

/// A signed-in operator holding `capabilities`; returns their subject and
/// access token.
async fn operator(app: &TestApp, email: &str, capabilities: &[&str]) -> (String, String) {
    let subject = app.human(email, PASSWORD).await;
    let role = format!("ops-{}", uuid::Uuid::now_v7().simple());
    let policies: Vec<_> = capabilities
        .iter()
        .map(|c| json!({"action": c, "effect": "allow"}))
        .collect();
    app.control(
        Method::PUT,
        &format!("/v1/tenants/root/roles/{role}"),
        Some(json!({"policies": policies})),
    )
    .await;
    app.control(
        Method::POST,
        &format!("/v1/subjects/{subject}/global-assignments"),
        Some(json!({"role": role})),
    )
    .await;
    let token = app.login(email, PASSWORD).await.body["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    (subject, token)
}

async fn as_operator(
    app: &TestApp,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> common::Reply {
    let auth = format!("Bearer {token}");
    app.send(method, uri, &[("authorization", &auth)], body)
        .await
}

async fn records(app: &TestApp, query: &str) -> Vec<Value> {
    let reply = app
        .control(Method::GET, &format!("/v1/audit?{query}"), None)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    reply.body["records"].as_array().unwrap().clone()
}

// r[verify audit.record]
// r[verify audit.fields]
// r[verify audit.read]
#[tokio::test(flavor = "multi_thread")]
async fn every_change_is_recorded_with_who_made_it() {
    let app = TestApp::new().await;
    let (operator_id, token) = operator(&app, "ops@example.com", &["konklav:control:all"]).await;
    let session = app.verify(&token).await.sid.to_string();

    let tenant = uuid::Uuid::now_v7().to_string();
    let created = as_operator(
        &app,
        &token,
        Method::PUT,
        &format!("/v1/tenants/{tenant}"),
        Some(json!({})),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    // Reads and failures write nothing.
    as_operator(
        &app,
        &token,
        Method::GET,
        &format!("/v1/tenants/{tenant}"),
        None,
    )
    .await;
    let failed = as_operator(
        &app,
        &token,
        Method::PUT,
        &format!("/v1/tenants/{tenant}/state"),
        Some(json!({"state": "nonsense"})),
    )
    .await;
    assert!(!failed.status.is_success());

    let about = records(&app, &format!("target={tenant}")).await;
    assert_eq!(about.len(), 1, "{about:?}");
    let record = &about[0];
    assert_eq!(record["actor"], operator_id.as_str());
    assert_eq!(record["session"], session.as_str());
    assert_eq!(record["operation"], "PUT /v1/tenants/{id}");
    assert_eq!(record["path"], format!("/v1/tenants/{tenant}"));
    assert_eq!(record["targets"], json!({"id": tenant}));
    assert_eq!(record["status"], 201);
    assert_eq!(record["created"], tenant.as_str());
    assert_eq!(record["batch"], Value::Null);
    assert!(!record.to_string().contains(PASSWORD));

    // What a request creates is named, as a target too.
    let invite = as_operator(&app, &token, Method::POST, "/v1/invites", Some(json!({}))).await;
    let invite_id = invite.body["invite_id"].as_str().unwrap().to_owned();
    let found = records(&app, &format!("target={invite_id}")).await;
    assert_eq!(found[0]["created"], invite_id.as_str());
    assert_eq!(found[0]["operation"], "POST /v1/invites");
    assert!(
        !found[0]
            .to_string()
            .contains(invite.body["token"].as_str().unwrap()),
        "no answer body"
    );

    // The bootstrap token is no one's.
    let suspended = app
        .control(
            Method::PUT,
            &format!("/v1/tenants/{tenant}/state"),
            Some(json!({"state": "suspended"})),
        )
        .await;
    assert!(suspended.status.is_success(), "{:?}", suspended.body);
    let mine = records(&app, &format!("actor={operator_id}")).await;
    assert_eq!(mine.len(), 2, "{mine:?}");
    let states = records(&app, "operation=PUT%20%2Fv1%2Ftenants%2F%7Bid%7D%2Fstate").await;
    assert_eq!(states.len(), 1, "the refused change isn't there");
    assert_eq!(
        states[0]["created"],
        Value::Null,
        "a change creates nothing"
    );
    assert_eq!(states[0]["actor"], Value::Null);
    assert_eq!(states[0]["session"], Value::Null);

    // Newest first, a page at a time.
    let page = app.control(Method::GET, "/v1/audit?limit=1", None).await;
    assert_eq!(
        page.body["records"][0]["operation"],
        "PUT /v1/tenants/{id}/state"
    );
    let next = page.body["next"].as_str().unwrap();
    let older = app
        .control(
            Method::GET,
            &format!("/v1/audit?limit=1&before={next}"),
            None,
        )
        .await;
    assert_eq!(older.body["records"][0]["created"], invite_id.as_str());
    let future = records(&app, "since=2999-01-01T00:00:00Z").await;
    assert_eq!(future, Vec::<Value>::new());
}

// r[verify audit.record]
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_records_each_operation_or_none() {
    let app = TestApp::new().await;
    let (first, second) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    let batch = |operations: Value| {
        let app = &app;
        async move {
            app.control(
                Method::POST,
                "/v1/batch",
                Some(json!({"operations": operations})),
            )
            .await
        }
    };
    let applied = batch(json!([
        {"method": "PUT", "path": format!("/tenants/{first}"), "body": {}},
        {"method": "PUT", "path": format!("/tenants/{second}"), "body": {"parent": first.to_string()}},
    ]))
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);
    let a = records(&app, &format!("target={first}")).await;
    let b = records(&app, &format!("target={second}")).await;
    assert_eq!((a.len(), b.len()), (1, 1));
    assert_eq!(a[0]["path"], format!("/v1/tenants/{first}"));
    assert_eq!(a[0]["operation"], "PUT /v1/tenants/{id}");
    assert!(a[0]["batch"].is_string());
    assert_eq!(a[0]["batch"], b[0]["batch"]);

    // A batch that fails commits neither its changes nor their records.
    let third = uuid::Uuid::now_v7();
    let failed = batch(json!([
        {"method": "PUT", "path": format!("/tenants/{third}"), "body": {}},
        {"method": "PUT", "path": "/tenants/not-an-id", "body": {}},
    ]))
    .await;
    assert!(!failed.status.is_success());
    assert_eq!(
        records(&app, &format!("target={third}")).await,
        Vec::<Value>::new()
    );
}

// r[verify audit.read]
#[tokio::test(flavor = "multi_thread")]
async fn reading_the_log_needs_its_capability() {
    let app = TestApp::new().await;
    let (_, people) = operator(&app, "people@example.com", &["konklav:subjects:manage"]).await;
    let (_, auditor) = operator(&app, "auditor@example.com", &["konklav:audit:read"]).await;
    let refused = as_operator(&app, &people, Method::GET, "/v1/audit", None).await;
    assert_eq!(refused.code(), "FORBIDDEN");
    let read = as_operator(&app, &auditor, Method::GET, "/v1/audit", None).await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
}

// r[verify audit.erasure]
#[tokio::test(flavor = "multi_thread")]
async fn erasure_keeps_the_records_that_name_a_subject() {
    let app = TestApp::new().await;
    let ada = app.human("ada@example.com", PASSWORD).await;
    let erased = app
        .control(Method::POST, &format!("/v1/subjects/{ada}/erase"), None)
        .await;
    assert!(erased.status.is_success(), "{:?}", erased.body);
    let about = records(&app, &format!("target={ada}")).await;
    let operations: Vec<_> = about.iter().map(|r| r["operation"].clone()).collect();
    assert!(
        operations.contains(&json!("POST /v1/subjects/{id}/erase")),
        "{operations:?}"
    );
    assert!(
        operations.contains(&json!("PUT /v1/subjects/{id}")),
        "{operations:?}"
    );
    assert!(
        !about
            .iter()
            .any(|r| r.to_string().contains("ada@example.com"))
    );
}

// r[verify audit.event]
#[tokio::test(flavor = "multi_thread")]
async fn records_go_on_the_feed_when_configured() {
    #[derive(diesel::QueryableByName)]
    struct Payload {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        payload: Value,
    }
    let app = TestApp::with_auth(|auth| auth.audit_events = true).await;
    let tenant = uuid::Uuid::now_v7().to_string();
    app.control(
        Method::PUT,
        &format!("/v1/tenants/{tenant}"),
        Some(json!({})),
    )
    .await;
    let mut conn = app.db.pool().get().await.unwrap();
    let events: Vec<Payload> =
        diesel::sql_query("select payload from event where kind = 'audit.recorded'")
            .load(&mut conn)
            .await
            .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload["targets"], json!({"id": tenant}));
    assert_eq!(events[0].payload["operation"], "PUT /v1/tenants/{id}");

    let quiet = TestApp::new().await;
    quiet
        .control(
            Method::PUT,
            &format!("/v1/tenants/{tenant}"),
            Some(json!({})),
        )
        .await;
    let mut conn = quiet.db.pool().get().await.unwrap();
    let none: Vec<Payload> =
        diesel::sql_query("select payload from event where kind = 'audit.recorded'")
            .load(&mut conn)
            .await
            .unwrap();
    assert_eq!(none.len(), 0);
}
