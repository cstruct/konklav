//! Link-only invites, which whoever holds the link redeems, and the preview
//! that shows anyone holding a token what an invite is for. Emailed invites'
//! own tests are in `flows.rs`; the ones here check they are unchanged where
//! link-only invites differ.

#![allow(clippy::too_many_lines)]

mod common;

use axum::http::{Method, StatusCode};
use common::{Reply, TestApp};
use diesel_async::RunQueryDsl;
use konklav_authn::TotpSecret;
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    count: i64,
}

/// A service principal allowed to read the change feed's delivery requests
/// and invite events, like a relying system's worker.
async fn worker(app: &TestApp) -> String {
    let token = app.service_token().await;
    let claims = app.verify(&token).await;
    for role in ["konklav.delivery", "konklav.admin"] {
        let assigned = app
            .control(
                Method::POST,
                &format!("/v1/subjects/{}/global-assignments", claims.sub),
                Some(json!({"role": role})),
            )
            .await;
        assert_eq!(assigned.status, StatusCode::CREATED, "{:?}", assigned.body);
    }
    token
}

async fn events(app: &TestApp, worker: &str, kind: &str) -> Vec<Value> {
    let batch = app
        .with_bearer(
            Method::GET,
            &format!("/v1/events/batch?after=0&kinds={kind}&limit=1000"),
            worker,
        )
        .await;
    assert_eq!(batch.status, StatusCode::OK, "{:?}", batch.body);
    batch.body["events"].as_array().unwrap().clone()
}

async fn tenant_with_reader(app: &TestApp) -> String {
    app.control(
        Method::PUT,
        "/v1/catalog",
        Some(json!({"actions": [{"name": "record:read"}]})),
    )
    .await;
    let tenant = uuid::Uuid::now_v7().to_string();
    let created = app
        .control(
            Method::PUT,
            &format!("/v1/tenants/{tenant}"),
            Some(json!({})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    app.control(
        Method::PUT,
        &format!("/v1/tenants/{tenant}/roles/viewer"),
        Some(json!({"policies": [{"action": "record:read", "effect": "allow"}]})),
    )
    .await;
    tenant
}

async fn invite(app: &TestApp, body: Value) -> Reply {
    app.control(Method::POST, "/v1/invites", Some(body)).await
}

async fn preview(app: &TestApp, token: &str) -> Reply {
    app.post("/v1/invites/preview", json!({"token": token}))
        .await
}

async fn redeem_signed_in(app: &TestApp, access: &str, body: Value) -> Reply {
    let auth = format!("Bearer {access}");
    app.send(
        Method::POST,
        "/v1/invites/redeem",
        &[("authorization", &auth)],
        Some(body),
    )
    .await
}

fn access(reply: &Reply) -> String {
    reply.body["access_token"].as_str().unwrap().to_owned()
}

fn token(reply: &Reply) -> String {
    reply.body["token"].as_str().unwrap().to_owned()
}

// r[verify authn.invite.link-only]
// r[verify authn.invite.emailed]
// r[verify metadata.public]
// r[verify platform.idempotency.client-ids]
#[tokio::test(flavor = "multi_thread")]
async fn link_only_invites_show_their_token_once_and_deliver_nothing() {
    let app = TestApp::new().await;
    let worker = worker(&app).await;
    let tenant = tenant_with_reader(&app).await;
    let id = uuid::Uuid::now_v7();
    let body = json!({
        "id": id,
        "tenant": tenant,
        "roles": ["viewer"],
        "metadata": {"patient": "p-1"},
        "public_metadata": {"inviter": "Ada", "access": "family"},
    });
    let created = invite(&app, body.clone()).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let first = token(&created);
    assert!(first.starts_with(&format!("{id}.")), "{first}");
    assert!(
        events(&app, &worker, "delivery.requested").await.is_empty(),
        "nothing is delivered"
    );

    let read = app
        .control(Method::GET, &format!("/v1/invites/{id}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(read.body["email"], Value::Null);
    assert_eq!(read.body["state"], "pending");
    assert_eq!(
        read.body["public_metadata"],
        json!({"inviter": "Ada", "access": "family"})
    );
    assert!(!read.body.to_string().contains(&first), "never shown again");
    for query in [
        format!("tenant={tenant}"),
        "metadata=%7B%22patient%22%3A%22p-1%22%7D".to_owned(),
    ] {
        let listed = app
            .control(Method::GET, &format!("/v1/invites?{query}"), None)
            .await;
        assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
        assert_eq!(listed.body["invites"], json!([read.body]), "{query}");
    }

    // A repeat shows a new token and stops accepting the first.
    let again = invite(&app, body.clone()).await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.body);
    let second = token(&again);
    assert_ne!(first, second);
    assert_eq!(preview(&app, &first).await.code(), "INVALID_CREDENTIALS");
    assert_eq!(preview(&app, &second).await.status, StatusCode::OK);
    let mut other = body.clone();
    other["public_metadata"] = json!({"inviter": "Eve"});
    assert_eq!(invite(&app, other).await.code(), "CONFLICT");
    let mut emailed = body.clone();
    emailed["email"] = json!("ada@example.com");
    assert_eq!(
        invite(&app, emailed).await.code(),
        "CONFLICT",
        "an address is part of the content"
    );

    // Once it isn't pending, a repeat has no token to show.
    app.control(Method::POST, &format!("/v1/invites/{id}/revoke"), None)
        .await;
    let revoked = invite(&app, body).await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.body);
    assert_eq!(revoked.body.get("token"), None);

    // An emailed invite's token is delivered, never shown, not even on a
    // repeat.
    let emailed = json!({"id": uuid::Uuid::now_v7(), "email": "ada@example.com"});
    for _ in 0..2 {
        let created = invite(&app, emailed.clone()).await;
        assert!(created.status.is_success(), "{:?}", created.body);
        assert_eq!(created.body.get("token"), None);
    }
    assert_eq!(events(&app, &worker, "delivery.requested").await.len(), 1);

    // Public metadata is a small object.
    let large = json!({"public_metadata": {"inviter": "x".repeat(1100)}});
    assert_eq!(invite(&app, large).await.code(), "METADATA_TOO_LARGE");
    let list = json!({"public_metadata": ["Ada"]});
    assert_eq!(invite(&app, list).await.code(), "INVALID_REQUEST");
}

// r[verify authn.invite.bearer]
// r[verify authn.invite.redeemed-event]
// r[verify metadata.invites]
#[tokio::test(flavor = "multi_thread")]
async fn signed_in_subjects_redeem_link_only_invites_whatever_they_signed_in_with() {
    let app = TestApp::new().await;
    let worker = worker(&app).await;
    let tenant = tenant_with_reader(&app).await;
    let membership = uuid::Uuid::now_v7();
    let created = invite(
        &app,
        json!({
            "tenant": tenant,
            "roles": ["viewer"],
            "membership": membership,
            "metadata": {"patient": "p-1"},
        }),
    )
    .await;
    let link = token(&created);
    let id = created.body["invite_id"].as_str().unwrap().to_owned();

    // Someone who signed up through the relying system, with a phone.
    let subject = uuid::Uuid::now_v7().to_string();
    app.control(
        Method::PUT,
        &format!("/v1/subjects/{subject}"),
        Some(json!({"kind": "human"})),
    )
    .await;
    app.control(
        Method::POST,
        &format!("/v1/subjects/{subject}/credentials"),
        Some(json!({"kind": "phone_otp", "identifier": "+46701234567"})),
    )
    .await;
    app.post("/v1/login/phone/start", json!({"phone": "+46701234567"}))
        .await;
    let code =
        events(&app, &worker, "delivery.requested").await[0]["payload"]["material"]["code"].clone();
    let signed_in = app
        .post(
            "/v1/login/phone/complete",
            json!({"phone": "+46701234567", "code": code}),
        )
        .await;
    assert_eq!(signed_in.status, StatusCode::OK, "{:?}", signed_in.body);
    let session = access(&signed_in);

    // A signed-in redemption takes only the token.
    for extra in [
        json!({"password": PASSWORD}),
        json!({"identifier": "ada@example.com"}),
        json!({"flags": ["personal_only"]}),
        json!({"client": "browser"}),
    ] {
        let mut body = json!({"token": link});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let refused = redeem_signed_in(&app, &session, body).await;
        assert_eq!(refused.code(), "INVALID_REQUEST", "{extra}");
    }

    let redeemed = redeem_signed_in(&app, &session, json!({"token": link})).await;
    assert_eq!(redeemed.status, StatusCode::OK, "{:?}", redeemed.body);
    assert_eq!(redeemed.body["invite"], json!(id));
    assert_eq!(redeemed.body["subject"], json!(subject));
    assert_eq!(redeemed.body["tenant"], json!(tenant));
    assert_eq!(redeemed.body["membership"], json!(membership));
    assert!(redeemed.body["cursor"].is_u64(), "{:?}", redeemed.body);
    assert_eq!(redeemed.body.get("access_token"), None, "no new session");
    let again = redeem_signed_in(&app, &session, json!({"token": link})).await;
    assert_eq!(again.code(), "INVALID_CREDENTIALS");

    // The session it has moves into the tenant, with the invited role.
    let selected = app
        .send(
            Method::POST,
            "/v1/login/tenant",
            &[("authorization", &format!("Bearer {session}"))],
            Some(json!({"tenant": tenant})),
        )
        .await;
    assert_eq!(selected.status, StatusCode::OK, "{:?}", selected.body);
    let session = access(&selected);
    let entitlements = app
        .control(
            Method::GET,
            &format!("/v1/subjects/{subject}/entitlements?tenant={tenant}"),
            None,
        )
        .await;
    assert_eq!(entitlements.body["tenant"], json!(["record:read"]));

    let redeemed_events = events(&app, &worker, "invite.redeemed").await;
    assert_eq!(redeemed_events.len(), 1);
    assert_eq!(
        redeemed_events[0]["payload"],
        json!({
            "invite": id,
            "subject": subject,
            "tenant": tenant,
            "membership": membership,
            "metadata": {"patient": "p-1"},
        })
    );
    let read = app
        .control(Method::GET, &format!("/v1/invites/{id}"), None)
        .await;
    assert_eq!(read.body["state"], "redeemed");
    let revoke = app
        .control(Method::POST, &format!("/v1/invites/{id}/revoke"), None)
        .await;
    assert_eq!(
        revoke.code(),
        "CONFLICT",
        "a redeemed invite stays redeemed"
    );

    // An emailed invite isn't redeemed signed in, and nothing is used up.
    app.human("ada@example.com", PASSWORD).await;
    invite(&app, json!({"email": "ada@example.com", "tenant": tenant})).await;
    let emailed = events(&app, &worker, "delivery.requested")
        .await
        .into_iter()
        .rev()
        .find(|event| event["payload"]["purpose"] == "invite")
        .unwrap()["payload"]["material"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let refused = redeem_signed_in(&app, &session, json!({"token": emailed})).await;
    assert_eq!(refused.code(), "INVALID_REQUEST");
    let by_password = app
        .post(
            "/v1/invites/redeem",
            json!({"token": emailed, "password": PASSWORD}),
        )
        .await;
    assert_eq!(by_password.status, StatusCode::OK, "{:?}", by_password.body);

    // Nor by a partial session.
    let mfa = uuid::Uuid::now_v7().to_string();
    app.control(
        Method::PUT,
        &format!("/v1/subjects/{mfa}"),
        Some(json!({"kind": "human"})),
    )
    .await;
    app.control(
        Method::POST,
        &format!("/v1/subjects/{mfa}/credentials"),
        Some(json!({"kind": "password", "identifier": "mfa@example.com",
                    "password": PASSWORD, "mfa_factors_required": 1})),
    )
    .await;
    let partial = app.login("mfa@example.com", PASSWORD).await;
    assert_eq!(partial.status, StatusCode::OK, "{:?}", partial.body);
    let link = token(&invite(&app, json!({"tenant": tenant})).await);
    let refused = redeem_signed_in(&app, &access(&partial), json!({"token": link})).await;
    assert_eq!(refused.code(), "FORBIDDEN");
    assert_eq!(preview(&app, &link).await.body["state"], "pending");
}

// r[verify authn.invite.bearer]
// r[verify platform.error.no-enumeration]
#[tokio::test(flavor = "multi_thread")]
async fn link_only_invites_redeem_with_an_existing_accounts_password_only() {
    let app = TestApp::new().await;
    let tenant = tenant_with_reader(&app).await;
    let subject = app.human("ada@example.com", PASSWORD).await;
    let link = token(&invite(&app, json!({"tenant": tenant, "roles": ["viewer"]})).await);
    let redeem = |body: Value| {
        let app = &app;
        async move { app.post("/v1/invites/redeem", body).await }
    };

    let without = redeem(json!({"token": link, "password": PASSWORD})).await;
    assert_eq!(without.code(), "INVALID_REQUEST", "{:?}", without.body);
    let unknown = redeem(json!({
        "token": link, "identifier": "nobody@example.com", "password": PASSWORD,
    }))
    .await;
    let wrong = redeem(json!({
        "token": link, "identifier": "ada@example.com", "password": "not the password",
    }))
    .await;
    assert_eq!(unknown.code(), "INVALID_CREDENTIALS");
    assert_eq!(unknown.body, wrong.body, "says nothing about which exists");
    let mut conn = app.db.pool().get().await.unwrap();
    let credentials: Count = diesel::sql_query(
        "select count(*) as count from credential where identifier = 'nobody@example.com'",
    )
    .get_result(&mut conn)
    .await
    .unwrap();
    assert_eq!(credentials.count, 0, "no account is created for anyone");

    let redeemed = redeem(json!({
        "token": link, "identifier": "ada@example.com", "password": PASSWORD,
        "client": "native",
    }))
    .await;
    assert_eq!(redeemed.status, StatusCode::OK, "{:?}", redeemed.body);
    let claims = app.verify(&access(&redeemed)).await;
    assert_eq!(claims.sub.to_string(), subject);
    assert!(redeemed.body["refresh_token"].is_string());
    let entitlements = app
        .control(
            Method::GET,
            &format!("/v1/subjects/{subject}/entitlements?tenant={tenant}"),
            None,
        )
        .await;
    assert_eq!(entitlements.body["tenant"], json!(["record:read"]));

    // An emailed invite takes no identifier.
    let worker = worker(&app).await;
    invite(&app, json!({"email": "new@example.com"})).await;
    let emailed =
        events(&app, &worker, "delivery.requested").await[0]["payload"]["material"]["token"]
            .clone();
    let refused = redeem(json!({
        "token": emailed, "identifier": "ada@example.com", "password": PASSWORD,
    }))
    .await;
    assert_eq!(refused.code(), "INVALID_REQUEST");
}

/// The token delivered for the newest emailed invite.
async fn emailed_token(app: &TestApp, worker: &str) -> Value {
    let deliveries = events(app, worker, "delivery.requested").await;
    deliveries.last().unwrap()["payload"]["material"]["token"].clone()
}

// r[verify authn.login.rate-limit]
#[tokio::test(flavor = "multi_thread")]
async fn password_guesses_through_an_invite_count_toward_the_login_limit() {
    let app = TestApp::new().await;
    let worker = worker(&app).await;
    app.human("ada@example.com", PASSWORD).await;
    invite(&app, json!({"email": "ada@example.com"})).await;
    let link = emailed_token(&app, &worker).await;
    let guess = async |password: &str| {
        app.post(
            "/v1/invites/redeem",
            json!({"token": link, "password": password}),
        )
        .await
    };
    // As many failures as a login identifier is allowed in ten minutes.
    for n in 0..30 {
        let wrong = guess(&format!("wrong password {n}")).await;
        assert_eq!(wrong.code(), "INVALID_CREDENTIALS", "{:?}", wrong.body);
    }
    assert_eq!(guess(PASSWORD).await.code(), "RATE_LIMITED");
    let login = app.login("ada@example.com", PASSWORD).await;
    assert_eq!(login.code(), "RATE_LIMITED", "{:?}", login.body);
}

/// How many rows `table` has.
async fn rows(app: &TestApp, table: &str) -> i64 {
    let mut conn = app.db.pool().get().await.unwrap();
    let counted: Count = diesel::sql_query(format!("select count(*) as count from {table}"))
        .get_result(&mut conn)
        .await
        .unwrap();
    counted.count
}

// r[verify authn.invite.active-subject]
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_subject_redeems_nothing() {
    let app = TestApp::new().await;
    let worker = worker(&app).await;
    let tenant = tenant_with_reader(&app).await;
    let subject = app.human("ada@example.com", PASSWORD).await;
    let invited = json!({"email": "ada@example.com", "tenant": tenant, "roles": ["viewer"]});
    invite(&app, invited).await;
    let link = emailed_token(&app, &worker).await;
    let state = async |state: &str| {
        let path = format!("/v1/subjects/{subject}/{state}");
        let changed = app.control(Method::POST, &path, None).await;
        assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    };
    state("disable").await;

    let redeem = json!({"token": link, "password": PASSWORD});
    let refused = app.post("/v1/invites/redeem", redeem.clone()).await;
    assert_eq!(refused.code(), "INVALID_CREDENTIALS", "{:?}", refused.body);
    assert_eq!(rows(&app, "membership").await, 0, "no membership");
    let redemptions = events(&app, &worker, "invite.redeemed").await;
    assert_eq!(redemptions, Vec::<Value>::new());
    let pending = preview(&app, link.as_str().unwrap()).await;
    assert_eq!(pending.body["state"], "pending", "{:?}", pending.body);

    // The invite is still there once the subject is active again.
    state("enable").await;
    let redeemed = app.post("/v1/invites/redeem", redeem).await;
    assert_eq!(redeemed.status, StatusCode::OK, "{:?}", redeemed.body);
    assert_eq!(rows(&app, "membership").await, 1);
}

// r[verify authn.invite.mfa-first]
#[tokio::test(flavor = "multi_thread")]
async fn a_password_that_needs_mfa_redeems_nothing_before_mfa() {
    let app = TestApp::new().await;
    let worker = worker(&app).await;
    let tenant = tenant_with_reader(&app).await;
    app.human("ada@example.com", PASSWORD).await;
    let require_mfa = async |factors: i16| {
        let mut conn = app.db.pool().get().await.unwrap();
        let update = format!("update credential set mfa_factors_required = {factors}");
        diesel::sql_query(update).execute(&mut conn).await.unwrap();
    };
    require_mfa(1).await;
    let link = token(&invite(&app, json!({"tenant": tenant, "roles": ["viewer"]})).await);

    let redeem = json!({"token": link, "identifier": "ada@example.com", "password": PASSWORD});
    let partial = app.post("/v1/invites/redeem", redeem).await;
    assert_eq!(partial.status, StatusCode::OK, "{:?}", partial.body);
    assert_eq!(partial.body["token_kind"], "partial");
    assert_eq!(rows(&app, "membership").await, 0, "no membership");
    let redemptions = events(&app, &worker, "invite.redeemed").await;
    assert_eq!(redemptions, Vec::<Value>::new());
    assert_eq!(preview(&app, &link).await.body["state"], "pending");
    let early = redeem_signed_in(&app, &access(&partial), json!({"token": link})).await;
    assert_eq!(early.code(), "FORBIDDEN", "{:?}", early.body);
    assert_eq!(
        rows(&app, "membership").await,
        0,
        "nor with the partial session"
    );

    // A full session redeems it, signed in.
    require_mfa(0).await;
    let full = access(&app.login("ada@example.com", PASSWORD).await);
    let redeemed = redeem_signed_in(&app, &full, json!({"token": link})).await;
    assert_eq!(redeemed.status, StatusCode::OK, "{:?}", redeemed.body);
    assert_eq!(rows(&app, "membership").await, 1);
}

// r[verify authn.invite.preview]
// r[verify authn.invite.revoke]
// r[verify metadata.public]
// r[verify metadata.control-plane-only]
#[tokio::test(flavor = "multi_thread")]
async fn previews_show_public_metadata_and_tell_revoked_from_nothing() {
    let app = TestApp::new().await;
    let worker = worker(&app).await;
    let tenant = tenant_with_reader(&app).await;
    let created = invite(
        &app,
        json!({
            "tenant": tenant,
            "roles": ["viewer"],
            "metadata": {"secret_note": "operator only"},
            "public_metadata": {"inviter": "Ada", "access": "family"},
        }),
    )
    .await;
    let link = token(&created);
    let shown = preview(&app, &link).await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.body);
    assert_eq!(
        shown.body,
        json!({
            "state": "pending",
            "expires_at": created.body["expires_at"],
            "link_only": true,
            "sign_up": false,
            "public_metadata": {"inviter": "Ada", "access": "family"},
        }),
        "nothing else: no tenant, roles or metadata"
    );
    assert_eq!(
        preview(&app, &link).await.body,
        shown.body,
        "changes nothing"
    );

    // An emailed invite's preview doesn't show the address.
    invite(&app, json!({"email": "new@example.com"})).await;
    let emailed =
        events(&app, &worker, "delivery.requested").await[0]["payload"]["material"]["token"]
            .as_str()
            .unwrap()
            .to_owned();
    let shown = preview(&app, &emailed).await;
    assert_eq!(shown.body["link_only"], false);
    assert_eq!(shown.body["public_metadata"], json!({}));
    assert!(!shown.body.to_string().contains("new@example.com"));

    // Redeemed: still shown, as redeemed.
    app.post(
        "/v1/invites/redeem",
        json!({"token": emailed, "password": PASSWORD}),
    )
    .await;
    assert_eq!(preview(&app, &emailed).await.body["state"], "redeemed");

    // Revoked, expired, unknown or malformed: all alike, as redeeming
    // them is.
    let revoked = token(&invite(&app, json!({"public_metadata": {"inviter": "Ada"}})).await);
    let id = revoked.split_once('.').unwrap().0.to_owned();
    app.control(Method::POST, &format!("/v1/invites/{id}/revoke"), None)
        .await;
    let expired = token(&invite(&app, json!({})).await);
    let mut conn = app.db.pool().get().await.unwrap();
    diesel::sql_query(format!(
        "update challenge set expires_at = now() - interval '1 minute' where id = '{}'",
        expired.split_once('.').unwrap().0
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    let unknown = preview(&app, &format!("{}.not-a-secret", uuid::Uuid::now_v7())).await;
    assert_eq!(unknown.code(), "INVALID_CREDENTIALS");
    for other in [
        revoked.clone(),
        expired,
        format!("{id}.wrong-secret"),
        "malformed".to_owned(),
    ] {
        assert_eq!(preview(&app, &other).await.body, unknown.body, "{other}");
    }
    let redeemed = app
        .post(
            "/v1/invites/redeem",
            json!({"token": revoked, "password": PASSWORD}),
        )
        .await;
    assert_eq!(
        redeemed.body, unknown.body,
        "previews fail as redeeming does"
    );
}

// r[verify authn.invite.token-limits]
#[tokio::test(flavor = "multi_thread")]
async fn one_address_cannot_try_many_invite_tokens() {
    let app = TestApp::new().await;
    let link = token(&invite(&app, json!({"public_metadata": {"inviter": "Ada"}})).await);
    let check = |peer: &str, uri: &'static str, token: String| {
        let peer = peer.parse().unwrap();
        let app = &app;
        async move {
            app.send_from(
                Some(peer),
                Method::POST,
                uri,
                &[],
                Some(json!({"token": token, "password": PASSWORD})),
            )
            .await
        }
    };
    for n in 0..100 {
        let uri = if n % 2 == 0 {
            "/v1/invites/preview"
        } else {
            "/v1/invites/redeem"
        };
        let guess = format!("{}.guess-{n}", uuid::Uuid::now_v7());
        assert_eq!(
            check("203.0.113.9:1000", uri, guess).await.code(),
            "INVALID_CREDENTIALS"
        );
    }
    let limited = check("203.0.113.9:1001", "/v1/invites/preview", link.clone()).await;
    assert_eq!(limited.code(), "RATE_LIMITED", "even with a real token");
    assert!(limited.headers.contains_key("retry-after"));
    let elsewhere = check("198.51.100.1:1000", "/v1/invites/preview", link).await;
    assert_eq!(
        elsewhere.status,
        StatusCode::OK,
        "other addresses are unaffected, and the invite isn't locked out"
    );
}

fn base32_decode(input: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buffer, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in input.bytes() {
        buffer =
            (buffer << 5) | u32::try_from(ALPHABET.iter().position(|a| *a == c).unwrap()).unwrap();
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
        }
    }
    out
}

fn totp_code(secret: &str, offset_steps: i64) -> String {
    let step = chrono::Utc::now().timestamp() / 30 + offset_steps;
    TotpSecret::from_bytes(base32_decode(secret)).code_at_step(step)
}

async fn with_bearer(app: &TestApp, method: Method, uri: &str, bearer: &str, body: Value) -> Reply {
    let auth = format!("Bearer {bearer}");
    app.send(method, uri, &[("authorization", &auth)], Some(body))
        .await
}

/// The subject's only credential, as the control plane shows it.
async fn credential_of(app: &TestApp, subject: &str) -> Value {
    let detail = app
        .control(Method::GET, &format!("/v1/subjects/{subject}"), None)
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{:?}", detail.body);
    detail.body["credentials"][0].clone()
}

// r[verify authn.invite.sign-up-mfa]
// r[verify authn.mfa.setup]
// r[verify authn.mfa.partial-factors]
#[tokio::test(flavor = "multi_thread")]
async fn sign_up_invites_that_require_mfa_have_the_newcomer_set_up_totp_first() {
    let app = TestApp::new().await;
    let tenant = tenant_with_reader(&app).await;
    let created = invite(
        &app,
        json!({"tenant": tenant, "roles": ["viewer"], "sign_up": true, "mfa_factors_required": 1}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let link = token(&created);
    let id = created.body["invite_id"].as_str().unwrap();
    let shown = app
        .control(Method::GET, &format!("/v1/invites/{id}"), None)
        .await;
    assert_eq!(shown.body["mfa_factors_required"], 1);

    // Signing up redeems the invite for the new subject, but starts only a
    // partial session.
    let signed_up = app
        .post(
            "/v1/invites/redeem",
            json!({"token": link, "identifier": "new@example.com", "password": PASSWORD,
                   "sign_up": true}),
        )
        .await;
    assert_eq!(signed_up.status, StatusCode::OK, "{:?}", signed_up.body);
    assert_eq!(signed_up.body["token_kind"], "partial");
    assert!(signed_up.body.get("refresh_token").is_none());
    assert_eq!(rows(&app, "membership").await, 1);
    let partial = access(&signed_up);
    let subject = app.verify(&partial).await.sub.to_string();
    let credential = credential_of(&app, &subject).await;
    assert_eq!(credential["mfa_factors_required"], 1);
    assert_eq!(credential["mfa_setup_pending"], true);

    // The partial session sets up TOTP, and nothing else.
    let factors = with_bearer(&app, Method::GET, "/v1/mfa", &partial, json!({})).await;
    assert_eq!(factors.body, json!([]));
    let email = with_bearer(
        &app,
        Method::POST,
        "/v1/mfa/email",
        &partial,
        json!({"email": "elsewhere@example.com"}),
    )
    .await;
    assert_eq!(email.code(), "FORBIDDEN", "{:?}", email.body);
    let enrolled = with_bearer(&app, Method::POST, "/v1/mfa/totp", &partial, json!({})).await;
    assert_eq!(enrolled.status, StatusCode::OK, "{:?}", enrolled.body);
    let factor = enrolled.body["factor_id"].as_str().unwrap().to_owned();
    let secret = enrolled.body["secret"].as_str().unwrap().to_owned();
    let activate = with_bearer(
        &app,
        Method::POST,
        &format!("/v1/mfa/{factor}/activate"),
        &partial,
        json!({"code": totp_code(&secret, 0)}),
    )
    .await;
    assert_eq!(activate.code(), "FORBIDDEN", "{:?}", activate.body);
    let remove = with_bearer(
        &app,
        Method::DELETE,
        &format!("/v1/mfa/{factor}"),
        &partial,
        json!({}),
    )
    .await;
    assert_eq!(remove.code(), "FORBIDDEN", "{:?}", remove.body);
    let other = token(&invite(&app, json!({})).await);
    let redeem = redeem_signed_in(&app, &partial, json!({"token": other})).await;
    assert_eq!(redeem.code(), "FORBIDDEN", "{:?}", redeem.body);

    // A wrong code doesn't complete MFA; the new factor's code does, and
    // activates it.
    let wrong = with_bearer(
        &app,
        Method::POST,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": factor, "code": "000000"}),
    )
    .await;
    assert_eq!(wrong.code(), "INVALID_CREDENTIALS", "{:?}", wrong.body);
    let done = with_bearer(
        &app,
        Method::POST,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": factor, "code": totp_code(&secret, 0)}),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.body);
    assert_eq!(done.body["token_kind"], "identity");
    assert!(done.body["refresh_token"].is_string());
    let credential = credential_of(&app, &subject).await;
    assert_eq!(credential["mfa_setup_pending"], false);
    let full = access(&done);
    let factors = with_bearer(&app, Method::GET, "/v1/mfa", &full, json!({})).await;
    assert_eq!(factors.body[0]["active"], true, "{:?}", factors.body);

    // Once set up, the password alone adds no factors: the next sign-in
    // proves the one there is.
    let again = app.login("new@example.com", PASSWORD).await;
    assert_eq!(again.body["token_kind"], "partial");
    let partial = access(&again);
    let refused = with_bearer(&app, Method::POST, "/v1/mfa/totp", &partial, json!({})).await;
    assert_eq!(refused.code(), "FORBIDDEN", "{:?}", refused.body);
    let done = with_bearer(
        &app,
        Method::POST,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": factor, "code": totp_code(&secret, 1)}),
    )
    .await;
    assert_eq!(done.body["token_kind"], "identity", "{:?}", done.body);
}

// r[verify authn.invite.sign-up-mfa]
#[tokio::test(flavor = "multi_thread")]
async fn only_sign_up_invites_require_mfa() {
    let app = TestApp::new().await;
    for body in [
        json!({"mfa_factors_required": 1}),
        json!({"sign_up": true, "mfa_factors_required": -1}),
    ] {
        let refused = invite(&app, body.clone()).await;
        assert_eq!(
            refused.code(),
            "INVALID_REQUEST",
            "{body}: {:?}",
            refused.body
        );
    }
    // Without it, a newcomer's account requires none, as before.
    let link = token(&invite(&app, json!({"sign_up": true})).await);
    let signed_up = app
        .post(
            "/v1/invites/redeem",
            json!({"token": link, "identifier": "new@example.com", "password": PASSWORD,
                   "sign_up": true}),
        )
        .await;
    assert_eq!(
        signed_up.body["token_kind"], "identity",
        "{:?}",
        signed_up.body
    );
}

// r[verify authn.mfa.setup]
// r[verify authn.mfa.setup.control]
// r[verify credential.mfa-requirement]
#[tokio::test(flavor = "multi_thread")]
async fn operators_require_mfa_of_existing_passwords_set_up_at_the_next_sign_in() {
    let app = TestApp::new().await;
    let subject = app.human("ada@example.com", PASSWORD).await;
    let credential = credential_of(&app, &subject).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let set = async |body: Value| {
        app.control(
            Method::PUT,
            &format!("/v1/credentials/{credential}/mfa-requirement"),
            Some(body),
        )
        .await
    };
    for body in [
        json!({"mfa_factors_required": -1}),
        json!({"mfa_factors_required": 0, "mfa_setup_pending": true}),
    ] {
        let refused = set(body.clone()).await;
        assert_eq!(
            refused.code(),
            "INVALID_REQUEST",
            "{body}: {:?}",
            refused.body
        );
    }
    let session = access(&app.login("ada@example.com", PASSWORD).await);

    // Required without setup: the password alone can't add a factor.
    let required = set(json!({"mfa_factors_required": 1})).await;
    assert_eq!(required.status, StatusCode::OK, "{:?}", required.body);
    assert_eq!(required.body["mfa_factors_required"], 1);
    assert_eq!(required.body["mfa_setup_pending"], false);
    let partial = access(&app.login("ada@example.com", PASSWORD).await);
    let refused = with_bearer(&app, Method::POST, "/v1/mfa/totp", &partial, json!({})).await;
    assert_eq!(refused.code(), "FORBIDDEN", "{:?}", refused.body);
    // Nor complete MFA with an inactive factor enrolled before.
    let old = with_bearer(&app, Method::POST, "/v1/mfa/totp", &session, json!({})).await;
    assert_eq!(old.status, StatusCode::OK, "{:?}", old.body);
    let inactive = with_bearer(
        &app,
        Method::POST,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": old.body["factor_id"],
               "code": totp_code(old.body["secret"].as_str().unwrap(), 0)}),
    )
    .await;
    assert_eq!(
        inactive.code(),
        "INVALID_CREDENTIALS",
        "{:?}",
        inactive.body
    );
    // The session from before is kept.
    let kept = with_bearer(&app, Method::GET, "/v1/mfa", &session, json!({})).await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.body);

    // Awaiting setup: the next sign-in sets up a factor.
    let pending = set(json!({"mfa_factors_required": 1, "mfa_setup_pending": true})).await;
    assert_eq!(pending.body["mfa_setup_pending"], true);
    let partial = access(&app.login("ada@example.com", PASSWORD).await);
    let enrolled = with_bearer(&app, Method::POST, "/v1/mfa/totp", &partial, json!({})).await;
    assert_eq!(enrolled.status, StatusCode::OK, "{:?}", enrolled.body);
    let done = with_bearer(
        &app,
        Method::POST,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": enrolled.body["factor_id"],
               "code": totp_code(enrolled.body["secret"].as_str().unwrap(), 0)}),
    )
    .await;
    assert_eq!(done.body["token_kind"], "identity", "{:?}", done.body);
    assert_eq!(
        credential_of(&app, &subject).await["mfa_setup_pending"],
        false
    );
}

// r[verify authn.mfa.setup.control]
#[tokio::test(flavor = "multi_thread")]
async fn only_control_all_sets_an_operators_mfa_requirement() {
    let app = TestApp::new().await;
    let admin = app.human("admin@example.com", PASSWORD).await;
    app.control(
        Method::POST,
        &format!("/v1/subjects/{admin}/global-assignments"),
        Some(json!({"role": "konklav.admin"})),
    )
    .await;
    let admin_credential = credential_of(&app, &admin).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let people = operator(&app, "people@example.com", &["konklav:subjects:manage"]).await;
    let refused = with_bearer(
        &app,
        Method::PUT,
        &format!("/v1/credentials/{admin_credential}/mfa-requirement"),
        &people,
        json!({"mfa_factors_required": 0}),
    )
    .await;
    assert_eq!(refused.code(), "FORBIDDEN", "{:?}", refused.body);
}

/// A human operator holding `capabilities` through a global role, and their
/// access token.
async fn operator(app: &TestApp, email: &str, capabilities: &[&str]) -> String {
    let subject = app.human(email, PASSWORD).await;
    let role = format!("ops-{}", uuid::Uuid::now_v7().simple());
    let policies: Vec<_> = capabilities
        .iter()
        .map(|c| json!({"action": c, "effect": "allow"}))
        .collect();
    let put = app
        .control(
            Method::PUT,
            &format!("/v1/tenants/root/roles/{role}"),
            Some(json!({"policies": policies})),
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{:?}", put.body);
    app.control(
        Method::POST,
        &format!("/v1/subjects/{subject}/global-assignments"),
        Some(json!({"role": role})),
    )
    .await;
    access(&app.login(email, PASSWORD).await)
}

async fn global_roles_of(app: &TestApp, subject: &str) -> Vec<String> {
    let assigned = app
        .control(
            Method::GET,
            &format!("/v1/subjects/{subject}/global-assignments"),
            None,
        )
        .await;
    assert_eq!(assigned.status, StatusCode::OK, "{:?}", assigned.body);
    let roles = app
        .control(Method::GET, "/v1/tenants/root/roles", None)
        .await;
    let roles = roles.body.as_array().unwrap();
    let key = |id: &Value| {
        let role = roles.iter().find(|role| role["id"] == *id).unwrap();
        role["key"].as_str().unwrap().to_owned()
    };
    let mut keys: Vec<String> = assigned
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|a| key(&a["role_id"]))
        .collect();
    keys.sort();
    keys
}

// r[verify authn.invite.global-roles]
// r[verify authn.invite.preview]
#[tokio::test(flavor = "multi_thread")]
async fn invites_give_global_roles_without_a_tenant() {
    let app = TestApp::new().await;
    for role in ["grafana-viewer", "k8s-dev-read"] {
        let put = app
            .control(
                Method::PUT,
                &format!("/v1/tenants/root/roles/{role}"),
                Some(json!({})),
            )
            .await;
        assert_eq!(put.status, StatusCode::OK, "{:?}", put.body);
    }
    let unknown = invite(&app, json!({"global_roles": ["nobody"]})).await;
    assert_eq!(unknown.code(), "NOT_FOUND", "{:?}", unknown.body);

    let created = invite(
        &app,
        json!({"sign_up": true, "global_roles": ["grafana-viewer", "k8s-dev-read"]}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let link = token(&created);
    let id = created.body["invite_id"].as_str().unwrap();
    let shown = app
        .control(Method::GET, &format!("/v1/invites/{id}"), None)
        .await;
    assert_eq!(
        shown.body["global_roles"],
        json!(["grafana-viewer", "k8s-dev-read"])
    );
    assert_eq!(shown.body["tenant"], Value::Null);
    let previewed = preview(&app, &link).await;
    assert!(
        previewed.body.get("global_roles").is_none(),
        "{:?}",
        previewed.body
    );

    let signed_up = app
        .post(
            "/v1/invites/redeem",
            json!({"token": link, "identifier": "new@example.com", "password": PASSWORD,
                   "sign_up": true}),
        )
        .await;
    assert_eq!(signed_up.status, StatusCode::OK, "{:?}", signed_up.body);
    let newcomer = app.verify(&access(&signed_up)).await.sub.to_string();
    assert_eq!(
        global_roles_of(&app, &newcomer).await,
        ["grafana-viewer", "k8s-dev-read"]
    );
    assert_eq!(
        rows(&app, "membership").await,
        0,
        "no tenant, no membership"
    );

    // A signed-in subject redeeming a link gets them too.
    let ada = app.human("ada@example.com", PASSWORD).await;
    let link = token(&invite(&app, json!({"global_roles": ["grafana-viewer"]})).await);
    let session = access(&app.login("ada@example.com", PASSWORD).await);
    let redeemed = redeem_signed_in(&app, &session, json!({"token": link})).await;
    assert_eq!(redeemed.status, StatusCode::OK, "{:?}", redeemed.body);
    assert_eq!(global_roles_of(&app, &ada).await, ["grafana-viewer"]);
}

// r[verify authn.invite.global-roles]
// r[verify authz.control-plane.escalation]
#[tokio::test(flavor = "multi_thread")]
async fn only_control_all_invites_into_global_roles_that_name_konklav_actions() {
    let app = TestApp::new().await;
    let put = app
        .control(
            Method::PUT,
            "/v1/tenants/root/roles/viewer",
            Some(json!({})),
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{:?}", put.body);
    let inviter = operator(&app, "inviter@example.com", &["konklav:invites:manage"]).await;
    let make = async |roles: Value| {
        with_bearer(
            &app,
            Method::POST,
            "/v1/invites",
            &inviter,
            json!({"global_roles": roles}),
        )
        .await
    };
    let plain = make(json!(["viewer"])).await;
    assert_eq!(plain.status, StatusCode::CREATED, "{:?}", plain.body);
    let escalating = make(json!(["konklav.admin"])).await;
    assert_eq!(escalating.code(), "FORBIDDEN", "{:?}", escalating.body);
    // With konklav:control:all (here, the bootstrap token) it may.
    let admin = invite(&app, json!({"global_roles": ["konklav.admin"]})).await;
    assert_eq!(admin.status, StatusCode::CREATED, "{:?}", admin.body);
}

// r[verify authn.invite.list-filters]
#[tokio::test(flavor = "multi_thread")]
async fn invites_are_listed_by_state_and_address() {
    let app = TestApp::new().await;
    let emailed = invite(&app, json!({"email": "Ada@Example.com"})).await;
    assert!(emailed.status.is_success(), "{:?}", emailed.body);
    let emailed = emailed.body["invite_id"].as_str().unwrap().to_owned();
    let link = invite(&app, json!({})).await;
    let link = link.body["invite_id"].as_str().unwrap().to_owned();
    app.control(Method::POST, &format!("/v1/invites/{link}/revoke"), None)
        .await;
    let ids = |query: &'static str| {
        let app = &app;
        async move {
            let reply = app
                .control(Method::GET, &format!("/v1/invites?{query}"), None)
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
            reply.body["invites"]
                .as_array()
                .unwrap()
                .iter()
                .map(|invite| invite["id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        }
    };
    let none: [String; 0] = [];
    assert_eq!(ids("state=pending").await, std::slice::from_ref(&emailed));
    assert_eq!(ids("state=revoked").await, std::slice::from_ref(&link));
    assert_eq!(ids("state=redeemed").await, none);
    assert_eq!(ids("state=expired").await, none);
    assert_eq!(
        ids("email=ada%40example.com").await,
        std::slice::from_ref(&emailed)
    );
    assert_eq!(
        ids("email=ADA%40EXAMPLE.COM&state=pending").await,
        [emailed]
    );
    assert_eq!(ids("email=ada%40example.com&state=revoked").await, none);
    assert_eq!(ids("email=bob%40example.com").await, none);
}
