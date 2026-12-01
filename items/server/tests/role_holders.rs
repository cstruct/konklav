//! Listing the holders of a role on the relying surface, for a service
//! principal holding the tenant capability `konklav:tenant:holders`.

#![allow(clippy::too_many_lines)]

mod common;

use axum::http::{Method, StatusCode};
use common::{Reply, TestApp};
use serde_json::json;

const PASSWORD: &str = "correct horse battery";

/// A tenant with the roles `approver`, `viewer`, `lister`, which names the
/// tenant capability, and `project-lister`, which names it scope-bound.
async fn tenant(app: &TestApp) -> String {
    let catalog = app
        .control(
            Method::PUT,
            "/v1/catalog",
            Some(json!({
                "actions": [{"name": "invoice:approve"}, {"name": "invoice:read"}],
                "scope_kinds": [{"name": "project"}],
            })),
        )
        .await;
    assert_eq!(catalog.status, StatusCode::OK, "{:?}", catalog.body);
    let tenant = uuid::Uuid::now_v7().to_string();
    let created = app
        .control(
            Method::PUT,
            &format!("/v1/tenants/{tenant}"),
            Some(json!({})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    for (role, action, scope_bound) in [
        ("approver", "invoice:approve", false),
        ("viewer", "invoice:read", false),
        ("lister", "konklav:tenant:holders", false),
        ("project-lister", "konklav:tenant:holders", true),
    ] {
        let written = app
            .control(
                Method::PUT,
                &format!("/v1/tenants/{tenant}/roles/{role}"),
                Some(json!({"policies": [
                    {"action": action, "effect": "allow", "scope_bound": scope_bound}
                ]})),
            )
            .await;
        assert!(written.status.is_success(), "{:?}", written.body);
    }
    tenant
}

/// Makes `subject` a member of `tenant`, assigned each of `roles` (a role
/// and an optional scope id): the membership's id.
async fn join(
    app: &TestApp,
    tenant: &str,
    subject: &str,
    roles: &[(&str, Option<&str>)],
) -> String {
    let membership = uuid::Uuid::now_v7().to_string();
    let joined = app
        .control(
            Method::PUT,
            &format!("/v1/memberships/{membership}"),
            Some(json!({"subject": subject, "tenant": tenant})),
        )
        .await;
    assert!(joined.status.is_success(), "{:?}", joined.body);
    for (role, scope) in roles {
        let body = match scope {
            Some(id) => json!({"role": role, "scope": {"kind": "project", "id": id}}),
            None => json!({"role": role}),
        };
        let assigned = app
            .control(
                Method::POST,
                &format!("/v1/memberships/{membership}/assignments"),
                Some(body),
            )
            .await;
        assert!(assigned.status.is_success(), "{:?}", assigned.body);
    }
    membership
}

/// A service principal's token and subject id.
async fn service(app: &TestApp) -> (String, String) {
    let token = app.service_token().await;
    let subject = app.verify(&token).await.sub.to_string();
    (token, subject)
}

/// A service principal holding `konklav:tenant:holders` in `tenant`
/// through its membership there: its token.
async fn lister(app: &TestApp, tenant: &str) -> String {
    let (token, subject) = service(app).await;
    join(app, tenant, &subject, &[("lister", None)]).await;
    token
}

async fn holders(app: &TestApp, token: &str, tenant: &str, role: &str, query: &str) -> Reply {
    app.with_bearer(
        Method::GET,
        &format!("/v1/role-holders/{tenant}/{role}{query}"),
        token,
    )
    .await
}

fn listed(page: &Reply) -> Vec<String> {
    assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
    page.body["subjects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

// r[verify authz.api.role-holders]
#[tokio::test(flavor = "multi_thread")]
async fn lists_the_active_subjects_holding_a_role_tenant_wide() {
    let app = TestApp::new().await;
    let tenant = tenant(&app).await;
    let token = lister(&app, &tenant).await;

    let mut expected = Vec::new();
    // Holding the role once, or through two assignments, is listed once.
    let plain = app.human("plain@example.com", PASSWORD).await;
    join(&app, &tenant, &plain, &[("approver", None)]).await;
    expected.push(plain);
    let twice = app.human("twice@example.com", PASSWORD).await;
    join(
        &app,
        &tenant,
        &twice,
        &[
            ("approver", None),
            ("approver", Some("p1")),
            ("viewer", None),
        ],
    )
    .await;
    expected.push(twice);
    // A service principal holds a role like a person does.
    let (_, robot) = service(&app).await;
    join(&app, &tenant, &robot, &[("approver", None)]).await;
    expected.push(robot);
    expected.sort();

    // Neither another role, nor the role at one scope only, nor an ended
    // membership, nor a disabled or erased subject makes a holder.
    let other = app.human("other@example.com", PASSWORD).await;
    join(&app, &tenant, &other, &[("viewer", None)]).await;
    let scoped = app.human("scoped@example.com", PASSWORD).await;
    join(&app, &tenant, &scoped, &[("approver", Some("p1"))]).await;
    let left = app.human("left@example.com", PASSWORD).await;
    let membership = join(&app, &tenant, &left, &[("approver", None)]).await;
    let ended = app
        .control(
            Method::POST,
            &format!("/v1/memberships/{membership}/end"),
            None,
        )
        .await;
    assert!(ended.status.is_success(), "{:?}", ended.body);
    let disabled = app.human("disabled@example.com", PASSWORD).await;
    join(&app, &tenant, &disabled, &[("approver", None)]).await;
    let reply = app
        .control(
            Method::POST,
            &format!("/v1/subjects/{disabled}/disable"),
            None,
        )
        .await;
    assert_eq!(reply.body["state"], "disabled", "{:?}", reply.body);
    let erased = app.human("erased@example.com", PASSWORD).await;
    join(&app, &tenant, &erased, &[("approver", None)]).await;
    let reply = app
        .control(Method::POST, &format!("/v1/subjects/{erased}/erase"), None)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);

    let all = holders(&app, &token, &tenant, "approver", "").await;
    assert_eq!(listed(&all), expected);
    assert!(all.body["next"].is_null(), "{:?}", all.body);

    // One at a time, each page starting behind the last subject of the one
    // before.
    let mut paged = Vec::new();
    let mut query = "?limit=1".to_owned();
    loop {
        let page = holders(&app, &token, &tenant, "approver", &query).await;
        paged.extend(listed(&page));
        match page.body["next"].as_str() {
            Some(next) => query = format!("?limit=1&after={next}"),
            None => break,
        }
    }
    assert_eq!(paged, expected);

    // Enabling the subject again makes it a holder again.
    let reply = app
        .control(
            Method::POST,
            &format!("/v1/subjects/{disabled}/enable"),
            None,
        )
        .await;
    assert_eq!(reply.body["state"], "active", "{:?}", reply.body);
    let mut with_enabled = expected.clone();
    with_enabled.push(disabled);
    with_enabled.sort();
    let again = holders(&app, &token, &tenant, "approver", "").await;
    assert_eq!(listed(&again), with_enabled);

    // A role nobody holds lists nobody; a role the tenant doesn't have is
    // not found.
    let nobody = app
        .control(
            Method::PUT,
            &format!("/v1/tenants/{tenant}/roles/auditor"),
            Some(json!({"policies": [{"action": "invoice:read", "effect": "allow"}]})),
        )
        .await;
    assert!(nobody.status.is_success(), "{:?}", nobody.body);
    let empty = holders(&app, &token, &tenant, "auditor", "").await;
    assert_eq!(empty.body, json!({"subjects": [], "next": null}));
    let unknown = holders(&app, &token, &tenant, "nonesuch", "").await;
    assert_eq!(unknown.code(), "NOT_FOUND", "{:?}", unknown.body);
}

// r[verify authz.api.role-holders]
#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_tenant_has_no_holders_and_global_roles_are_named_in_root() {
    let app = TestApp::new().await;
    let tenant = tenant(&app).await;
    // Listing everywhere, through a global role.
    let (token, robot) = service(&app).await;
    let global = app
        .control(
            Method::PUT,
            "/v1/tenants/root/roles/everywhere-lister",
            Some(json!({"policies": [{"action": "konklav:tenant:holders", "effect": "allow"}]})),
        )
        .await;
    assert!(global.status.is_success(), "{:?}", global.body);
    let assigned = app
        .control(
            Method::POST,
            &format!("/v1/subjects/{robot}/global-assignments"),
            Some(json!({"role": "everywhere-lister"})),
        )
        .await;
    assert!(assigned.status.is_success(), "{:?}", assigned.body);

    let approver = app.human("approver@example.com", PASSWORD).await;
    join(&app, &tenant, &approver, &[("approver", None)]).await;
    let before = holders(&app, &token, &tenant, "approver", "").await;
    assert_eq!(listed(&before), vec![approver.clone()]);

    // The global role's holders are the subjects assigned it globally.
    let root = holders(&app, &token, "root", "everywhere-lister", "").await;
    assert_eq!(listed(&root), vec![robot]);

    let suspended = app
        .control(
            Method::PUT,
            &format!("/v1/tenants/{tenant}/state"),
            Some(json!({"state": "suspended"})),
        )
        .await;
    assert_eq!(suspended.body["state"], "suspended", "{:?}", suspended.body);
    let after = holders(&app, &token, &tenant, "approver", "").await;
    assert_eq!(listed(&after), Vec::<String>::new());
}

// r[verify authz.api.role-holders.capability]
// r[verify authz.tenant-capability]
#[tokio::test(flavor = "multi_thread")]
async fn only_service_principals_serving_the_tenant_may_list() {
    let app = TestApp::new().await;
    let tenant = tenant(&app).await;
    let elsewhere = {
        let other = uuid::Uuid::now_v7().to_string();
        let created = app
            .control(
                Method::PUT,
                &format!("/v1/tenants/{other}"),
                Some(json!({})),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        other
    };
    let approver = app.human("approver@example.com", PASSWORD).await;
    join(&app, &tenant, &approver, &[("approver", None)]).await;

    // Serving the tenant: its membership holds the capability tenant-wide.
    let serving = lister(&app, &tenant).await;
    assert_eq!(
        listed(&holders(&app, &serving, &tenant, "approver", "").await),
        vec![approver.clone()]
    );

    // A member of the tenant without the capability, a service principal
    // holding it only at a scope (through a scope-bound policy), and one
    // that serves no tenant are refused.
    let (member, subject) = service(&app).await;
    join(&app, &tenant, &subject, &[("viewer", None)]).await;
    let (scoped, subject) = service(&app).await;
    join(&app, &tenant, &subject, &[("project-lister", Some("p1"))]).await;
    let (stranger, _) = service(&app).await;
    for token in [&member, &scoped, &stranger] {
        let refused = holders(&app, token, &tenant, "approver", "").await;
        assert_eq!(refused.code(), "FORBIDDEN", "{:?}", refused.body);
    }

    // Serving one tenant doesn't reach another, nor a tenant that doesn't
    // exist, which is refused alike.
    let other = holders(&app, &serving, &elsewhere, "approver", "").await;
    assert_eq!(other.code(), "FORBIDDEN", "{:?}", other.body);
    let missing = uuid::Uuid::now_v7();
    let absent = holders(&app, &serving, &missing.to_string(), "approver", "").await;
    assert_eq!(absent.code(), "FORBIDDEN", "{:?}", absent.body);
    let no_key = holders(&app, &serving, "no-such-tenant", "approver", "").await;
    assert_eq!(no_key.code(), "FORBIDDEN", "{:?}", no_key.body);

    // People can't use the relying surface, even holding the capability.
    let person = app.human("person@example.com", PASSWORD).await;
    join(&app, &tenant, &person, &[("lister", None)]).await;
    let human = app.login("person@example.com", PASSWORD).await.body["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let forbidden = holders(&app, &human, &tenant, "approver", "").await;
    assert_eq!(forbidden.code(), "FORBIDDEN", "{:?}", forbidden.body);
    let anonymous = app
        .send(
            Method::GET,
            &format!("/v1/role-holders/{tenant}/approver"),
            &[],
            None,
        )
        .await;
    assert_eq!(anonymous.code(), "UNAUTHENTICATED");
}
