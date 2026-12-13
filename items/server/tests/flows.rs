#![allow(clippy::too_many_lines)]

mod common;

use axum::http::{Method, StatusCode};
use common::TestApp;
use diesel_async::RunQueryDsl;
use konklav_authn::TotpSecret;
use serde_json::{Value, json};

const EMAIL: &str = "ada@example.com";
const PASSWORD: &str = "correct horse battery";

/// A service principal allowed to read delivery requests, like a relying
/// system's mailer.
// r[verify authz.role.builtin.set]
async fn mailer(app: &TestApp) -> String {
    let token = app.service_token().await;
    let claims = app.verify(&token).await;
    let assigned = app
        .control(
            Method::POST,
            &format!("/v1/subjects/{}/global-assignments", claims.sub),
            Some(json!({"role": "konklav.delivery"})),
        )
        .await;
    assert_eq!(assigned.status, StatusCode::CREATED, "{:?}", assigned.body);
    token
}

/// The material of the newest delivery request for `recipient`.
async fn delivered(app: &TestApp, mailer: &str, recipient: &str) -> Value {
    let batch = app
        .with_bearer(
            Method::GET,
            "/v1/events/batch?after=0&kinds=delivery.requested&limit=1000",
            mailer,
        )
        .await;
    batch.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .find(|e| e.data_recipient() == recipient)
        .map_or_else(
            || panic!("nothing delivered to {recipient}: {:?}", batch.body),
            |e| e["payload"]["material"].clone(),
        )
}

trait Recipient {
    fn data_recipient(&self) -> &str;
}

impl Recipient for Value {
    fn data_recipient(&self) -> &str {
        self["payload"]["recipient"].as_str().unwrap_or_default()
    }
}

fn token(reply: &common::Reply) -> String {
    reply.body["access_token"].as_str().unwrap().to_owned()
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

async fn post_bearer(app: &TestApp, uri: &str, bearer: &str, body: Value) -> common::Reply {
    let auth = format!("Bearer {bearer}");
    app.send(Method::POST, uri, &[("authorization", &auth)], Some(body))
        .await
}

// r[verify authn.mfa.factors]
// r[verify authn.mfa.secrets-encrypted]
// r[verify authn.mfa.amr]
#[tokio::test(flavor = "multi_thread")]
async fn totp_completes_mfa_for_credentials_that_require_it() {
    let app = TestApp::new().await;
    app.human(EMAIL, PASSWORD).await;
    let session = token(&app.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(&app, "/v1/mfa/totp", &session, json!({})).await;
    assert_eq!(enrolled.status, StatusCode::OK, "{:?}", enrolled.body);
    let secret = enrolled.body["secret"].as_str().unwrap().to_owned();
    let factor = enrolled.body["factor_id"].as_str().unwrap().to_owned();
    // Authenticator apps show the issuer's host and the sign-in's email.
    assert_eq!(
        enrolled.body["uri"].as_str().unwrap(),
        format!(
            "otpauth://totp/auth.example:{EMAIL}?secret={secret}&issuer=auth.example\
             &algorithm=SHA1&digits=6&period=30"
        )
    );

    {
        let mut conn = app.db.pool().get().await.unwrap();
        let stored: Vec<StoredFactor> =
            diesel::sql_query("select data::text as data from mfa_factor")
                .load(&mut conn)
                .await
                .unwrap();
        assert!(
            !stored[0].data.contains(&secret),
            "the seed is encrypted at rest"
        );
    }

    let wrong = post_bearer(
        &app,
        &format!("/v1/mfa/{factor}/activate"),
        &session,
        json!({"code": "000000"}),
    )
    .await;
    assert_eq!(wrong.code(), "INVALID_CREDENTIALS");
    let activated = post_bearer(
        &app,
        &format!("/v1/mfa/{factor}/activate"),
        &session,
        json!({"code": totp_code(&secret, 0)}),
    )
    .await;
    assert_eq!(activated.body["active"], true, "{:?}", activated.body);

    {
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query("update credential set mfa_factors_required = 1")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let partial = app.login(EMAIL, PASSWORD).await;
    assert_eq!(partial.body["token_kind"], "partial");
    let partial = token(&partial);
    let replay = post_bearer(
        &app,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": factor, "code": totp_code(&secret, 0)}),
    )
    .await;
    assert_eq!(
        replay.code(),
        "INVALID_CREDENTIALS",
        "codes can't be replayed"
    );
    let done = post_bearer(
        &app,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": factor, "code": totp_code(&secret, 1)}),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.body);
    assert_eq!(done.body["token_kind"], "identity");
    assert!(done.body["refresh_token"].is_string());
    let claims = app.verify(&token(&done)).await;
    assert_eq!(claims.amr, vec!["pwd", "otp"]);
}

// r[verify authn.mfa.partial-factors]
// r[verify session.browser.mfa]
#[tokio::test(flavor = "multi_thread")]
async fn browsers_complete_mfa_with_a_listed_factor_and_get_the_cookie() {
    let app = TestApp::new().await;
    app.human(EMAIL, PASSWORD).await;
    let session = token(&app.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(&app, "/v1/mfa/totp", &session, json!({})).await;
    let secret = enrolled.body["secret"].as_str().unwrap().to_owned();
    let factor = enrolled.body["factor_id"].as_str().unwrap().to_owned();
    post_bearer(
        &app,
        &format!("/v1/mfa/{factor}/activate"),
        &session,
        json!({"code": totp_code(&secret, 0)}),
    )
    .await;
    // An inactive factor that a partial session must not see.
    post_bearer(&app, "/v1/mfa/totp", &session, json!({})).await;
    {
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query("update credential set mfa_factors_required = 1")
            .execute(&mut conn)
            .await
            .unwrap();
    }

    let browser = [("origin", common::ORIGIN), ("x-konklav-client", "web")];
    let login = app
        .send(
            Method::POST,
            "/v1/login/password",
            &browser,
            Some(json!({"identifier": EMAIL, "password": PASSWORD, "client": "browser"})),
        )
        .await;
    assert_eq!(login.body["token_kind"], "partial");
    assert!(login.set_cookies().is_empty(), "no cookie before MFA");
    let partial = token(&login);

    let listed = app.with_bearer(Method::GET, "/v1/mfa", &partial).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let listed = listed.body.as_array().unwrap();
    assert_eq!(listed.len(), 1, "only active factors: {listed:?}");
    assert_eq!(listed[0]["id"], factor.as_str());
    let enroll = post_bearer(&app, "/v1/mfa/totp", &partial, json!({})).await;
    assert_eq!(enroll.code(), "FORBIDDEN");

    let auth = format!("Bearer {partial}");
    let body = json!({"factor_id": factor, "code": totp_code(&secret, 1)});
    let no_header = app
        .send(
            Method::POST,
            "/v1/login/mfa",
            &[("authorization", &auth), ("origin", common::ORIGIN)],
            Some(body.clone()),
        )
        .await;
    assert_eq!(no_header.code(), "FORBIDDEN", "{:?}", no_header.body);
    let done = app
        .send(
            Method::POST,
            "/v1/login/mfa",
            &[
                ("authorization", &auth),
                ("origin", common::ORIGIN),
                ("x-konklav-client", "web"),
            ],
            Some(body),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.body);
    assert_eq!(done.body["token_kind"], "identity");
    assert!(done.body.get("refresh_token").is_none());
    let cookies = done.set_cookies();
    assert_eq!(cookies.len(), 1, "{cookies:?}");
    let cookie = cookies[0].split(';').next().unwrap().to_owned();
    let refreshed = app
        .send(
            Method::POST,
            "/v1/refresh",
            &[
                ("origin", common::ORIGIN),
                ("x-konklav-client", "web"),
                ("cookie", &cookie),
            ],
            None,
        )
        .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.body);
}

#[derive(diesel::QueryableByName)]
struct StoredFactor {
    #[diesel(sql_type = diesel::sql_types::Text)]
    data: String,
}

// r[verify authn.step-up.in-session]
// r[verify challenge.delivery.event]
#[tokio::test(flavor = "multi_thread")]
async fn email_codes_activate_factors_and_step_up() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    app.human(EMAIL, PASSWORD).await;
    let session = token(&app.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(
        &app,
        "/v1/mfa/email",
        &session,
        json!({"email": "codes@example.com"}),
    )
    .await;
    assert_eq!(enrolled.status, StatusCode::CREATED, "{:?}", enrolled.body);
    let factor = enrolled.body["id"].as_str().unwrap().to_owned();
    let code = delivered(&app, &mailer, "codes@example.com").await["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let activated = post_bearer(
        &app,
        &format!("/v1/mfa/{factor}/activate"),
        &session,
        json!({"code": code}),
    )
    .await;
    assert_eq!(activated.body["active"], true, "{:?}", activated.body);

    let before = app.verify(&session).await;
    assert_eq!(
        post_bearer(&app, &format!("/v1/mfa/{factor}/send"), &session, json!({}))
            .await
            .status,
        StatusCode::ACCEPTED
    );
    let code = delivered(&app, &mailer, "codes@example.com").await["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let stepped = post_bearer(
        &app,
        "/v1/step-up",
        &session,
        json!({"factor_id": factor, "code": code}),
    )
    .await;
    assert_eq!(stepped.status, StatusCode::OK, "{:?}", stepped.body);
    let after = app.verify(&token(&stepped)).await;
    assert_eq!(after.sid, before.sid, "same session");
    assert!(after.sv > before.sv);
    assert_eq!(after.amr, vec!["pwd", "eml"]);

    let by_password = post_bearer(
        &app,
        "/v1/step-up",
        &token(&stepped),
        json!({"password": PASSWORD}),
    )
    .await;
    assert_eq!(by_password.status, StatusCode::OK, "{:?}", by_password.body);
    let wrong = post_bearer(
        &app,
        "/v1/step-up",
        &token(&by_password),
        json!({"password": "nope nope"}),
    )
    .await;
    assert_eq!(wrong.code(), "INVALID_CREDENTIALS");
}

async fn passwordless_subject(app: &TestApp, kind: &str, identifier: &str) {
    let id = uuid::Uuid::now_v7();
    app.control(
        Method::PUT,
        &format!("/v1/subjects/{id}"),
        Some(json!({"kind": "human"})),
    )
    .await;
    let created = app
        .control(
            Method::POST,
            &format!("/v1/subjects/{id}/credentials"),
            Some(json!({"kind": kind, "identifier": identifier})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
}

// r[verify challenge.single-use]
#[tokio::test(flavor = "multi_thread")]
async fn magic_links_log_in_once() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    passwordless_subject(&app, "email_link", "link@example.com").await;
    let unknown = app
        .post(
            "/v1/login/email-link/start",
            json!({"email": "nobody@example.com"}),
        )
        .await;
    let known = app
        .post(
            "/v1/login/email-link/start",
            json!({"email": "Link@Example.com"}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::ACCEPTED);
    assert_eq!(known.status, StatusCode::ACCEPTED, "both look the same");
    let link = delivered(&app, &mailer, "link@example.com").await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let login = app
        .post("/v1/login/email-link/complete", json!({"token": link}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    assert_eq!(app.verify(&token(&login)).await.amr, vec!["eml"]);
    let again = app
        .post("/v1/login/email-link/complete", json!({"token": link}))
        .await;
    assert_eq!(again.code(), "INVALID_CREDENTIALS");
}

// r[verify challenge.attempts]
#[tokio::test(flavor = "multi_thread")]
async fn phone_codes_allow_limited_attempts() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    passwordless_subject(&app, "phone_otp", "+46701234567").await;
    app.post("/v1/login/phone/start", json!({"phone": "+46701234567"}))
        .await;
    let code = delivered(&app, &mailer, "+46701234567").await["code"]
        .as_str()
        .unwrap()
        .to_owned();
    for _ in 0..2 {
        let wrong = app
            .post(
                "/v1/login/phone/complete",
                json!({"phone": "+46701234567", "code": "999999x"}),
            )
            .await;
        assert_eq!(wrong.code(), "INVALID_CREDENTIALS");
    }
    let login = app
        .post(
            "/v1/login/phone/complete",
            json!({"phone": "+46701234567", "code": code}),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    assert_eq!(app.verify(&token(&login)).await.amr, vec!["sms"]);

    app.post("/v1/login/phone/start", json!({"phone": "+46701234567"}))
        .await;
    let code = delivered(&app, &mailer, "+46701234567").await["code"]
        .as_str()
        .unwrap()
        .to_owned();
    for _ in 0..5 {
        app.post(
            "/v1/login/phone/complete",
            json!({"phone": "+46701234567", "code": "999999x"}),
        )
        .await;
    }
    let exhausted = app
        .post(
            "/v1/login/phone/complete",
            json!({"phone": "+46701234567", "code": code}),
        )
        .await;
    assert_eq!(
        exhausted.code(),
        "INVALID_CREDENTIALS",
        "the code is burnt after too many attempts"
    );
}

// r[verify authn.reset-password]
#[tokio::test(flavor = "multi_thread")]
async fn password_resets_replace_the_password_and_end_sessions() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    app.human(EMAIL, PASSWORD).await;
    let session = app.login(EMAIL, PASSWORD).await;
    assert_eq!(
        app.post("/v1/password-reset/start", json!({"identifier": EMAIL}))
            .await
            .status,
        StatusCode::ACCEPTED
    );
    let link = delivered(&app, &mailer, EMAIL).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let reset = app
        .post(
            "/v1/password-reset/complete",
            json!({"token": link, "password": "a fresh password"}),
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{:?}", reset.body);
    let refresh = app
        .post(
            "/v1/refresh",
            json!({"refresh_token": session.body["refresh_token"]}),
        )
        .await;
    assert_eq!(refresh.code(), "SESSION_ENDED");
    assert_eq!(
        app.login(EMAIL, PASSWORD).await.code(),
        "INVALID_CREDENTIALS"
    );
    assert_eq!(
        app.login(EMAIL, "a fresh password").await.status,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_the_password_keeps_the_current_session() {
    let app = TestApp::new().await;
    app.human(EMAIL, PASSWORD).await;
    let current = app.login(EMAIL, PASSWORD).await;
    let other = app.login(EMAIL, PASSWORD).await;
    let changed = post_bearer(
        &app,
        "/v1/password/change",
        &token(&current),
        json!({"current": PASSWORD, "new": "another password"}),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    let kept = app
        .post(
            "/v1/refresh",
            json!({"refresh_token": current.body["refresh_token"]}),
        )
        .await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.body);
    let ended = app
        .post(
            "/v1/refresh",
            json!({"refresh_token": other.body["refresh_token"]}),
        )
        .await;
    assert_eq!(ended.code(), "SESSION_ENDED");
}

/// The metadata of the subject's active password credential.
async fn password_metadata(app: &TestApp, subject: &str) -> Value {
    let detail = app
        .control(Method::GET, &format!("/v1/subjects/{subject}"), None)
        .await;
    let credentials = detail.body["credentials"].as_array().unwrap();
    let active = credentials.iter().find(|c| c["revoked_at"].is_null());
    active.expect("an active credential")["metadata"].clone()
}

// r[verify metadata.write.create]
#[tokio::test(flavor = "multi_thread")]
async fn a_password_its_subject_sets_keeps_the_credentials_metadata() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    let subject = app.human(EMAIL, PASSWORD).await;
    let detail = app
        .control(Method::GET, &format!("/v1/subjects/{subject}"), None)
        .await;
    let credential = detail.body["credentials"][0]["id"].as_str().unwrap();
    let noted = app
        .control(
            Method::PATCH,
            &format!("/v1/credentials/{credential}/metadata"),
            Some(json!({"source": "crm"})),
        )
        .await;
    assert_eq!(noted.status, StatusCode::OK, "{:?}", noted.body);

    let session = token(&app.login(EMAIL, PASSWORD).await);
    let changed = post_bearer(
        &app,
        "/v1/password/change",
        &session,
        json!({"current": PASSWORD, "new": "another password"}),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    let kept = password_metadata(&app, &subject).await;
    assert_eq!(kept, json!({"source": "crm"}), "after a change");

    app.post("/v1/password-reset/start", json!({"identifier": EMAIL}))
        .await;
    let link = delivered(&app, &mailer, EMAIL).await["token"].clone();
    let reset = app
        .post(
            "/v1/password-reset/complete",
            json!({"token": link, "password": "a fresh password"}),
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{:?}", reset.body);
    let kept = password_metadata(&app, &subject).await;
    assert_eq!(kept, json!({"source": "crm"}), "after a reset");
}

// r[verify authn.invite.redeem]
#[tokio::test(flavor = "multi_thread")]
async fn invites_create_accounts_with_memberships() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    app.control(
        Method::PUT,
        "/v1/catalog",
        Some(json!({"actions": [{"name": "project:read"}]})),
    )
    .await;
    let tenant = uuid::Uuid::now_v7();
    app.control(
        Method::PUT,
        &format!("/v1/tenants/{tenant}"),
        Some(json!({})),
    )
    .await;
    app.control(
        Method::PUT,
        &format!("/v1/tenants/{tenant}/roles/reader"),
        Some(json!({"policies": [{"action": "project:read", "effect": "allow"}]})),
    )
    .await;
    let invite = app
        .control(
            Method::POST,
            "/v1/invites",
            Some(json!({"email": "new@example.com", "tenant": tenant, "roles": ["reader"]})),
        )
        .await;
    assert_eq!(invite.status, StatusCode::CREATED, "{:?}", invite.body);
    assert!(
        !invite.body.to_string().contains("token"),
        "the token is only delivered"
    );
    let link = delivered(&app, &mailer, "new@example.com").await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let redeemed = app
        .post(
            "/v1/invites/redeem",
            json!({"token": link, "password": "my new password"}),
        )
        .await;
    assert_eq!(redeemed.status, StatusCode::OK, "{:?}", redeemed.body);
    let again = app
        .post(
            "/v1/invites/redeem",
            json!({"token": link, "password": "my new password"}),
        )
        .await;
    assert_eq!(again.code(), "INVALID_CREDENTIALS");

    let selected = post_bearer(
        &app,
        "/v1/login/tenant",
        &token(&redeemed),
        json!({"tenant": tenant}),
    )
    .await;
    assert_eq!(selected.status, StatusCode::OK, "{:?}", selected.body);
    let claims = app.verify(&token(&selected)).await;
    let entitlements = app
        .control(
            Method::GET,
            &format!("/v1/subjects/{}/entitlements?tenant={tenant}", claims.sub),
            None,
        )
        .await;
    assert_eq!(entitlements.body["tenant"], json!(["project:read"]));
    assert_eq!(
        app.login("new@example.com", "my new password").await.status,
        StatusCode::OK
    );
}

// r[verify authn.invite.membership-id]
#[tokio::test(flavor = "multi_thread")]
async fn invites_can_name_the_membership_they_create() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    let tenant = uuid::Uuid::now_v7();
    app.control(
        Method::PUT,
        &format!("/v1/tenants/{tenant}"),
        Some(json!({})),
    )
    .await;
    let membership = uuid::Uuid::now_v7();
    let invite = app
        .control(
            Method::POST,
            "/v1/invites",
            Some(json!({"email": "named@example.com", "tenant": tenant, "membership": membership})),
        )
        .await;
    assert_eq!(invite.status, StatusCode::CREATED, "{:?}", invite.body);
    let link = delivered(&app, &mailer, "named@example.com").await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let redeemed = app
        .post(
            "/v1/invites/redeem",
            json!({"token": link, "password": "my new password"}),
        )
        .await;
    assert_eq!(redeemed.status, StatusCode::OK, "{:?}", redeemed.body);
    let created = app
        .control(Method::GET, &format!("/v1/memberships/{membership}"), None)
        .await;
    assert_eq!(created.status, StatusCode::OK, "{:?}", created.body);
    assert_eq!(created.body["tenant_id"], json!(tenant));

    // A second invite naming another membership in the same tenant conflicts.
    app.control(
        Method::POST,
        "/v1/invites",
        Some(json!({"email": "named@example.com", "tenant": tenant, "membership": uuid::Uuid::now_v7()})),
    )
    .await;
    let link = delivered(&app, &mailer, "named@example.com").await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let conflicting = app
        .post(
            "/v1/invites/redeem",
            json!({"token": link, "password": "my new password"}),
        )
        .await;
    assert_eq!(conflicting.code(), "CONFLICT");
}

// r[verify authn.invite.revoke]
#[tokio::test(flavor = "multi_thread")]
async fn revoked_invites_fail_like_expired_ones() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    let tenant = uuid::Uuid::now_v7();
    app.control(
        Method::PUT,
        &format!("/v1/tenants/{tenant}"),
        Some(json!({})),
    )
    .await;
    let invite = |email: &'static str| {
        let app = &app;
        async move {
            let created = app
                .control(
                    Method::POST,
                    "/v1/invites",
                    Some(json!({"email": email, "tenant": tenant})),
                )
                .await;
            assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
            created.body["invite_id"].as_str().unwrap().to_owned()
        }
    };
    let redeem = |token: String| {
        let app = &app;
        async move {
            app.post(
                "/v1/invites/redeem",
                json!({"token": token, "password": "my new password"}),
            )
            .await
        }
    };

    let id = invite("revoked@example.com").await;
    let token = delivered(&app, &mailer, "revoked@example.com").await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let pending = app
        .control(Method::GET, &format!("/v1/invites/{id}"), None)
        .await;
    assert_eq!(pending.status, StatusCode::OK, "{:?}", pending.body);
    assert_eq!(pending.body["state"], "pending");
    assert_eq!(pending.body["email"], "revoked@example.com");
    assert_eq!(pending.body["tenant"], json!(tenant.to_string()));
    assert!(!pending.body.to_string().contains("token"));

    let revoke = || {
        let app = &app;
        let id = id.clone();
        async move {
            app.control(Method::POST, &format!("/v1/invites/{id}/revoke"), None)
                .await
        }
    };
    let revoked = revoke().await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.body);
    assert_eq!(revoked.body["state"], "revoked");
    assert_eq!(
        revoke().await.body,
        revoked.body,
        "revoking again changes nothing"
    );

    let refused = redeem(token).await;
    let unknown = redeem(format!("{}.not-a-secret", uuid::Uuid::now_v7())).await;
    assert_eq!(refused.code(), "INVALID_CREDENTIALS");
    assert_eq!(refused.body, unknown.body, "says nothing about the revoke");

    let id = invite("redeemed@example.com").await;
    let token = delivered(&app, &mailer, "redeemed@example.com").await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(redeem(token).await.status, StatusCode::OK);
    let redeemed = app
        .control(Method::POST, &format!("/v1/invites/{id}/revoke"), None)
        .await;
    assert_eq!(redeemed.code(), "CONFLICT");
    let read = app
        .control(Method::GET, &format!("/v1/invites/{id}"), None)
        .await;
    assert_eq!(read.body["state"], "redeemed");

    let missing = app
        .control(
            Method::GET,
            &format!("/v1/invites/{}", uuid::Uuid::now_v7()),
            None,
        )
        .await;
    assert_eq!(missing.code(), "NOT_FOUND");
}

// r[verify authn.impersonation.actor-chain]
// r[verify authn.impersonation.time-bounded]
// r[verify token.access.actor-chain]
// r[verify authz.control-plane.capability]
#[tokio::test(flavor = "multi_thread")]
async fn impersonation_needs_the_capability_and_ends_with_the_impersonator() {
    let app = TestApp::new().await;
    let support = app.human("support@example.com", PASSWORD).await;
    let target = app.human(EMAIL, PASSWORD).await;
    let support_login = app.login("support@example.com", PASSWORD).await;
    let support_token = token(&support_login);
    let denied = post_bearer(
        &app,
        "/v1/impersonate",
        &support_token,
        json!({"subject": target}),
    )
    .await;
    assert_eq!(denied.code(), "FORBIDDEN");

    app.control(
        Method::PUT,
        "/v1/tenants/root/roles/SUPPORT",
        Some(json!({"policies": [{"action": "konklav:subject:impersonate", "effect": "allow"}]})),
    )
    .await;
    app.control(
        Method::POST,
        &format!("/v1/subjects/{support}/global-assignments"),
        Some(json!({"role": "SUPPORT"})),
    )
    .await;
    let impersonating = post_bearer(
        &app,
        "/v1/impersonate",
        &support_token,
        json!({"subject": target}),
    )
    .await;
    assert_eq!(
        impersonating.status,
        StatusCode::OK,
        "{:?}",
        impersonating.body
    );
    let claims = app.verify(&token(&impersonating)).await;
    assert_eq!(claims.sub.to_string(), target);
    assert_eq!(claims.act.unwrap().sub.to_string(), support);
    let session = app
        .control(Method::GET, &format!("/v1/sessions/{}", claims.sid), None)
        .await;
    let expires =
        chrono::DateTime::parse_from_rfc3339(session.body["expires_at"].as_str().unwrap()).unwrap();
    assert!(expires <= chrono::Utc::now() + chrono::Duration::minutes(61));

    app.with_bearer(Method::POST, "/v1/sign-out", &support_token)
        .await;
    let ended = app
        .with_bearer(Method::POST, "/v1/sign-out/others", &token(&impersonating))
        .await;
    assert_eq!(
        ended.code(),
        "SESSION_ENDED",
        "ending the impersonator's session ends the impersonation"
    );
}

/// A subject whose password login requires an active TOTP factor, the
/// factor's id and seed, and a partial session.
async fn totp_partial(app: &TestApp) -> (String, String, String) {
    app.human(EMAIL, PASSWORD).await;
    let session = token(&app.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(app, "/v1/mfa/totp", &session, json!({})).await;
    let secret = enrolled.body["secret"].as_str().unwrap().to_owned();
    let factor = enrolled.body["factor_id"].as_str().unwrap().to_owned();
    let activated = post_bearer(
        app,
        &format!("/v1/mfa/{factor}/activate"),
        &session,
        json!({"code": totp_code(&secret, -1)}),
    )
    .await;
    assert_eq!(activated.body["active"], true, "{:?}", activated.body);
    let mut conn = app.db.pool().get().await.unwrap();
    diesel::sql_query("update credential set mfa_factors_required = 1")
        .execute(&mut conn)
        .await
        .unwrap();
    let partial = token(&app.login(EMAIL, PASSWORD).await);
    (factor, secret, partial)
}

// r[verify authn.mfa.management]
#[tokio::test(flavor = "multi_thread")]
async fn changing_factors_needs_a_recent_authentication() {
    let app = TestApp::new().await;
    app.human(EMAIL, PASSWORD).await;
    let session = token(&app.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(&app, "/v1/mfa/totp", &session, json!({})).await;
    let factor = enrolled.body["factor_id"].as_str().unwrap().to_owned();
    {
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query("update session set auth_time = auth_time - interval '20 minutes'")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let auth = format!("Bearer {session}");
    let removed = app
        .send(
            Method::DELETE,
            &format!("/v1/mfa/{factor}"),
            &[("authorization", &auth)],
            None,
        )
        .await;
    assert_eq!(removed.code(), "FORBIDDEN", "{:?}", removed.body);
    let enrolled = post_bearer(&app, "/v1/mfa/totp", &session, json!({})).await;
    assert_eq!(enrolled.code(), "FORBIDDEN", "{:?}", enrolled.body);

    let stepped = post_bearer(&app, "/v1/step-up", &session, json!({"password": PASSWORD})).await;
    assert_eq!(stepped.status, StatusCode::OK, "{:?}", stepped.body);
    let auth = format!("Bearer {}", token(&stepped));
    let removed = app
        .send(
            Method::DELETE,
            &format!("/v1/mfa/{factor}"),
            &[("authorization", &auth)],
            None,
        )
        .await;
    assert_eq!(removed.body["removed"], true, "{:?}", removed.body);
}

/// Which encryption keys are configured is for the server log, not for
/// clients.
#[tokio::test(flavor = "multi_thread")]
async fn encryption_failures_dont_name_keys_to_clients() {
    let app = TestApp::new().await;
    app.human(EMAIL, PASSWORD).await;
    let session = token(&app.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(&app, "/v1/mfa/totp", &session, json!({})).await;
    let factor = enrolled.body["factor_id"].as_str().unwrap().to_owned();
    {
        // The seed is under a key this server doesn't have.
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query(r#"update mfa_factor set data = jsonb_set(data, '{key_id}', '"k1"')"#)
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let activated = post_bearer(
        &app,
        &format!("/v1/mfa/{factor}/activate"),
        &session,
        json!({"code": "000000"}),
    )
    .await;
    assert_eq!(activated.code(), "INTERNAL", "{:?}", activated.body);
    assert_eq!(activated.body["error"]["message"], "internal error");

    let keyless = TestApp::with_auth(|auth| {
        auth.secrets = konklav_authn::SecretBox::new([]).unwrap();
    })
    .await;
    keyless.human(EMAIL, PASSWORD).await;
    let session = token(&keyless.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(&keyless, "/v1/mfa/totp", &session, json!({})).await;
    assert_eq!(enrolled.code(), "INTERNAL", "{:?}", enrolled.body);
    assert_eq!(enrolled.body["error"]["message"], "internal error");
}

// r[verify challenge.send-limit]
// r[verify platform.error.no-enumeration]
#[tokio::test(flavor = "multi_thread")]
async fn codes_sent_to_one_recipient_are_capped_per_day() {
    let app = TestApp::new().await;
    passwordless_subject(&app, "phone_otp", "+15550100").await;
    let start = || app.post("/v1/login/phone/start", json!({"phone": "+15550100"}));
    let sent = || async {
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query("select count(*) as count from challenge where purpose = 'phone_code'")
            .get_result::<Count>(&mut conn)
            .await
            .unwrap()
            .count
    };
    for round in 0..4 {
        // Refused sends are answered like the others, so they don't reveal
        // that the phone number is known.
        for _ in 0..6 {
            assert_eq!(start().await.status, StatusCode::ACCEPTED, "round {round}");
        }
        assert_eq!(sent().await, 5 * (round + 1), "round {round}");
        // Move this round out of the 10-minute window, but not out of the day.
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query("update challenge set created_at = created_at - interval '1 hour'")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    assert_eq!(start().await.status, StatusCode::ACCEPTED);
    assert_eq!(sent().await, 20, "20 a day at most");
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    count: i64,
}

// r[verify session.sign-out-others]
#[tokio::test(flavor = "multi_thread")]
async fn partial_sessions_cannot_end_other_sessions() {
    let app = TestApp::new().await;
    let (_, _, partial) = totp_partial(&app).await;
    let refused = post_bearer(&app, "/v1/sign-out/others", &partial, json!({})).await;
    assert_eq!(refused.code(), "FORBIDDEN", "{:?}", refused.body);
}

// r[verify authn.mfa.attempts]
#[tokio::test(flavor = "multi_thread")]
async fn totp_checks_are_limited_even_when_concurrent() {
    let app = TestApp::new().await;
    let (factor, secret, partial) = totp_partial(&app).await;
    let guesses = (0..8).map(|n| {
        post_bearer(
            &app,
            "/v1/login/mfa",
            &partial,
            json!({"factor_id": factor, "code": format!("{:06}", 999_000 + n)}),
        )
    });
    let replies = futures_util::future::join_all(guesses).await;
    let limited = replies
        .iter()
        .filter(|reply| reply.code() == "RATE_LIMITED")
        .count();
    assert_eq!(limited, 3, "only five failures count before the limit");
    let correct = post_bearer(
        &app,
        "/v1/login/mfa",
        &partial,
        json!({"factor_id": factor, "code": totp_code(&secret, 0)}),
    )
    .await;
    assert_eq!(correct.code(), "RATE_LIMITED", "{:?}", correct.body);
}

// r[verify authn.mfa.attempts]
#[tokio::test(flavor = "multi_thread")]
async fn one_totp_code_is_accepted_once_even_when_concurrent() {
    let app = TestApp::new().await;
    let (factor, secret, partial) = totp_partial(&app).await;
    let code = totp_code(&secret, 0);
    let attempts = (0..4).map(|_| {
        post_bearer(
            &app,
            "/v1/login/mfa",
            &partial,
            json!({"factor_id": factor, "code": code}),
        )
    });
    let replies = futures_util::future::join_all(attempts).await;
    let accepted = replies
        .iter()
        .filter(|reply| reply.status == StatusCode::OK)
        .count();
    let bodies: Vec<_> = replies.iter().map(|reply| &reply.body).collect();
    assert_eq!(accepted, 1, "{bodies:?}");
}

// r[verify authn.impersonation.limits]
#[tokio::test(flavor = "multi_thread")]
async fn impersonation_cannot_reach_the_control_plane_or_change_authentication() {
    let app = TestApp::new().await;
    let support = app.human("support@example.com", PASSWORD).await;
    let admin = app.human(EMAIL, PASSWORD).await;
    app.control(
        Method::PUT,
        "/v1/tenants/root/roles/SUPPORT",
        Some(json!({"policies": [{"action": "konklav:subject:impersonate", "effect": "allow"}]})),
    )
    .await;
    for (subject, role) in [(&support, "SUPPORT"), (&admin, "konklav.admin")] {
        let assigned = app
            .control(
                Method::POST,
                &format!("/v1/subjects/{subject}/global-assignments"),
                Some(json!({"role": role})),
            )
            .await;
        assert_eq!(assigned.status, StatusCode::CREATED, "{:?}", assigned.body);
    }
    let support_token = token(&app.login("support@example.com", PASSWORD).await);
    let impersonating = post_bearer(
        &app,
        "/v1/impersonate",
        &support_token,
        json!({"subject": admin}),
    )
    .await;
    assert_eq!(
        impersonating.status,
        StatusCode::OK,
        "{:?}",
        impersonating.body
    );
    let as_admin = token(&impersonating);

    let control = app
        .with_bearer(Method::GET, "/v1/sessions", &as_admin)
        .await;
    assert_eq!(control.code(), "FORBIDDEN", "{:?}", control.body);
    let own = app
        .with_bearer(Method::GET, "/v1/capabilities", &as_admin)
        .await;
    assert_eq!(own.body["capabilities"], json!([]));
    for (uri, body) in [
        ("/v1/impersonate", json!({"subject": support})),
        ("/v1/mfa/totp", json!({})),
        ("/v1/mfa/email", json!({"email": "attacker@example.com"})),
        (
            "/v1/password/change",
            json!({"current": PASSWORD, "new": "a different password"}),
        ),
        ("/v1/sign-out/others", json!({})),
    ] {
        let refused = post_bearer(&app, uri, &as_admin, body).await;
        assert_eq!(refused.code(), "FORBIDDEN", "{uri}: {:?}", refused.body);
    }

    // The admin's own session still works.
    let admin_token = token(&app.login(EMAIL, PASSWORD).await);
    let control = app
        .with_bearer(Method::GET, "/v1/sessions", &admin_token)
        .await;
    assert_eq!(control.status, StatusCode::OK, "{:?}", control.body);
}

// r[verify authn.mfa.factor-codes]
#[tokio::test(flavor = "multi_thread")]
async fn others_factors_for_the_same_address_dont_interfere() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    let address = "shared@example.com";
    app.human(EMAIL, PASSWORD).await;
    let session = token(&app.login(EMAIL, PASSWORD).await);
    let enrolled = post_bearer(&app, "/v1/mfa/email", &session, json!({"email": address})).await;
    let factor = enrolled.body["id"].as_str().unwrap().to_owned();
    let code = delivered(&app, &mailer, address).await["code"]
        .as_str()
        .unwrap()
        .to_owned();
    post_bearer(
        &app,
        &format!("/v1/mfa/{factor}/activate"),
        &session,
        json!({"code": code}),
    )
    .await;

    // Someone else registers factors for the same address until their own
    // sends run out.
    app.human("other@example.com", PASSWORD).await;
    let other = token(&app.login("other@example.com", PASSWORD).await);
    for _ in 0..5 {
        let enrolled = post_bearer(&app, "/v1/mfa/email", &other, json!({"email": address})).await;
        assert_eq!(enrolled.status, StatusCode::CREATED, "{:?}", enrolled.body);
    }
    let sent = post_bearer(&app, &format!("/v1/mfa/{factor}/send"), &session, json!({})).await;
    assert_eq!(sent.status, StatusCode::ACCEPTED, "{:?}", sent.body);
    let code = delivered(&app, &mailer, address).await["code"]
        .as_str()
        .unwrap()
        .to_owned();
    // A third subject's newer code for the address doesn't shadow it.
    app.human("third@example.com", PASSWORD).await;
    let third = token(&app.login("third@example.com", PASSWORD).await);
    post_bearer(&app, "/v1/mfa/email", &third, json!({"email": address})).await;
    let stepped = post_bearer(
        &app,
        "/v1/step-up",
        &session,
        json!({"factor_id": factor, "code": code}),
    )
    .await;
    assert_eq!(stepped.status, StatusCode::OK, "{:?}", stepped.body);
}

// r[verify challenge.delivery.no-replay]
#[tokio::test(flavor = "multi_thread")]
async fn delivery_requests_are_only_for_the_delivery_capability_and_expire() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    let plain = app.service_token().await;
    passwordless_subject(&app, "email_link", "link@example.com").await;
    app.post(
        "/v1/login/email-link/start",
        json!({"email": "link@example.com"}),
    )
    .await;
    let hidden = app
        .with_bearer(
            Method::GET,
            "/v1/events/batch?after=0&kinds=delivery.requested",
            &plain,
        )
        .await;
    assert_eq!(hidden.body["events"], json!([]));
    assert!(delivered(&app, &mailer, "link@example.com").await["token"].is_string());

    {
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query(
            "update event set payload = jsonb_set(payload, '{expires_at}', '0') where kind = 'delivery.requested'",
        )
        .execute(&mut conn)
        .await
        .unwrap();
    }
    assert_eq!(
        delivered(&app, &mailer, "link@example.com").await,
        Value::Null,
        "material is gone once expired"
    );
}

/// A passwordless or invite login, for the tests that every one of them
/// takes `client` and `flags` as password login does.
#[derive(Clone, Copy, Debug)]
enum Proof {
    EmailLink,
    Phone,
    Invite,
}

/// A catalog with a confined, requestable flag and an assertive one, and a
/// tenant that doesn't match the confinement.
async fn confining_world(app: &TestApp) -> String {
    let catalog = json!({
        "actions": [{"name": "me"}],
        "facts": [
            {"key": "tenant_type", "target": "tenant", "type": "string", "portable": true}
        ],
        "session_flags": [
            {"name": "personal_only", "kind": "restrictive", "requestable": true,
             "confine": {"tenant": {"tenant_type": ["personal"]}}},
            {"name": "device_bound", "kind": "assertive"}
        ]
    });
    let reply = app.control(Method::PUT, "/v1/catalog", Some(catalog)).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let tenant = uuid::Uuid::now_v7().to_string();
    let created = app
        .control(
            Method::PUT,
            &format!("/v1/tenants/{tenant}"),
            Some(json!({"facts": {"tenant_type": "client"}})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    tenant
}

impl Proof {
    /// Sets up a subject who is (or, for an invite, becomes) a member of
    /// `tenant` and can log in this way.
    async fn subject(self, app: &TestApp, tenant: &str) {
        let (kind, identifier) = match self {
            Self::EmailLink => ("email_link", "link@example.com"),
            Self::Phone => ("phone_otp", "+46701234567"),
            Self::Invite => {
                let invite = app
                    .control(
                        Method::POST,
                        "/v1/invites",
                        Some(json!({"email": "new@example.com", "tenant": tenant})),
                    )
                    .await;
                assert_eq!(invite.status, StatusCode::CREATED, "{:?}", invite.body);
                return;
            }
        };
        let subject = uuid::Uuid::now_v7().to_string();
        app.control(
            Method::PUT,
            &format!("/v1/subjects/{subject}"),
            Some(json!({"kind": "human"})),
        )
        .await;
        let created = app
            .control(
                Method::POST,
                &format!("/v1/subjects/{subject}/credentials"),
                Some(json!({"kind": kind, "identifier": identifier})),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        let joined = app
            .control(
                Method::PUT,
                &format!("/v1/memberships/{}", uuid::Uuid::now_v7()),
                Some(json!({"subject": subject, "tenant": tenant})),
            )
            .await;
        assert_eq!(joined.status, StatusCode::CREATED, "{:?}", joined.body);
    }

    /// Asks for a code or link, where there is one to ask for, and returns
    /// the endpoint and body that complete the login with it.
    async fn complete(self, app: &TestApp, mailer: &str) -> (&'static str, Value) {
        match self {
            Self::EmailLink => {
                app.post(
                    "/v1/login/email-link/start",
                    json!({"email": "link@example.com"}),
                )
                .await;
                let link = delivered(app, mailer, "link@example.com").await["token"].clone();
                ("/v1/login/email-link/complete", json!({"token": link}))
            }
            Self::Phone => {
                app.post("/v1/login/phone/start", json!({"phone": "+46701234567"}))
                    .await;
                let code = delivered(app, mailer, "+46701234567").await["code"].clone();
                (
                    "/v1/login/phone/complete",
                    json!({"phone": "+46701234567", "code": code}),
                )
            }
            Self::Invite => {
                let link = delivered(app, mailer, "new@example.com").await["token"].clone();
                (
                    "/v1/invites/redeem",
                    json!({"token": link, "password": "my new password"}),
                )
            }
        }
    }
}

fn with(mut body: Value, extra: &Value) -> Value {
    for (key, value) in extra.as_object().unwrap() {
        body[key] = value.clone();
    }
    body
}

// r[verify authn.login.session-request]
// r[verify session.browser.cookie]
// r[verify session.browser.csrf]
// r[verify session.flags.origin]
// r[verify session.flags.confine.tenant]
#[tokio::test(flavor = "multi_thread")]
async fn passwordless_and_invite_logins_start_browser_sessions_with_flags() {
    for proof in [Proof::EmailLink, Proof::Phone, Proof::Invite] {
        let app = TestApp::new().await;
        let mailer = mailer(&app).await;
        let tenant = confining_world(&app).await;
        proof.subject(&app, &tenant).await;
        let (uri, body) = proof.complete(&app, &mailer).await;
        let browser = json!({"client": "browser", "flags": ["personal_only"]});

        let refused = [
            vec![
                ("origin", "https://evil.example"),
                ("x-konklav-client", "web"),
            ],
            vec![("origin", common::ORIGIN)],
            vec![],
        ];
        for headers in refused {
            let reply = app
                .send(
                    Method::POST,
                    uri,
                    &headers,
                    Some(with(body.clone(), &browser)),
                )
                .await;
            assert_eq!(reply.code(), "FORBIDDEN", "{proof:?} {headers:?}");
        }
        let headers = [("origin", common::ORIGIN), ("x-konklav-client", "web")];
        let assertive = json!({"client": "browser", "flags": ["device_bound"]});
        let reply = app
            .send(
                Method::POST,
                uri,
                &headers,
                Some(with(body.clone(), &assertive)),
            )
            .await;
        assert_eq!(
            reply.code(),
            "INVALID_REQUEST",
            "{proof:?} {:?}",
            reply.body
        );

        // Nothing above used up the code, link or invite.
        let login = app
            .send(
                Method::POST,
                uri,
                &headers,
                Some(with(body.clone(), &browser)),
            )
            .await;
        assert_eq!(login.status, StatusCode::OK, "{proof:?} {:?}", login.body);
        assert!(
            login.body.get("refresh_token").is_none(),
            "{proof:?}: browsers never see the refresh token"
        );
        let cookies = login.set_cookies();
        assert_eq!(cookies.len(), 1, "{proof:?}");
        assert!(
            cookies[0].starts_with("__Host-konklav_refresh="),
            "{proof:?} {}",
            cookies[0]
        );
        let claims = app.verify(&token(&login)).await;
        assert_eq!(claims.sfl, vec!["personal_only"], "{proof:?}");

        let selected = post_bearer(
            &app,
            "/v1/login/tenant",
            &token(&login),
            json!({"tenant": tenant}),
        )
        .await;
        assert_eq!(
            selected.code(),
            "FORBIDDEN",
            "{proof:?} {:?}",
            selected.body
        );

        let cookie = cookies[0].split(';').next().unwrap();
        let refreshed = app
            .send(
                Method::POST,
                "/v1/refresh",
                &[
                    ("origin", common::ORIGIN),
                    ("x-konklav-client", "web"),
                    ("cookie", cookie),
                ],
                None,
            )
            .await;
        assert_eq!(
            refreshed.status,
            StatusCode::OK,
            "{proof:?} {:?}",
            refreshed.body
        );
        assert_eq!(
            app.verify(&token(&refreshed)).await.sfl,
            vec!["personal_only"]
        );
    }
}

// r[verify authn.login.session-request]
#[tokio::test(flavor = "multi_thread")]
async fn passwordless_and_invite_logins_stay_native_by_default() {
    for proof in [Proof::EmailLink, Proof::Phone, Proof::Invite] {
        let app = TestApp::new().await;
        let mailer = mailer(&app).await;
        let tenant = confining_world(&app).await;
        proof.subject(&app, &tenant).await;
        let (uri, body) = proof.complete(&app, &mailer).await;
        let login = app
            .post(uri, with(body, &json!({"flags": ["personal_only"]})))
            .await;
        assert_eq!(login.status, StatusCode::OK, "{proof:?} {:?}", login.body);
        assert!(login.body["refresh_token"].is_string(), "{proof:?}");
        assert!(login.set_cookies().is_empty(), "{proof:?}");
        assert_eq!(app.verify(&token(&login)).await.sfl, vec!["personal_only"]);
    }
}

// r[verify authn.impersonation.flags]
// r[verify session.flags.confine.tenant]
#[tokio::test(flavor = "multi_thread")]
async fn impersonation_keeps_the_impersonators_flags() {
    let app = TestApp::new().await;
    let tenant = confining_world(&app).await;
    let support = app.human("support@example.com", PASSWORD).await;
    let target = app.human(EMAIL, PASSWORD).await;
    app.control(
        Method::PUT,
        "/v1/tenants/root/roles/SUPPORT",
        Some(json!({"policies": [{"action": "konklav:subject:impersonate", "effect": "allow"}]})),
    )
    .await;
    let assigned = app
        .control(
            Method::POST,
            &format!("/v1/subjects/{support}/global-assignments"),
            Some(json!({"role": "SUPPORT"})),
        )
        .await;
    assert_eq!(assigned.status, StatusCode::CREATED, "{:?}", assigned.body);
    let joined = app
        .control(
            Method::PUT,
            &format!("/v1/memberships/{}", uuid::Uuid::now_v7()),
            Some(json!({"subject": target, "tenant": tenant})),
        )
        .await;
    assert_eq!(joined.status, StatusCode::CREATED, "{:?}", joined.body);

    let restricted = app
        .post(
            "/v1/login/password",
            json!({"identifier": "support@example.com", "password": PASSWORD,
                   "flags": ["personal_only"]}),
        )
        .await;
    assert_eq!(restricted.status, StatusCode::OK, "{:?}", restricted.body);
    let restricted = token(&restricted);
    let body = json!({"subject": target});
    let impersonating = post_bearer(&app, "/v1/impersonate", &restricted, body).await;
    assert_eq!(
        impersonating.status,
        StatusCode::OK,
        "{:?}",
        impersonating.body
    );
    let claims = app.verify(&token(&impersonating)).await;
    assert_eq!(claims.sfl, ["personal_only"]);

    // Nor does it start in a tenant outside the flag's confinement.
    let body = json!({"subject": target, "tenant": tenant});
    let outside = post_bearer(&app, "/v1/impersonate", &restricted, body).await;
    assert_eq!(outside.code(), "FORBIDDEN", "{:?}", outside.body);
    let sessions = app
        .control(Method::GET, &format!("/v1/sessions?subject={target}"), None)
        .await;
    let sessions = sessions.body["sessions"].as_array().unwrap().len();
    assert_eq!(sessions, 1, "the refused impersonation starts no session");
}

/// How many `break_glass.used` events there are.
async fn break_glass_uses(app: &TestApp, reader: &str) -> usize {
    let events = app
        .with_bearer(
            Method::GET,
            "/v1/events/batch?after=0&kinds=break_glass.used",
            reader,
        )
        .await;
    events.body["events"].as_array().unwrap().len()
}

// r[verify authn.password.restrictions-kept]
#[tokio::test(flavor = "multi_thread")]
async fn a_password_an_operator_sets_keeps_the_credentials_restrictions() {
    let app = TestApp::new().await;
    confining_world(&app).await;
    let subject = app.human(EMAIL, PASSWORD).await;
    let detail = app
        .control(Method::GET, &format!("/v1/subjects/{subject}"), None)
        .await;
    let credential = detail.body["credentials"][0]["id"].as_str().unwrap();
    for (setting, body) in [
        ("session-flags", json!({"session_flags": ["personal_only"]})),
        ("break-glass", json!({"break_glass": true})),
    ] {
        let path = format!("/v1/credentials/{credential}/{setting}");
        let set = app.control(Method::PUT, &path, Some(body)).await;
        assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    }
    let replaced = app
        .control(
            Method::POST,
            &format!("/v1/credentials/{credential}/replace"),
            Some(json!({"password": "set by an operator"})),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::CREATED, "{:?}", replaced.body);
    assert_eq!(replaced.body["session_flags"], json!(["personal_only"]));
    assert_eq!(replaced.body["break_glass"], true, "{:?}", replaced.body);
    let login = app.login(EMAIL, "set by an operator").await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    assert_eq!(app.verify(&token(&login)).await.sfl, ["personal_only"]);
}

// r[verify authn.password.restrictions-kept]
#[tokio::test(flavor = "multi_thread")]
async fn a_password_its_subject_sets_keeps_the_credentials_restrictions() {
    let app = TestApp::new().await;
    let mailer = mailer(&app).await;
    confining_world(&app).await;
    let subject = app.human(EMAIL, PASSWORD).await;
    let detail = app
        .control(Method::GET, &format!("/v1/subjects/{subject}"), None)
        .await;
    let credential = detail.body["credentials"][0]["id"].as_str().unwrap();
    for (setting, body) in [
        ("session-flags", json!({"session_flags": ["personal_only"]})),
        ("break-glass", json!({"break_glass": true})),
    ] {
        let path = format!("/v1/credentials/{credential}/{setting}");
        let set = app.control(Method::PUT, &path, Some(body)).await;
        assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    }
    // Each login must be flagged and recorded, whichever password it uses.
    let mut uses = 0;
    let mut restricted_login = async |password: &str| {
        let login = app.login(EMAIL, password).await;
        assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
        let flags = app.verify(&token(&login)).await.sfl;
        assert_eq!(flags, ["personal_only"], "after setting {password}");
        uses += 1;
        assert_eq!(break_glass_uses(&app, &mailer).await, uses, "{password}");
        login
    };
    let session = restricted_login(PASSWORD).await;

    let changed = post_bearer(
        &app,
        "/v1/password/change",
        &token(&session),
        json!({"current": PASSWORD, "new": "another password"}),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    restricted_login("another password").await;

    app.post("/v1/password-reset/start", json!({"identifier": EMAIL}))
        .await;
    let link = delivered(&app, &mailer, EMAIL).await["token"].clone();
    let reset = app
        .post(
            "/v1/password-reset/complete",
            json!({"token": link, "password": "a fresh password"}),
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{:?}", reset.body);
    restricted_login("a fresh password").await;
}

// r[verify authn.login.rate-limit]
#[tokio::test(flavor = "multi_thread")]
async fn phone_code_guesses_count_toward_the_address_limit() {
    let app = TestApp::new().await;
    let guess = |peer: &str, n: usize| {
        let peer = peer.parse().unwrap();
        let app = &app;
        async move {
            app.send_from(
                Some(peer),
                Method::POST,
                "/v1/login/phone/complete",
                &[],
                Some(json!({"phone": format!("+4670{n:07}"), "code": "000000"})),
            )
            .await
        }
    };
    for n in 0..100 {
        assert_eq!(
            guess("203.0.113.9:1000", n).await.code(),
            "INVALID_CREDENTIALS"
        );
    }
    assert_eq!(guess("203.0.113.9:1001", 100).await.code(), "RATE_LIMITED");
    assert_eq!(
        guess("198.51.100.1:1000", 100).await.code(),
        "INVALID_CREDENTIALS",
        "other addresses are unaffected"
    );
}

// r[verify authn.login.rate-limit]
#[tokio::test(flavor = "multi_thread")]
async fn one_ipv6_network_cannot_spread_its_attempts_over_its_addresses() {
    let app = TestApp::new().await;
    let login = |peer: String, n: usize| {
        let peer = peer.parse().unwrap();
        let app = &app;
        async move {
            app.send_from(
                Some(peer),
                Method::POST,
                "/v1/login/password",
                &[],
                Some(json!({"identifier": format!("user{n}@example.com"), "password": "x"})),
            )
            .await
        }
    };
    for n in 0..100 {
        // A new address in the same /64 for every attempt.
        let peer = format!("[2001:db8:0:1::{n:x}]:1000");
        assert_eq!(login(peer, n).await.code(), "INVALID_CREDENTIALS");
    }
    let same = "[2001:db8:0:1:ffff::1]:1000".to_owned();
    assert_eq!(login(same, 100).await.code(), "RATE_LIMITED");
    let other = "[2001:db8:0:2::1]:1000".to_owned();
    assert_eq!(login(other, 100).await.code(), "INVALID_CREDENTIALS");
}

// r[verify authn.reset-password.token-first]
#[tokio::test(flavor = "multi_thread")]
async fn resets_without_a_usable_token_hash_nothing() {
    // No hashing slots: a request that reaches hashing never answers.
    let app = TestApp::with_auth(|auth| {
        auth.hashing_slots = konklav_server::HashingSlots::new(0, 8);
    })
    .await;
    let unknown = format!("{}.secret", uuid::Uuid::now_v7());
    for junk in ["junk", unknown.as_str()] {
        let reset = app.post(
            "/v1/password-reset/complete",
            json!({"token": junk, "password": "a fresh password"}),
        );
        let reset = tokio::time::timeout(std::time::Duration::from_secs(10), reset)
            .await
            .expect("the token is refused before the password is hashed");
        assert_eq!(reset.code(), "INVALID_CREDENTIALS", "{junk}");
    }
}

/// How many login attempts are recorded.
async fn login_attempts(app: &TestApp) -> i64 {
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }
    let mut conn = app.db.pool().get().await.unwrap();
    let counted: Count = diesel::sql_query("select count(*) as count from login_attempt")
        .get_result(&mut conn)
        .await
        .unwrap();
    counted.count
}

// r[verify authn.login.hashing-bound]
#[tokio::test(flavor = "multi_thread")]
async fn logins_beyond_the_hashing_queue_are_refused_at_once() {
    // No hashing slot and nowhere to wait for one.
    let app = TestApp::with_auth(|auth| {
        auth.hashing_slots = konklav_server::HashingSlots::new(0, 0);
    })
    .await;
    for (uri, body) in [
        (
            "/v1/login/password",
            json!({"identifier": EMAIL, "password": PASSWORD}),
        ),
        (
            "/v1/login/secret-key",
            json!({"key_id": "key", "secret": "secret"}),
        ),
    ] {
        let login = tokio::time::timeout(std::time::Duration::from_secs(10), app.post(uri, body))
            .await
            .expect("refused without waiting for a slot");
        assert_eq!(login.status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_eq!(login.code(), "OVERLOADED", "{uri}: {:?}", login.body);
    }
    assert_eq!(login_attempts(&app).await, 0, "nothing was tried");
}

// r[verify authn.login.hashing-bound]
#[tokio::test(flavor = "multi_thread")]
async fn a_login_waiting_for_a_hashing_slot_holds_no_database_connection() {
    // No hashing slot, so logins wait in the queue for good.
    let app = TestApp::with_auth(|auth| {
        auth.hashing_slots = konklav_server::HashingSlots::new(0, 8);
    })
    .await;
    let password = app.post(
        "/v1/login/password",
        json!({"identifier": EMAIL, "password": PASSWORD}),
    );
    let secret_key = app.post(
        "/v1/login/secret-key",
        json!({"key_id": "key", "secret": "secret"}),
    );
    // Both have counted their attempt once they wait for a slot.
    let idle = async {
        loop {
            let attempts = login_attempts(&app).await;
            let pool = app.state.pool.status();
            if attempts == 2 && pool.available == pool.size {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = password => panic!("no slot is free"),
        _ = secret_key => panic!("no slot is free"),
        idle = tokio::time::timeout(std::time::Duration::from_secs(10), idle) => {
            idle.expect("the waiting logins hand their connections back");
        }
    }
}

// r[verify authn.login.staged]
#[tokio::test(flavor = "multi_thread")]
async fn partial_sessions_cannot_use_the_relying_surface() {
    let app = TestApp::new().await;
    let service = app.service_token().await;
    let path = format!("/v1/entitlements/{}", app.verify(&service).await.sub);
    let served = app.with_bearer(Method::GET, &path, &service).await;
    assert_eq!(served.status, StatusCode::OK, "{:?}", served.body);
    {
        let mut conn = app.db.pool().get().await.unwrap();
        diesel::sql_query("update session set stage = 'partial'")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let refused = app.with_bearer(Method::GET, &path, &service).await;
    assert_eq!(refused.code(), "FORBIDDEN", "{:?}", refused.body);
}

// r[verify authn.credential.own-listing]
#[tokio::test(flavor = "multi_thread")]
async fn a_subject_lists_what_its_credentials_sign_in_with() {
    let app = TestApp::new().await;
    app.human(EMAIL, PASSWORD).await;
    let login = app.login(EMAIL, PASSWORD).await;
    let access = login.body["access_token"].as_str().unwrap().to_owned();

    let listed = app
        .with_bearer(Method::GET, "/v1/credentials", &access)
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let credentials = listed.body.as_array().unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0]["kind"], "password");
    assert_eq!(credentials[0]["email"], EMAIL);
    let fields: Vec<&str> = credentials[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        ["created_at", "email", "id", "kind", "mfa_factors_required"],
        "no secret or hash"
    );
    assert_eq!(credentials[0]["mfa_factors_required"], 0);

    let anonymous = app.send(Method::GET, "/v1/credentials", &[], None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}
