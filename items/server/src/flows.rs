//! Subject-facing flows beyond password login: MFA enrollment and
//! verification, step-up, passwordless login (magic links, phone codes),
//! password reset and change, and impersonation.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use diesel_async::AsyncConnection;
use konklav_authn::{
    PasswordCheck, RefreshToken, TotpSecret, generate_code, generate_secret, hash_challenge_secret,
    verify_totp,
};
use konklav_core::{CredentialId, Cursor, SessionId, SubjectId};
use konklav_store::challenges::{self, NewChallenge, Purpose};
use konklav_store::credentials::{
    self, Credential, CredentialData, CredentialKind, NewCredential, PasswordData,
};
use konklav_store::mfa::{self, EmailCodeData, Factor, FactorData, FactorKind, TotpData};
use konklav_store::sessions::{self, ClientKind, NewSession, Session, SessionFilter, Stage};
use konklav_store::subjects::{self, SubjectKind, SubjectState};
use konklav_store::{Connection, StoreError, events, login_attempts, memberships, tenants};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::client_address::ClientAddress;
use crate::error::{ApiError, ApiJson, ErrorCode};
use crate::issue::{self, IssuedToken};
use crate::rate_limits::RateLimits;
use crate::subject_api::{
    SessionRequest, authenticate, begin_attempt, check_browser_request, refresh_cookies,
    refuse_impersonation, require_recent, session_ended, start_passwordless_session, with_cookies,
};
use crate::{AppState, capabilities, dpop, pacing, passkeys_api};

/// The routes' `OpenAPI` description, for the subject-facing API document.
pub(crate) fn documented() -> utoipa_axum::router::OpenApiRouter<AppState> {
    use utoipa_axum::routes;
    utoipa_axum::router::OpenApiRouter::new()
        .routes(routes!(complete_mfa))
        .routes(routes!(step_up))
        .routes(routes!(start_email_link))
        .routes(routes!(complete_email_link))
        .routes(routes!(start_phone))
        .routes(routes!(complete_phone))
        .routes(routes!(start_reset))
        .routes(routes!(complete_reset))
        .routes(routes!(change_password))
        .routes(routes!(list_factors))
        .routes(routes!(list_own_credentials))
        .routes(routes!(enroll_totp))
        .routes(routes!(enroll_email))
        .routes(routes!(activate_factor))
        .routes(routes!(send_factor_code))
        .routes(routes!(remove_factor))
        .routes(routes!(impersonate))
}

pub fn routes(state: &AppState) -> Router<AppState> {
    let paced = Router::new()
        .route("/login/mfa", post(complete_mfa))
        .route("/step-up", post(step_up))
        .route("/login/email-link/start", post(start_email_link))
        .route("/login/email-link/complete", post(complete_email_link))
        .route("/login/phone/start", post(start_phone))
        .route("/login/phone/complete", post(complete_phone))
        .route("/password-reset/start", post(start_reset))
        .route("/password-reset/complete", post(complete_reset))
        .route("/password/change", post(change_password))
        .route_layer(middleware::from_fn_with_state(state.clone(), pacing::pace));
    Router::new()
        .merge(paced)
        .route("/mfa", get(list_factors))
        .route("/credentials", get(list_own_credentials))
        .route("/mfa/totp", post(enroll_totp))
        .route("/mfa/email", post(enroll_email))
        .route("/mfa/{id}/activate", post(activate_factor))
        .route("/mfa/{id}/send", post(send_factor_code))
        .route("/mfa/{id}", delete(remove_factor))
        .route("/impersonate", post(impersonate))
}

const CODE_TTL_MINUTES: i64 = 10;
const LINK_TTL_MINUTES: i64 = 15;
const IMPERSONATION_MINUTES: i64 = 60;

/// The request was taken; whatever it sends goes out of band.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = ChallengeAccepted)]
struct Accepted {}

fn accepted() -> Response {
    (StatusCode::ACCEPTED, Json(Accepted {})).into_response()
}

/// Treats a send refused by the rate limit as done. Starts for unknown
/// identifiers send nothing and are always accepted, so refusing a known
/// one would reveal that it exists.
// r[impl platform.error.no-enumeration]
fn quietly_limited(error: ApiError) -> Result<(), ApiError> {
    if error.code == ErrorCode::RateLimited {
        Ok(())
    } else {
        Err(error)
    }
}

fn invalid_code() -> ApiError {
    ApiError::new(ErrorCode::InvalidCredentials, "invalid or expired code")
}

/// Emits a `delivery.requested` event; the relying system sends it.
// r[impl challenge.delivery.event]
async fn request_delivery(
    conn: &mut Connection,
    channel: &str,
    recipient: &str,
    purpose: &str,
    subject: Option<SubjectId>,
    material: serde_json::Value,
    expires_at: chrono::DateTime<Utc>,
) -> Result<Cursor, ApiError> {
    Ok(events::append(
        conn,
        "delivery.requested",
        serde_json::json!({
            "channel": channel,
            "recipient": recipient,
            "purpose": purpose,
            "subject": subject,
            "material": material,
            "expires_at": expires_at.timestamp(),
        }),
    )
    .await?)
}

/// Creates a challenge and its delivery, unless the recipient has had too
/// many recently. Returns the secret.
#[allow(clippy::too_many_arguments)]
async fn issue_challenge(
    conn: &mut Connection,
    limits: &RateLimits,
    purpose: Purpose,
    channel: &str,
    recipient: &str,
    secret: String,
    ttl: Duration,
    link: Option<&str>,
    fill: impl FnOnce(&mut NewChallenge),
) -> Result<(), ApiError> {
    let now = Utc::now();
    let id = uuid::Uuid::now_v7();
    let mut new = NewChallenge {
        id,
        purpose,
        subject_id: None,
        credential_id: None,
        mfa_factor_id: None,
        session_id: None,
        recipient: recipient.to_owned(),
        secret_hash: hash_challenge_secret(&id.to_string(), &secret),
        details: serde_json::json!({}),
        expires_at: now + ttl,
    };
    fill(&mut new);
    // An MFA factor's address is whatever its subject entered, so other
    // subjects' factors for the same address must not use up its sends.
    let counted = match purpose {
        Purpose::MfaEmailCode => new.subject_id,
        _ => None,
    };
    // r[impl challenge.send-limit]
    for window in &limits.codes_sent {
        let since = now - window.duration();
        if challenges::count_since(conn, purpose, recipient, counted, since).await? >= window.limit
        {
            return Err(ApiError::new(
                ErrorCode::RateLimited,
                "too many requests; try again later",
            ));
        }
    }
    let subject = new.subject_id;
    let expires_at = new.expires_at;
    challenges::create(conn, new).await?;
    let material = match link {
        Some(_) => serde_json::json!({"token": format!("{id}.{secret}")}),
        None => serde_json::json!({"code": secret}),
    };
    request_delivery(
        conn,
        channel,
        recipient,
        purpose.as_str(),
        subject,
        material,
        expires_at,
    )
    .await?;
    Ok(())
}

/// Parses `<challenge id>.<secret>` link tokens.
fn parse_link(token: &str) -> Option<(uuid::Uuid, &str)> {
    let (id, secret) = token.split_once('.')?;
    Some((id.parse().ok()?, secret))
}

/// Verifies a link token for `purpose` without consuming it: the token
/// names a usable challenge and carries its secret.
async fn check_link(
    conn: &mut Connection,
    purpose: Purpose,
    token: &str,
) -> Result<challenges::Challenge, ApiError> {
    let (id, secret) = parse_link(token).ok_or_else(invalid_code)?;
    let challenge = challenges::get(conn, id)
        .await
        .map_err(|_| invalid_code())?;
    let matches: bool = hash_challenge_secret(&id.to_string(), secret)
        .ct_eq(&challenge.secret_hash)
        .into();
    if challenge.purpose != purpose.as_str() || !challenge.is_usable(Utc::now()) || !matches {
        return Err(invalid_code());
    }
    Ok(challenge)
}

/// Verifies a link token for `purpose` and consumes it.
async fn redeem_link(
    conn: &mut Connection,
    purpose: Purpose,
    token: &str,
) -> Result<challenges::Challenge, ApiError> {
    let challenge = check_link(conn, purpose, token).await?;
    if !challenges::consume(conn, challenge.id, Utc::now()).await? {
        return Err(invalid_code());
    }
    Ok(challenge)
}

/// Verifies a code for the newest challenge of `purpose` sent to
/// `recipient`, counting the attempt, and consumes it.
async fn redeem_code(
    conn: &mut Connection,
    purpose: Purpose,
    recipient: &str,
    code: &str,
    factor: Option<uuid::Uuid>,
) -> Result<challenges::Challenge, ApiError> {
    let now = Utc::now();
    // r[impl authn.mfa.factor-codes]
    let challenge = challenges::latest(conn, purpose, recipient, factor, now)
        .await?
        .ok_or_else(invalid_code)?;
    let challenge = challenges::record_attempt(conn, challenge.id).await?;
    let matches: bool = hash_challenge_secret(&challenge.id.to_string(), code)
        .ct_eq(&challenge.secret_hash)
        .into();
    if !challenge.is_usable(now) && challenge.attempts > challenge.max_attempts {
        return Err(invalid_code());
    }
    if !matches
        || challenge.attempts > challenge.max_attempts
        || !challenges::consume(conn, challenge.id, now).await?
    {
        return Err(invalid_code());
    }
    Ok(challenge)
}

// --- MFA ----------------------------------------------------------------------

/// An MFA factor as its subject sees it.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = OwnMfaFactor)]
struct FactorView {
    id: uuid::Uuid,
    kind: FactorKindView,
    /// Whether the factor has been activated; only active factors complete
    /// MFA or step-up.
    active: bool,
    created_at: chrono::DateTime<Utc>,
}

/// The kind of an MFA factor.
#[derive(Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OwnMfaFactorKind)]
enum FactorKindView {
    Totp,
    EmailCode,
}

impl From<FactorKind> for FactorKindView {
    fn from(kind: FactorKind) -> Self {
        match kind {
            FactorKind::Totp => Self::Totp,
            FactorKind::EmailCode => Self::EmailCode,
        }
    }
}

impl From<&Factor> for FactorView {
    fn from(factor: &Factor) -> Self {
        Self {
            id: factor.id,
            kind: factor.data.kind().into(),
            active: factor.active,
            created_at: factor.created_at,
        }
    }
}

/// Authenticates a full (non-partial) session.
async fn full_session(
    state: &AppState,
    conn: &mut Connection,
    headers: &HeaderMap,
) -> Result<Session, ApiError> {
    let (_, session) = authenticate(state, conn, headers).await?;
    if session.stage == Stage::Partial {
        return Err(ApiError::new(ErrorCode::Forbidden, "complete MFA first"));
    }
    Ok(session)
}

/// Authenticates a full session that may change the subject's own
/// authentication: not one started by impersonation.
pub(crate) async fn own_session(
    state: &AppState,
    conn: &mut Connection,
    headers: &HeaderMap,
) -> Result<Session, ApiError> {
    let session = full_session(state, conn, headers).await?;
    refuse_impersonation(&session)?;
    Ok(session)
}

/// [`own_session`] that authenticated recently, for changing factors.
// r[impl authn.mfa.management]
async fn recent_own_session(
    state: &AppState,
    conn: &mut Connection,
    headers: &HeaderMap,
) -> Result<Session, ApiError> {
    let session = own_session(state, conn, headers).await?;
    require_recent(&session)?;
    Ok(session)
}

/// A session that may enroll a TOTP factor: a recent own full session
/// ([`recent_own_session`]), or a partial one whose credential awaits MFA
/// setup.
// r[impl authn.mfa.setup]
// r[impl authn.mfa.partial-factors]
async fn enrolling_session(
    state: &AppState,
    conn: &mut Connection,
    headers: &HeaderMap,
) -> Result<Session, ApiError> {
    let (_, session) = authenticate(state, conn, headers).await?;
    if session.stage != Stage::Partial {
        refuse_impersonation(&session)?;
        require_recent(&session)?;
        return Ok(session);
    }
    if awaits_setup(conn, &session).await? {
        Ok(session)
    } else {
        Err(ApiError::new(ErrorCode::Forbidden, "complete MFA first"))
    }
}

/// Whether the credential `session` signed in with awaits MFA setup.
// r[impl authn.mfa.setup]
async fn awaits_setup(conn: &mut Connection, session: &Session) -> Result<bool, ApiError> {
    let Some(id) = session.credential_id else {
        return Ok(false);
    };
    let credential = credentials::get(conn, id).await?;
    Ok(credential.is_active() && credential.mfa_setup_pending)
}

/// Lists MFA factors.
///
/// The caller's subject's factors. A partial session sees only the active
/// ones, to pick one for completing login.
// r[impl authn.mfa.partial-factors]
#[utoipa::path(get, path = "/mfa", operation_id = "list_mfa_factors", tag = "mfa",
    security(("bearer" = [])),
    responses((status = 200, body = Vec<FactorView>)))]
async fn list_factors(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<FactorView>>, ApiError> {
    let mut conn = state.pool.get().await?;
    let (_, session) = authenticate(&state, &mut conn, &headers).await?;
    let partial = session.stage == Stage::Partial;
    let factors = mfa::list(&mut conn, session.subject_id).await?;
    Ok(Json(
        factors
            .iter()
            .filter(|factor| !partial || factor.active)
            .map(FactorView::from)
            .collect(),
    ))
}

/// A credential as its subject sees it: what it signs in with, never its
/// secret.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = OwnCredential)]
struct OwnCredentialView {
    id: CredentialId,
    kind: konklav_api::CredentialKind,
    created_at: chrono::DateTime<Utc>,
    /// How many MFA factors signing in with it requires.
    mfa_factors_required: i16,
    /// The address a password or email-link credential signs in with, or
    /// the one a federated credential's provider gave.
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    /// The number a phone-code credential signs in with.
    #[serde(skip_serializing_if = "Option::is_none")]
    phone: Option<String>,
    /// The identity provider of a federated credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
}

impl From<&Credential> for OwnCredentialView {
    fn from(credential: &Credential) -> Self {
        let (mut email, mut phone, mut provider) = (None, None, None);
        match &credential.data {
            CredentialData::Federated(data) => {
                provider = Some(data.provider.clone());
                email.clone_from(&data.email);
            }
            _ => match credential.kind() {
                CredentialKind::Password | CredentialKind::EmailLink => {
                    email = Some(credential.identifier.clone());
                }
                CredentialKind::PhoneOtp => phone = Some(credential.identifier.clone()),
                _ => {}
            },
        }
        Self {
            id: credential.id,
            kind: crate::transport::credential_kind(credential.kind()),
            created_at: credential.created_at,
            mfa_factors_required: credential.mfa_factors_required,
            email,
            phone,
            provider,
        }
    }
}

/// Lists the caller's credentials.
///
/// The caller's subject's active credentials, with what each signs in
/// with: an email address, a phone number, or an identity provider. Never
/// a secret. Needs a full session.
// r[impl authn.credential.own-listing]
#[utoipa::path(get, path = "/credentials", operation_id = "list_own_credentials", tag = "credentials",
    security(("bearer" = [])),
    responses((status = 200, body = Vec<OwnCredentialView>)))]
async fn list_own_credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<OwnCredentialView>>, ApiError> {
    let mut conn = state.pool.get().await?;
    let session = full_session(&state, &mut conn, &headers).await?;
    let credentials = credentials::list_for_subject(&mut conn, session.subject_id).await?;
    Ok(Json(
        credentials
            .iter()
            .filter(|credential| credential.is_active())
            .map(OwnCredentialView::from)
            .collect(),
    ))
}

/// A new, inactive TOTP factor and its seed.
#[derive(Serialize, utoipa::ToSchema)]
struct TotpEnrollment {
    factor_id: uuid::Uuid,
    /// Base32 seed, shown once.
    secret: String,
    /// The seed as an `otpauth://` URI, for authenticator apps.
    uri: String,
}

/// Enrolls a TOTP factor.
///
/// Registers an inactive TOTP factor, its seed bound to it; activate it
/// with a code at `POST /v1/mfa/{id}/activate`. Needs a recent,
/// non-impersonated session, or a partial session whose credential awaits
/// MFA setup, which completes MFA with the new factor's code at
/// `POST /v1/login/mfa` instead.
// r[impl credential.mfa-seed.bound]
#[utoipa::path(post, path = "/mfa/totp", operation_id = "enroll_totp_factor", tag = "mfa",
    security(("bearer" = [])),
    responses((status = 200, body = TotpEnrollment)))]
async fn enroll_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TotpEnrollment>, ApiError> {
    let mut conn = state.pool.get().await?;
    let session = enrolling_session(&state, &mut conn, &headers).await?;
    let seed = TotpSecret::generate();
    let id = uuid::Uuid::now_v7();
    let sealed = state
        .auth
        .secrets
        .encrypt_bound(&mfa::totp_binding(id, session.subject_id), seed.as_bytes())
        .map_err(ApiError::internal)?;
    let factor = mfa::create_with_id(
        &mut conn,
        id,
        session.subject_id,
        &FactorData::Totp(TotpData {
            key_id: sealed.key_id,
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext,
            last_step: None,
        }),
    )
    .await?;
    Ok(Json(TotpEnrollment {
        factor_id: factor.id,
        uri: seed.uri(
            &totp_issuer(&state.auth.issuer),
            &totp_account(&mut conn, &session).await?,
        ),
        secret: seed.to_base32(),
    }))
}

/// The name authenticator apps show a TOTP factor under: the issuer's host,
/// without its port, which reads better and keeps a colon out of the name.
fn totp_issuer(issuer: &str) -> String {
    reqwest::Url::parse(issuer)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| issuer.to_owned())
}

/// The account authenticator apps show a TOTP factor for: the email address
/// of the credential the session signed in with, else a verified one of the
/// subject's other credentials, else any; the subject's id without one.
async fn totp_account(conn: &mut Connection, session: &Session) -> Result<String, ApiError> {
    let all = credentials::list_for_subject(conn, session.subject_id).await?;
    let active = || all.iter().filter(|c| c.is_active());
    let email = active()
        .filter(|c| Some(c.id) == session.credential_id)
        .find_map(crate::oidc::email_of)
        .or_else(|| {
            active()
                .filter_map(crate::oidc::email_of)
                .find(|(_, verified)| *verified)
        })
        .or_else(|| active().find_map(crate::oidc::email_of));
    Ok(email.map_or_else(|| session.subject_id.to_string(), |(email, _)| email))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = EmailFactorEnrollment)]
struct EmailFactor {
    /// Where the factor's codes are sent.
    email: String,
}

/// Enrolls an email-code factor.
///
/// Registers an inactive email-code factor and sends a code to activate it
/// with at `POST /v1/mfa/{id}/activate`. Needs a recent, non-impersonated
/// session.
#[utoipa::path(post, path = "/mfa/email", operation_id = "enroll_email_factor", tag = "mfa",
    security(("bearer" = [])),
    request_body = EmailFactor,
    responses((status = 201, body = FactorView)))]
async fn enroll_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<EmailFactor>,
) -> Result<(StatusCode, Json<FactorView>), ApiError> {
    if !body.email.contains('@') {
        return Err(ApiError::invalid_request("email must be an email address"));
    }
    let mut conn = state.pool.get().await?;
    let session = recent_own_session(&state, &mut conn, &headers).await?;
    let factor = conn
        .transaction::<_, ApiError, _>(async |conn| {
            let factor = mfa::create(
                conn,
                session.subject_id,
                &FactorData::EmailCode(EmailCodeData {
                    email: body.email.clone(),
                }),
            )
            .await?;
            send_email_code(conn, &state.auth.rate_limits, &factor).await?;
            Ok(factor)
        })
        .await?;
    Ok((StatusCode::CREATED, Json(FactorView::from(&factor))))
}

async fn send_email_code(
    conn: &mut Connection,
    limits: &RateLimits,
    factor: &Factor,
) -> Result<(), ApiError> {
    let FactorData::EmailCode(data) = &factor.data else {
        return Err(ApiError::invalid_request(
            "only email factors are sent codes",
        ));
    };
    let subject = factor.subject_id;
    let id = factor.id;
    issue_challenge(
        conn,
        limits,
        Purpose::MfaEmailCode,
        "email",
        &data.email,
        generate_code(6),
        Duration::minutes(CODE_TTL_MINUTES),
        None,
        |new| {
            new.subject_id = Some(subject);
            new.mfa_factor_id = Some(id);
        },
    )
    .await
}

/// Checks a code against a factor, returning the `amr` value it proves.
async fn verify_factor(
    state: &AppState,
    conn: &mut Connection,
    factor: &Factor,
    code: &str,
) -> Result<&'static str, ApiError> {
    match &factor.data {
        FactorData::Totp(_) => {
            // The outcome is returned rather than raised, so that a failed
            // check is committed and counts.
            let outcome = conn
                .transaction::<_, ApiError, _>(async |conn| {
                    verify_totp_locked(state, conn, factor.id, code).await
                })
                .await?;
            outcome.map(|()| "otp")
        }
        FactorData::EmailCode(data) => {
            redeem_code(
                conn,
                Purpose::MfaEmailCode,
                &data.email,
                code,
                Some(factor.id),
            )
            .await?;
            Ok("eml")
        }
    }
}

/// Checks a TOTP code under a lock on its factor, so concurrent checks can
/// neither exceed the attempt limit nor accept one code twice. The outer
/// result is for database errors, the inner one for the check.
// r[impl authn.mfa.attempts]
async fn verify_totp_locked(
    state: &AppState,
    conn: &mut Connection,
    id: uuid::Uuid,
    code: &str,
) -> Result<Result<(), ApiError>, ApiError> {
    let factor = mfa::lock(conn, id).await?;
    let FactorData::Totp(data) = &factor.data else {
        return Ok(Err(invalid_code()));
    };
    let now = Utc::now();
    for window in &state.auth.rate_limits.totp_failures {
        let failures =
            login_attempts::totp_failures_since(conn, id, now - window.duration()).await?;
        if failures >= window.limit {
            return Ok(Err(ApiError::new(
                ErrorCode::RateLimited,
                "too many failed codes; try again later",
            )));
        }
    }
    let sealed = konklav_authn::EncryptedSecret {
        key_id: data.key_id.clone(),
        nonce: data.nonce.clone(),
        ciphertext: data.ciphertext.clone(),
    };
    let seed = state
        .auth
        .secrets
        .decrypt_bound(&factor.totp_binding(), &sealed)
        .map_err(ApiError::internal)?;
    let step = verify_totp(
        &TotpSecret::from_bytes(seed),
        code,
        now.timestamp(),
        data.last_step,
    );
    login_attempts::record_totp(conn, id, step.is_some()).await?;
    let Some(step) = step else {
        return Ok(Err(invalid_code()));
    };
    let mut updated = data.clone();
    updated.last_step = Some(step);
    mfa::set_data(conn, id, &FactorData::Totp(updated)).await?;
    Ok(Ok(()))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = MfaFactorActivation)]
struct Code {
    /// A code from the factor.
    code: String,
}

/// Activates an MFA factor.
///
/// Proves a code from a newly enrolled factor, which then completes MFA and
/// step-up. Needs a recent, non-impersonated session.
#[utoipa::path(post, path = "/mfa/{id}/activate", operation_id = "activate_mfa_factor", tag = "mfa",
    params(("id" = uuid::Uuid, Path, description = "The factor")),
    security(("bearer" = [])),
    request_body = Code,
    responses((status = 200, body = FactorView)))]
async fn activate_factor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
    ApiJson(body): ApiJson<Code>,
) -> Result<Json<FactorView>, ApiError> {
    let mut conn = state.pool.get().await?;
    let session = recent_own_session(&state, &mut conn, &headers).await?;
    let factor = mfa::get(&mut conn, session.subject_id, id)
        .await
        .map_err(|_| ApiError::not_found("factor"))?;
    verify_factor(&state, &mut conn, &factor, &body.code).await?;
    mfa::activate(&mut conn, id).await?;
    let factor = mfa::get(&mut conn, session.subject_id, id).await?;
    Ok(Json(FactorView::from(&factor)))
}

/// Sends an MFA code.
///
/// Sends a code for an email factor, during login (partial session) or
/// step-up. The relying system delivers it.
#[utoipa::path(post, path = "/mfa/{id}/send", operation_id = "send_mfa_code", tag = "mfa",
    params(("id" = uuid::Uuid, Path, description = "The email factor")),
    security(("bearer" = [])),
    responses((status = 202, body = Accepted)))]
async fn send_factor_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let (_, session) = authenticate(&state, &mut conn, &headers).await?;
    let factor = mfa::get(&mut conn, session.subject_id, id)
        .await
        .map_err(|_| ApiError::not_found("factor"))?;
    conn.transaction::<_, ApiError, _>(async |conn| {
        send_email_code(conn, &state.auth.rate_limits, &factor).await
    })
    .await?;
    Ok(accepted())
}

/// Whether a factor was removed.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = MfaFactorRemoved)]
struct FactorRemoved {
    /// False when the subject had no such factor, or it was already
    /// removed.
    removed: bool,
}

/// Removes an MFA factor.
///
/// Needs a recent, non-impersonated session.
#[utoipa::path(delete, path = "/mfa/{id}", operation_id = "remove_mfa_factor", tag = "mfa",
    params(("id" = uuid::Uuid, Path, description = "The factor")),
    security(("bearer" = [])),
    responses((status = 200, body = FactorRemoved)))]
async fn remove_factor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> Result<Json<FactorRemoved>, ApiError> {
    let mut conn = state.pool.get().await?;
    let session = recent_own_session(&state, &mut conn, &headers).await?;
    let removed = mfa::remove(&mut conn, session.subject_id, id).await?;
    Ok(Json(FactorRemoved { removed }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = MfaLogin)]
struct FactorCode {
    /// One of the subject's active factors.
    factor_id: uuid::Uuid,
    /// A code from that factor.
    code: String,
}

#[derive(Serialize)]
struct TokenBody {
    #[serde(flatten)]
    token: IssuedToken,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    cursor: Cursor,
}

/// Completes MFA.
///
/// Proves one factor in a partial session. Once the credential's required
/// number of factors is proven, the session becomes an identity session
/// and gets its refresh token: in the body for a native client, as a
/// cookie for a browser. Until then the new token is still `partial`.
/// A credential that awaits MFA setup may also prove one of its subject's
/// TOTP factors that isn't active yet, which the code then activates.
#[utoipa::path(post, path = "/login/mfa", operation_id = "complete_mfa", tag = "mfa",
    params(("X-Konklav-Client" = Option<String>, Header, description = "Required for a browser client's session")),
    security(("bearer" = [])),
    request_body = FactorCode,
    responses((status = 200, body = crate::subject_api::TokenResponse)))]
async fn complete_mfa(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<FactorCode>,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let (_, session) = authenticate(&state, &mut conn, &headers).await?;
    if session.stage != Stage::Partial {
        return Err(ApiError::invalid_request("the session has no pending MFA"));
    }
    // r[impl session.browser.mfa]
    let browser = match session.client_kind {
        ClientKind::Browser => Some(check_browser_request(&state.auth, &headers)?.clone()),
        ClientKind::Native => None,
    };
    let credential = credentials::get(&mut conn, session.credential()?).await?;
    // r[impl authn.mfa.setup]
    let setup = credential.is_active() && credential.mfa_setup_pending;
    let factor = mfa::get(&mut conn, session.subject_id, body.factor_id)
        .await
        .ok()
        .filter(|f| f.active || (setup && matches!(f.data, FactorData::Totp(_))))
        .ok_or_else(invalid_code)?;
    let amr = verify_factor(&state, &mut conn, &factor, &body.code).await?;
    if !factor.active {
        mfa::activate(&mut conn, factor.id).await?;
    }
    let required = usize::try_from(credential.mfa_factors_required)
        .unwrap_or(1)
        .max(1);
    let refresh = RefreshToken::generate(session.id);
    let (session, cursor) = sessions::verify_mfa_factor(
        &mut conn,
        session.id,
        &factor.id.to_string(),
        amr,
        required,
        &refresh.hash(),
    )
    .await
    .map_err(ended_if_gone)?;
    let token = issue::access_token(&mut conn, &state.auth, &session).await?;
    // Once MFA is done, browsers get the refresh token as a cookie and
    // native clients in the body.
    let done = session.stage != Stage::Partial;
    // From now on, the password alone adds no factors.
    // r[impl authn.mfa.setup]
    if done && setup {
        credentials::finish_mfa_setup(&mut conn, credential.id).await?;
    }
    let (refresh_token, cookies) = match &browser {
        Some(browser) if done => (
            None,
            refresh_cookies(
                browser,
                refresh.as_str(),
                (session.expires_at - Utc::now()).num_seconds(),
            ),
        ),
        None if done => (Some(refresh.as_str().to_owned()), Vec::new()),
        _ => (None, Vec::new()),
    };
    let body = TokenBody {
        token,
        refresh_token,
        cursor,
    };
    Ok(with_cookies(Json(body).into_response(), cookies))
}

/// A session that authenticated the request and is gone, or revoked, by
/// the time it is changed has ended: answered as such, not as a missing
/// resource.
fn ended_if_gone(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound => session_ended(),
        other => other.into(),
    }
}

/// What a step-up proves: `factor_id` and `code`, `password`, or
/// `ceremony` and `passkey`.
#[derive(Deserialize, utoipa::ToSchema)]
struct StepUpRequest {
    /// One of the subject's active MFA factors, with `code`.
    factor_id: Option<uuid::Uuid>,
    /// A code from `factor_id`.
    code: Option<String>,
    /// The subject's password.
    password: Option<String>,
    /// From `POST /v1/step-up/passkey/options`, with `passkey`.
    ceremony: Option<String>,
    /// The browser's WebAuthn assertion (`PublicKeyCredential`).
    #[schema(value_type = Option<Object>)]
    passkey: Option<webauthn_rs::prelude::PublicKeyCredential>,
}

/// Steps up.
///
/// Proves a factor, the password or a passkey again within the current
/// session, refreshing its authentication time, and returns a new access
/// token. A password guess counts toward the login rate limit.
#[utoipa::path(post, path = "/step-up", operation_id = "step_up", tag = "step-up",
    security(("bearer" = [])),
    request_body = StepUpRequest,
    responses((status = 200, body = crate::subject_api::TokenResponse)))]
async fn step_up(
    State(state): State<AppState>,
    address: ClientAddress,
    headers: HeaderMap,
    ApiJson(body): ApiJson<StepUpRequest>,
) -> Result<Json<TokenBody>, ApiError> {
    let mut conn = state.pool.get().await?;
    let session = full_session(&state, &mut conn, &headers).await?;
    let passkey = body.ceremony.zip(body.passkey);
    let amr: Vec<&str> = match (body.factor_id, body.code, body.password, passkey) {
        (Some(factor_id), Some(code), None, None) => {
            let factor = mfa::get(&mut conn, session.subject_id, factor_id)
                .await
                .ok()
                .filter(|f| f.active)
                .ok_or_else(invalid_code)?;
            vec![verify_factor(&state, &mut conn, &factor, &code).await?]
        }
        (None, None, Some(password), None) => {
            // No connection is held while the password is hashed.
            drop(conn);
            verify_password_of(&state, session.subject_id, &password, address).await?;
            conn = state.pool.get().await?;
            vec!["pwd"]
        }
        (None, None, None, Some((ceremony, passkey))) => {
            passkeys_api::verify_step_up(&state, &mut conn, &session, &ceremony, &passkey).await?;
            passkeys_api::PASSKEY_AMR.to_vec()
        }
        _ => {
            return Err(ApiError::invalid_request(
                "give either factor_id and code, password, or ceremony and passkey",
            ));
        }
    };
    let (session, cursor) = sessions::step_up(&mut conn, session.id, &amr).await?;
    let token = issue::access_token(&mut conn, &state.auth, &session).await?;
    Ok(Json(TokenBody {
        token,
        refresh_token: None,
        cursor,
    }))
}

/// The subject's active password credential, if `password` matches it.
///
/// It checks out its own database connections and holds none while it
/// waits for a hashing slot or hashes; callers must hold none either.
// r[impl authn.login.hashing-bound]
async fn verify_password_of(
    state: &AppState,
    subject: SubjectId,
    password: &str,
    address: ClientAddress,
) -> Result<Credential, ApiError> {
    // Taken first, so a check the queue has no place for counts nothing.
    let place = state.auth.hashing_place()?;
    let (attempt, credential) = {
        let mut conn = state.pool.get().await?;
        let credential = credentials::list_for_subject(&mut conn, subject)
            .await?
            .into_iter()
            .find(|c| c.is_active() && c.kind() == CredentialKind::Password)
            .ok_or_else(|| ApiError::new(ErrorCode::InvalidCredentials, "invalid credentials"))?;
        // Counts toward the login limit, so step-up and password change
        // can't be used to guess the password instead.
        let attempt = begin_attempt(
            &mut conn,
            &state.auth.rate_limits,
            CredentialKind::Password,
            &credential.identifier,
            address,
        )
        .await?;
        (attempt, credential)
    };
    let CredentialData::Password(data) = &credential.data else {
        unreachable!("filtered to passwords")
    };
    let (password, hash) = (password.to_owned(), data.hash.clone());
    let check = place
        .run(move |hasher| hasher.verify(&password, &hash))
        .await?;
    let matched = matches!(check, PasswordCheck::Match { .. });
    attempt
        .finish(&mut *state.pool.get().await?, matched)
        .await?;
    if matched {
        Ok(credential)
    } else {
        Err(ApiError::new(
            ErrorCode::InvalidCredentials,
            "invalid credentials",
        ))
    }
}

// --- Passwordless login -------------------------------------------------------

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = EmailLinkStart)]
struct StartEmailLink {
    /// The email-link credential's login identifier.
    email: String,
}

/// Sends a login link.
///
/// Sends a link to the address if it is an email-link credential's login
/// identifier. Always accepted, so the response reveals nothing about which
/// addresses exist.
#[utoipa::path(post, path = "/login/email-link/start", operation_id = "start_email_link_login", tag = "login",
    request_body = StartEmailLink,
    responses((status = 202, body = Accepted)))]
async fn start_email_link(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<StartEmailLink>,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let Some(credential) =
        credentials::find_active(&mut conn, CredentialKind::EmailLink, &body.email).await?
    else {
        return Ok(accepted());
    };
    conn.transaction::<_, ApiError, _>(async |conn| {
        issue_challenge(
            conn,
            &state.auth.rate_limits,
            Purpose::EmailLink,
            "email",
            &credential.identifier,
            generate_secret(),
            Duration::minutes(LINK_TTL_MINUTES),
            Some("link"),
            |new| {
                new.subject_id = Some(credential.subject_id);
                new.credential_id = Some(credential.id);
            },
        )
        .await
    })
    .await
    .or_else(quietly_limited)?;
    Ok(accepted())
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = EmailLinkLogin)]
struct CompleteLink {
    /// The token from the link.
    token: String,
    #[serde(flatten)]
    session: SessionRequest,
}

/// Signs in with a login link.
///
/// Redeems the link's token and starts a session. The request that redeems
/// the link says which client the session is for and which flags it
/// carries, not the one that asked for the link, because the link may be
/// opened in another browser or app. Restrictive flags only narrow a
/// session, so letting the redeeming client choose them gives it nothing
/// an unflagged login wouldn't; flags a session must always carry belong on
/// the credential.
// r[impl authn.login.session-request]
#[utoipa::path(post, path = "/login/email-link/complete", operation_id = "complete_email_link_login", tag = "login",
    params(("X-Konklav-Client" = Option<String>, Header, description = "Required from browser clients")),
    request_body = CompleteLink,
    responses((status = 200, body = crate::subject_api::TokenResponse, description = "Signed in; a browser client gets the refresh token as a cookie")))]
async fn complete_email_link(
    State(state): State<AppState>,
    dpop::Bound(dpop_jkt): dpop::Bound,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CompleteLink>,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let browser = body.session.check(&state, &mut conn, &headers).await?;
    let challenge = redeem_link(&mut conn, Purpose::EmailLink, &body.token).await?;
    let credential = challenge.credential_id.ok_or_else(invalid_code)?;
    let credential = credentials::get(&mut conn, credential).await?;
    start_passwordless_session(
        &state,
        &mut conn,
        &credential,
        "eml",
        &body.session,
        browser.as_ref(),
        dpop_jkt,
    )
    .await
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = PhoneCodeStart)]
struct StartPhone {
    /// The phone-code credential's login identifier.
    phone: String,
}

/// Sends a login code.
///
/// Sends a code by SMS if the number is a phone-code credential's login
/// identifier. Always accepted, so the response reveals nothing about which
/// numbers exist.
#[utoipa::path(post, path = "/login/phone/start", operation_id = "start_phone_login", tag = "login",
    request_body = StartPhone,
    responses((status = 202, body = Accepted)))]
async fn start_phone(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<StartPhone>,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let Some(credential) =
        credentials::find_active(&mut conn, CredentialKind::PhoneOtp, &body.phone).await?
    else {
        return Ok(accepted());
    };
    conn.transaction::<_, ApiError, _>(async |conn| {
        issue_challenge(
            conn,
            &state.auth.rate_limits,
            Purpose::PhoneCode,
            "sms",
            &credential.identifier,
            generate_code(6),
            Duration::minutes(CODE_TTL_MINUTES),
            None,
            |new| {
                new.subject_id = Some(credential.subject_id);
                new.credential_id = Some(credential.id);
            },
        )
        .await
    })
    .await
    .or_else(quietly_limited)?;
    Ok(accepted())
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = PhoneCodeLogin)]
struct CompletePhone {
    /// The number the code was sent to.
    phone: String,
    /// The code from the SMS.
    code: String,
    #[serde(flatten)]
    session: SessionRequest,
}

/// Signs in with a login code.
///
/// Redeems the code sent to the number and starts a session. A guess at a
/// code is a login attempt, counted against the phone number and the client
/// address like a guess at a password, whether or not the number has a code
/// outstanding.
// r[impl authn.login.session-request]
// r[impl authn.login.rate-limit]
#[utoipa::path(post, path = "/login/phone/complete", operation_id = "complete_phone_login", tag = "login",
    params(("X-Konklav-Client" = Option<String>, Header, description = "Required from browser clients")),
    request_body = CompletePhone,
    responses((status = 200, body = crate::subject_api::TokenResponse, description = "Signed in; a browser client gets the refresh token as a cookie")))]
async fn complete_phone(
    State(state): State<AppState>,
    dpop::Bound(dpop_jkt): dpop::Bound,
    address: ClientAddress,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CompletePhone>,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let browser = body.session.check(&state, &mut conn, &headers).await?;
    let recipient = credentials::normalize_identifier(&body.phone);
    let attempt = begin_attempt(
        &mut conn,
        &state.auth.rate_limits,
        CredentialKind::PhoneOtp,
        &recipient,
        address,
    )
    .await?;
    let redeemed = redeem_code(&mut conn, Purpose::PhoneCode, &recipient, &body.code, None).await;
    attempt.finish(&mut conn, redeemed.is_ok()).await?;
    let challenge = redeemed?;
    let credential =
        credentials::get(&mut conn, challenge.credential_id.ok_or_else(invalid_code)?).await?;
    start_passwordless_session(
        &state,
        &mut conn,
        &credential,
        "sms",
        &body.session,
        browser.as_ref(),
        dpop_jkt,
    )
    .await
}

// --- Passwords ------------------------------------------------------------------

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = PasswordResetStart)]
struct StartReset {
    /// The password credential's login identifier.
    identifier: String,
}

/// Sends a password reset link.
///
/// Sends a reset link by email if the identifier is a password credential's.
/// Always accepted, so the response reveals nothing about which identifiers
/// exist.
#[utoipa::path(post, path = "/password-reset/start", operation_id = "start_password_reset", tag = "passwords",
    request_body = StartReset,
    responses((status = 202, body = Accepted)))]
async fn start_reset(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<StartReset>,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let Some(credential) =
        credentials::find_active(&mut conn, CredentialKind::Password, &body.identifier).await?
    else {
        return Ok(accepted());
    };
    conn.transaction::<_, ApiError, _>(async |conn| {
        issue_challenge(
            conn,
            &state.auth.rate_limits,
            Purpose::ResetPassword,
            "email",
            &credential.identifier,
            generate_secret(),
            Duration::minutes(LINK_TTL_MINUTES),
            Some("link"),
            |new| {
                new.subject_id = Some(credential.subject_id);
                new.credential_id = Some(credential.id);
            },
        )
        .await
    })
    .await
    .or_else(quietly_limited)?;
    Ok(accepted())
}

const MIN_PASSWORD_LENGTH: usize = 8;

fn check_password(password: &str) -> Result<(), ApiError> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(ApiError::invalid_request(format!(
            "passwords need at least {MIN_PASSWORD_LENGTH} characters"
        )));
    }
    Ok(())
}

/// Replaces a password credential with a new one holding `hash`, which
/// keeps the old one's metadata and restrictions. Call it in a transaction,
/// so the new credential never exists without them.
// r[impl authn.password.restrictions-kept]
async fn replace_password(
    conn: &mut Connection,
    old: &Credential,
    hash: String,
) -> Result<Credential, ApiError> {
    credentials::revoke(conn, old.id, "replaced").await?;
    let new = credentials::insert(
        conn,
        NewCredential {
            id: CredentialId::new_v7(),
            subject_id: old.subject_id,
            identifier: old.identifier.clone(),
            data: CredentialData::Password(PasswordData { hash }),
            mfa_factors_required: old.mfa_factors_required,
            replaces: Some(old.id),
            // r[impl metadata.write.create]
            metadata: old.metadata.clone(),
        },
    )
    .await?;
    Ok(credentials::inherit_restrictions(conn, new.id, old).await?)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = PasswordResetCompletion)]
struct CompleteReset {
    /// The token from the reset link.
    token: String,
    /// The new password.
    password: String,
}

/// The event-feed position after a password change.
#[derive(Serialize, utoipa::ToSchema)]
struct PasswordChanged {
    /// The last event the change wrote, if any.
    cursor: Option<Cursor>,
}

/// Resets a password.
///
/// Sets a new password and ends every session of the subject. The token is
/// checked before the password is hashed, so only someone holding a usable
/// token can take a hashing slot, and again when it is consumed with the
/// change.
// r[impl authn.reset-password]
// r[impl authn.reset-password.token-first]
#[utoipa::path(post, path = "/password-reset/complete", operation_id = "complete_password_reset", tag = "passwords",
    request_body = CompleteReset,
    responses((status = 200, body = PasswordChanged)))]
async fn complete_reset(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<CompleteReset>,
) -> Result<Json<PasswordChanged>, ApiError> {
    check_password(&body.password)?;
    check_link(
        &mut *state.pool.get().await?,
        Purpose::ResetPassword,
        &body.token,
    )
    .await?;
    let password = body.password.clone();
    // No connection is held while the password is hashed.
    let hash = state
        .auth
        .hashing(move |hasher| hasher.hash(&password))
        .await?;
    let mut conn = state.pool.get().await?;
    let cursor = conn
        .transaction::<_, ApiError, _>(async |conn| {
            let challenge = redeem_link(conn, Purpose::ResetPassword, &body.token).await?;
            let old =
                credentials::get(conn, challenge.credential_id.ok_or_else(invalid_code)?).await?;
            if !old.is_active() {
                return Err(invalid_code());
            }
            replace_password(conn, &old, hash).await?;
            let filter = SessionFilter {
                subject: Some(old.subject_id),
                ..Default::default()
            };
            sessions::revoke(conn, &filter, None, "password_reset").await?;
            Ok(events::last_in_transaction(conn).await?)
        })
        .await?;
    Ok(Json(PasswordChanged { cursor }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = PasswordChange)]
struct ChangePassword {
    /// The current password.
    current: String,
    /// The new password.
    new: String,
}

/// Changes the password.
///
/// Replaces the caller's password credential, keeping the caller's session
/// and ending the subject's others. A wrong current password counts toward
/// the login rate limit. Not for impersonated sessions.
#[utoipa::path(post, path = "/password/change", operation_id = "change_password", tag = "passwords",
    security(("bearer" = [])),
    request_body = ChangePassword,
    responses((status = 200, body = PasswordChanged)))]
async fn change_password(
    State(state): State<AppState>,
    address: ClientAddress,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ChangePassword>,
) -> Result<Json<PasswordChanged>, ApiError> {
    check_password(&body.new)?;
    let session = own_session(&state, &mut *state.pool.get().await?, &headers).await?;
    // No connection is held while the passwords are hashed.
    let old = verify_password_of(&state, session.subject_id, &body.current, address).await?;
    let password = body.new.clone();
    let hash = state
        .auth
        .hashing(move |hasher| hasher.hash(&password))
        .await?;
    let mut conn = state.pool.get().await?;
    let cursor = conn
        .transaction::<_, ApiError, _>(async |conn| {
            let new = replace_password(conn, &old, hash).await?;
            sessions::move_to_credential(conn, session.id, new.id).await?;
            let filter = SessionFilter {
                subject: Some(session.subject_id),
                ..Default::default()
            };
            sessions::revoke(conn, &filter, Some(session.id), "password_changed").await?;
            Ok(events::last_in_transaction(conn).await?)
        })
        .await?;
    Ok(Json(PasswordChanged { cursor }))
}

// --- Impersonation --------------------------------------------------------------

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = ImpersonationRequest)]
struct Impersonate {
    /// The person to act as.
    subject: SubjectId,
    /// Optionally start directly in one of the target's tenants.
    tenant: Option<String>,
}

/// Impersonates a person.
///
/// Starts a time-bounded session as another active person, for a caller
/// with the impersonation capability. Its tokens carry the caller in `act`,
/// it keeps the caller's session flags, and it ends with the caller's
/// session. It gets no refresh token.
// r[impl authn.impersonation.actor-chain]
#[utoipa::path(post, path = "/impersonate", operation_id = "impersonate", tag = "impersonation",
    security(("bearer" = [])),
    request_body = Impersonate,
    responses((status = 200, body = crate::subject_api::TokenResponse)))]
async fn impersonate(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<Impersonate>,
) -> Result<Json<TokenBody>, ApiError> {
    let mut conn = state.pool.get().await?;
    let parent = own_session(&state, &mut conn, &headers).await?;
    capabilities::require(&mut conn, parent.subject_id, capabilities::IMPERSONATE).await?;
    let target = subjects::get(&mut conn, body.subject)
        .await
        .map_err(|_| ApiError::not_found("subject"))?;
    if target.state != SubjectState::Active
        || target.kind != SubjectKind::Human
        || target.id == parent.subject_id
    {
        return Err(ApiError::invalid_request(
            "only other active people can be impersonated",
        ));
    }
    let membership = match body.tenant.as_deref() {
        Some(reference) => {
            let no_membership =
                || ApiError::new(ErrorCode::Forbidden, "no active membership in that tenant");
            let tenant = crate::tenant_refs::resolve(&mut conn, reference)
                .await?
                .ok_or_else(no_membership)?;
            let membership = memberships::find_active(&mut conn, target.id, tenant)
                .await?
                .ok_or_else(no_membership)?;
            // The session keeps the caller's flags, and so their
            // confinements.
            // r[impl session.flags.confine.tenant]
            if !parent.flags.is_empty() {
                let tenant = tenants::get(&mut conn, tenant).await?;
                issue::check_confinement(&mut conn, &parent.flags, &tenant).await?;
            }
            Some(membership)
        }
        None => None,
    };
    let now = Utc::now();
    let id = SessionId::new_v7();
    let (session, _) = sessions::insert(
        &mut conn,
        // An impersonation session keeps the operator's binding.
        // r[impl session.dpop.bind]
        NewSession {
            dpop_jkt: parent.dpop_jkt.clone(),
            id,
            subject_id: target.id,
            // The impersonator's credential: the target's credentials were
            // never presented.
            credential_id: parent.credential()?,
            stage: Stage::Identity,
            client_kind: parent.client_kind,
            amr: parent.amr.clone(),
            auth_time: parent.auth_time,
            // The caller's restrictions hold for what it does as the
            // target too.
            // r[impl authn.impersonation.flags]
            flags: parent.flags.clone(),
            impersonator_subject_id: Some(parent.subject_id),
            parent_session_id: Some(parent.id),
            refresh_hash: RefreshToken::generate(id).hash(),
            expires_at: (now + Duration::minutes(IMPERSONATION_MINUTES)).min(parent.expires_at),
        },
    )
    .await?;
    let (session, cursor) = match membership {
        Some(membership) => {
            sessions::select_tenant(&mut conn, session.id, membership.tenant_id, membership.id)
                .await?
        }
        None => {
            let cursor = events::head(&mut conn).await?;
            (session, cursor)
        }
    };
    let token = issue::access_token(&mut conn, &state.auth, &session).await?;
    Ok(Json(TokenBody {
        token,
        refresh_token: None,
        cursor,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_revoked_under_a_request_has_ended() {
        assert_eq!(
            ended_if_gone(StoreError::NotFound).code,
            ErrorCode::SessionEnded
        );
        let other = ended_if_gone(StoreError::Conflict("taken".into()));
        assert_ne!(other.code, ErrorCode::SessionEnded);
    }
}
