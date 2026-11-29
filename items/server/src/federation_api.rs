//! Federated login and linking through identity providers.
//!
//! 1. `start` (login) or `link` (a signed-in subject adding an account)
//!    keeps `state`, `nonce` and the PKCE verifier as a challenge, binds it
//!    to the browser with a cookie, and sends the browser to the provider.
//! 2. The provider redirects to `callback`, which consumes the challenge,
//!    exchanges the code, validates the ID token, adds the provider's
//!    userinfo claims and then either starts a session or links the
//!    account, redirecting to the return URL. Failures
//!    redirect there too, with an `error` parameter.

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use chrono::{Duration, Utc};
use diesel_async::AsyncConnection;
use konklav_authn::{generate_secret, hash_challenge_secret};
use konklav_core::{CredentialId, SubjectId};
use konklav_store::challenges::{self, Challenge, NewChallenge, Purpose};
use konklav_store::credentials::{
    self, CredentialData, CredentialKind, FederatedData, NewCredential, federated_identifier,
};
use konklav_store::subjects::{self, SubjectKind, SubjectState};
use konklav_store::{Connection, StoreError, sessions::Stage};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::claim_mapping;
use crate::cookies::{Cookie, SameSite};
use crate::error::{ApiError, ErrorCode};
use crate::federation::{FederationError, LoginRequest, Provider, Provisioning};
use crate::subject_api::{self, Client, Started};
use crate::{AppState, BrowserSettings};

/// Binds a login to the browser that started it. Lax, because the
/// provider's redirect back is a cross-site navigation.
const STATE_COOKIE: Cookie = Cookie {
    name: "konklav_oidc",
    same_site: SameSite::Lax,
};
/// Carries a partial session's access token from the callback to the page,
/// when the provider's sign-ins need local MFA.
const PARTIAL_COOKIE: Cookie = Cookie {
    name: "konklav_partial",
    same_site: SameSite::Strict,
};
const LOGIN_MINUTES: i64 = 10;

/// The routes' `OpenAPI` description, for the subject-facing API document.
pub(crate) fn documented() -> utoipa_axum::router::OpenApiRouter<AppState> {
    use utoipa_axum::routes;
    utoipa_axum::router::OpenApiRouter::new()
        .routes(routes!(start))
        .routes(routes!(callback))
        .routes(routes!(take_partial))
        .routes(routes!(link))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login/oidc/{provider}/start", get(start))
        .route("/login/oidc/{provider}/callback", get(callback))
        .route("/login/oidc/partial", post(take_partial))
        .route("/credentials/oidc/{provider}/link", post(link))
}

#[derive(Serialize, Deserialize)]
struct Details {
    provider: String,
    nonce: String,
    code_verifier: String,
    return_to: String,
    /// The DPoP key the sign-in's session is bound to (`dpop_jkt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dpop_jkt: Option<String>,
}

fn provider<'a>(state: &'a AppState, id: &str) -> Result<&'a Provider, ApiError> {
    state
        .auth
        .identity_providers
        .get(id)
        .map(AsRef::as_ref)
        .ok_or_else(|| ApiError::not_found("identity provider"))
}

fn browser(state: &AppState) -> Result<&BrowserSettings, ApiError> {
    state
        .auth
        .browser
        .as_ref()
        .ok_or_else(|| ApiError::invalid_request("browser clients are not enabled"))
}

/// The requested return URL if it is one of the provider's, else the first.
fn return_to(provider: &Provider, requested: Option<&str>) -> Result<String, ApiError> {
    let urls = &provider.settings.return_urls;
    match requested {
        None => Ok(urls[0].clone()),
        Some(url) if urls.iter().any(|allowed| allowed == url) => Ok(url.to_owned()),
        Some(_) => Err(ApiError::invalid_request("return_to is not allowed")),
    }
}

fn state_cookie(browser: &BrowserSettings, value: &str, max_age: i64) -> HeaderValue {
    STATE_COOKIE.set_for(browser, value, max_age)
}

fn partial_cookie(browser: &BrowserSettings, value: &str, max_age: i64) -> HeaderValue {
    PARTIAL_COOKIE.set_for(browser, value, max_age)
}

/// Takes a federated sign-in's partial access token.
///
/// Hands the page the partial access token a federated sign-in left in the
/// `konklav_partial` cookie, once, so it can complete MFA with
/// `POST /v1/login/mfa` as after a password login. For browser clients:
/// the request must come from an allowed `Origin` and carry
/// `X-Konklav-Client`.
// r[impl federation.local-mfa]
#[utoipa::path(post, path = "/login/oidc/partial", operation_id = "federation_take_partial", tag = "federation",
    params(("X-Konklav-Client" = String, Header, description = "Required")),
    responses((status = 200, body = crate::issue::IssuedToken, description = "The partial session's access token; the cookie is cleared")))]
async fn take_partial(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let browser = subject_api::check_browser_request(&state.auth, &headers)?.clone();
    let token = PARTIAL_COOKIE
        .read(&headers, browser.secure_cookies)
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthenticated, "no partial sign-in"))?;
    let mut conn = state.pool.get().await?;
    let (_, session) = subject_api::verify_access_token(&state, &mut conn, &token).await?;
    if session.stage != Stage::Partial {
        return Err(ApiError::invalid_request("the session has no pending MFA"));
    }
    let token = crate::issue::access_token(&mut conn, &state.auth, &session).await?;
    let mut response = Json(token).into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, partial_cookie(&browser, "", 0));
    Ok(response)
}

/// Creates the login challenge and returns the provider URL and the
/// `state` the browser must bring back.
async fn begin(
    conn: &mut Connection,
    provider: &Provider,
    purpose: Purpose,
    subject: Option<SubjectId>,
    return_to: String,
    dpop_jkt: Option<String>,
) -> Result<(String, String), ApiError> {
    let id = uuid::Uuid::now_v7();
    let secret = generate_secret();
    let request = LoginRequest::generate();
    let details = Details {
        provider: provider.settings.id.clone(),
        nonce: request.nonce.clone(),
        code_verifier: request.code_verifier.clone(),
        return_to,
        dpop_jkt,
    };
    challenges::create(
        conn,
        NewChallenge {
            id,
            purpose,
            subject_id: subject,
            credential_id: None,
            mfa_factor_id: None,
            session_id: None,
            recipient: provider.settings.id.clone(),
            secret_hash: hash_challenge_secret(&id.to_string(), &secret),
            details: serde_json::to_value(&details).map_err(ApiError::internal)?,
            expires_at: Utc::now() + Duration::minutes(LOGIN_MINUTES),
        },
    )
    .await?;
    let state = format!("{id}.{secret}");
    let url = provider
        .authorization_url(&state, &request)
        .await
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))?;
    Ok((url, state))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct StartQuery {
    /// Where to send the browser afterwards: one of the provider's return
    /// URLs, the first if absent.
    return_to: Option<String>,
    /// The thumbprint of the DPoP key to bind the session to: a navigation
    /// can't carry a proof.
    dpop_jkt: Option<String>,
}

/// Signs in through an identity provider.
///
/// Starts an OpenID Connect authorization code flow (OpenID Connect Core
/// 3.1) with PKCE (RFC 7636) at the identity provider, or an OAuth 2.0 one
/// (RFC 6749 4.1) for providers without OpenID Connect: keeps `state`,
/// `nonce` and the PKCE verifier, binds them to the browser with a cookie,
/// and sends the browser to the provider. A browser navigates here; the
/// session it starts is a browser session.
#[utoipa::path(get, path = "/login/oidc/{provider}/start", operation_id = "federation_start", tag = "federation",
    params(("provider" = String, Path, description = "The identity provider's id"), StartQuery),
    responses(
        (status = 303, description = "To the identity provider",
            headers(("Location" = String, description = "The provider's authorization URL"))),
    ))]
async fn start(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<StartQuery>,
) -> Result<Response, ApiError> {
    let provider = provider(&state, &provider_id)?;
    let browser = browser(&state)?;
    let return_to = return_to(provider, query.return_to.as_deref())?;
    // r[impl session.dpop.bind]
    // r[impl session.dpop.required]
    let thumbprint = |jkt: &str| {
        jkt.len() == 43
            && jkt
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    match query.dpop_jkt.as_deref() {
        Some(jkt) if !thumbprint(jkt) => {
            return Err(ApiError::invalid_request(
                "dpop_jkt is not a key thumbprint",
            ));
        }
        None if browser.require_dpop => {
            return Err(ApiError::invalid_request(
                "browser sessions must be bound to a DPoP key: send dpop_jkt",
            ));
        }
        _ => {}
    }
    let mut conn = state.pool.get().await?;
    let (url, login) = begin(
        &mut conn,
        provider,
        Purpose::OidcLogin,
        None,
        return_to,
        query.dpop_jkt.clone(),
    )
    .await?;
    let mut response = Redirect::to(&url).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        state_cookie(browser, &login, LOGIN_MINUTES * 60),
    );
    Ok(response)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = FederationLinkRequest)]
struct LinkRequest {
    /// Where to send the browser afterwards: one of the provider's return
    /// URLs, the first if absent.
    return_to: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = FederationLinkStarted)]
struct LinkStarted {
    /// Where the browser goes next: the identity provider.
    authorization_url: String,
}

/// Links an identity provider's account.
///
/// For a signed-in subject adding an account at an identity provider as a
/// federated credential. Starts the provider's authorization code flow
/// (OpenID Connect Core 3.1, RFC 7636) bound to the browser by a cookie;
/// the browser then navigates to `authorization_url`, and the callback
/// links the account. For browser clients: the request must come from an
/// allowed `Origin` and carry `X-Konklav-Client`.
// r[impl federation.linking]
#[utoipa::path(post, path = "/credentials/oidc/{provider}/link", operation_id = "federation_link", tag = "federation",
    params(
        ("provider" = String, Path, description = "The identity provider's id"),
        ("X-Konklav-Client" = String, Header, description = "Required"),
    ),
    request_body = LinkRequest,
    security(("bearer" = [])),
    responses((status = 200, body = LinkStarted)))]
async fn link(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<LinkRequest>,
) -> Result<Response, ApiError> {
    let provider = provider(&state, &provider_id)?;
    let browser = subject_api::check_browser_request(&state.auth, &headers)?;
    let return_to = return_to(provider, body.return_to.as_deref())?;
    let mut conn = state.pool.get().await?;
    let (_, session) = subject_api::authenticate(&state, &mut conn, &headers).await?;
    if session.stage == Stage::Partial {
        return Err(ApiError::new(ErrorCode::Forbidden, "complete MFA first"));
    }
    let (url, login) = begin(
        &mut conn,
        provider,
        Purpose::OidcLink,
        Some(session.subject_id),
        return_to,
        None,
    )
    .await?;
    let mut response = Json(LinkStarted {
        authorization_url: url,
    })
    .into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        state_cookie(browser, &login, LOGIN_MINUTES * 60),
    );
    Ok(response)
}

/// The identity provider's authorization response (RFC 6749 4.1.2).
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct CallbackQuery {
    /// The `state` Konklav sent, which must match the browser's cookie.
    state: Option<String>,
    /// The authorization code.
    code: Option<String>,
    /// The provider's error, if it refused.
    error: Option<String>,
}

/// Why a federated login or link failed, as the `error` parameter of the
/// redirect back to the return URL.
#[derive(Clone, Copy, Debug)]
enum Failure {
    /// The provider reported an error, or couldn't be used.
    Provider,
    InvalidIdToken,
    RequirementsNotMet,
    /// No subject has this account, and the provider doesn't create them.
    NotLinked,
    /// The account is already linked to another subject.
    LinkedElsewhere,
}

impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::Provider => "provider_error",
            Self::InvalidIdToken => "invalid_id_token",
            Self::RequirementsNotMet => "requirements_not_met",
            Self::NotLinked => "account_not_linked",
            Self::LinkedElsewhere => "account_linked_elsewhere",
        }
    }
}

impl From<FederationError> for Failure {
    fn from(error: FederationError) -> Self {
        tracing::info!(%error, "federated login failed");
        match error {
            FederationError::Provider(_) => Self::Provider,
            FederationError::InvalidIdToken(_) => Self::InvalidIdToken,
            FederationError::RequirementsNotMet(_) => Self::RequirementsNotMet,
        }
    }
}

fn redirect(return_to: &str, param: (&str, &str), cookies: Vec<HeaderValue>) -> Response {
    let url = reqwest::Url::parse_with_params(return_to, [param])
        .map_or_else(|_| return_to.to_owned(), String::from);
    // 303 so the return page is fetched with GET.
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, url)]).into_response();
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

/// Finds and consumes the challenge `state` names, checking that this
/// browser started it.
async fn take_challenge(
    conn: &mut Connection,
    browser: &BrowserSettings,
    headers: &HeaderMap,
    provider_id: &str,
    state: Option<&str>,
) -> Result<(Challenge, Details), ApiError> {
    let invalid = || ApiError::invalid_request("unknown, expired or foreign login state");
    let state = state.ok_or_else(invalid)?;
    let cookie = STATE_COOKIE
        .read(headers, browser.secure_cookies)
        .ok_or_else(invalid)?;
    if !bool::from(cookie.as_bytes().ct_eq(state.as_bytes())) {
        return Err(invalid());
    }
    let (id, secret) = state.split_once('.').ok_or_else(invalid)?;
    let id: uuid::Uuid = id.parse().map_err(|_| invalid())?;
    let challenge = challenges::get(conn, id).await.map_err(|_| invalid())?;
    let matches: bool = hash_challenge_secret(&id.to_string(), secret)
        .ct_eq(&challenge.secret_hash)
        .into();
    let purpose_ok = [Purpose::OidcLogin.as_str(), Purpose::OidcLink.as_str()]
        .contains(&challenge.purpose.as_str());
    if !matches || !purpose_ok || !challenge.is_usable(Utc::now()) {
        return Err(invalid());
    }
    let details: Details =
        serde_json::from_value(challenge.details.clone()).map_err(|_| invalid())?;
    if details.provider != provider_id || !challenges::consume(conn, id, Utc::now()).await? {
        return Err(invalid());
    }
    Ok((challenge, details))
}

/// Completes a sign-in through an identity provider.
///
/// The redirect URI the identity provider sends the browser back to (RFC
/// 6749 4.1.2). Konklav checks `state` against the browser's cookie,
/// exchanges the code with PKCE, validates the ID token (OpenID Connect
/// Core 3.1.3.7), adds the provider's userinfo claims and then starts a
/// browser session or links the account. It redirects to the return URL
/// with `signed_in=true` (the refresh token in its cookie),
/// `signed_in=mfa_required` (see `POST /v1/login/oidc/partial`),
/// `linked=true`, or `error`: `provider_error`, `invalid_id_token`,
/// `requirements_not_met`, `account_not_linked` or
/// `account_linked_elsewhere`.
// r[impl federation.session]
#[utoipa::path(get, path = "/login/oidc/{provider}/callback", operation_id = "federation_callback", tag = "federation",
    params(("provider" = String, Path, description = "The identity provider's id"), CallbackQuery),
    responses(
        (status = 303, description = "To the return URL",
            headers(("Location" = String, description = "The return URL with `signed_in`, `linked` or `error`"))),
    ))]
async fn callback(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let provider = provider(&state, &provider_id)?;
    let browser = browser(&state)?;
    let mut conn = state.pool.get().await?;
    let (challenge, details) = take_challenge(
        &mut conn,
        browser,
        &headers,
        &provider_id,
        query.state.as_deref(),
    )
    .await?;
    let clear = state_cookie(browser, "", 0);
    let outcome = finish(&state, &mut conn, provider, &challenge, &details, &query).await;
    Ok(match outcome {
        Ok((param, mut cookies)) => {
            cookies.push(clear);
            redirect(&details.return_to, param, cookies)
        }
        Err(failure) => redirect(&details.return_to, ("error", failure.code()), vec![clear]),
    })
}

async fn finish(
    state: &AppState,
    conn: &mut Connection,
    provider: &Provider,
    challenge: &Challenge,
    details: &Details,
    query: &CallbackQuery,
) -> Result<((&'static str, &'static str), Vec<HeaderValue>), Failure> {
    if let Some(error) = &query.error {
        tracing::info!(provider = %provider.settings.id, %error, "identity provider refused the login");
        return Err(Failure::Provider);
    }
    let code = query.code.as_deref().ok_or(Failure::Provider)?;
    let request = LoginRequest {
        nonce: details.nonce.clone(),
        code_verifier: details.code_verifier.clone(),
    };
    let claims = provider.sign_in(code, &request).await?;
    let identifier = federated_identifier(&provider.settings.id, &claims.sub);
    let existing = credentials::find_active(conn, CredentialKind::Federated, &identifier)
        .await
        .map_err(|_| Failure::Provider)?;

    if challenge.purpose == Purpose::OidcLink.as_str() {
        let subject = challenge.subject_id.ok_or(Failure::Provider)?;
        match existing {
            Some(credential) if credential.subject_id != subject => {
                return Err(Failure::LinkedElsewhere);
            }
            Some(_) => {}
            None => {
                credentials::insert(
                    conn,
                    NewCredential {
                        id: CredentialId::new_v7(),
                        subject_id: subject,
                        identifier,
                        data: CredentialData::Federated(FederatedData {
                            provider: provider.settings.id.clone(),
                            subject: claims.sub.clone(),
                            email: claims.email.clone(),
                            email_verified: claims.email_verified,
                        }),
                        // r[impl federation.local-mfa]
                        mfa_factors_required: provider.settings.local_mfa_factors,
                        replaces: None,
                        metadata: konklav_store::metadata::empty(),
                    },
                )
                .await
                .map_err(|_| Failure::LinkedElsewhere)?;
            }
        }
        return Ok((("linked", "true"), Vec::new()));
    }

    let credential = match existing {
        Some(credential) => credential,
        None => provision(conn, provider, &claims, identifier)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "provisioning a federated subject failed");
                Failure::Provider
            })?
            .ok_or(Failure::NotLinked)?,
    };
    let subject = subjects::get(conn, credential.subject_id)
        .await
        .map_err(|_| Failure::NotLinked)?;
    if subject.state != SubjectState::Active || subject.kind != SubjectKind::Human {
        return Err(Failure::NotLinked);
    }
    let desired = claim_mapping::evaluate(&provider.settings.grants, &claims.raw);
    conn.transaction::<_, StoreError, _>(async |conn| {
        claim_mapping::apply(conn, &provider.settings.id, subject.id, &desired).await
    })
    .await
    .map_err(|error| {
        tracing::warn!(%error, "applying claim mapping failed");
        Failure::Provider
    })?;
    // r[impl federation.session-lifetime]
    let lifetime = provider
        .settings
        .session_lifetime
        .unwrap_or(state.auth.session_lifetime);
    let Started {
        session, refresh, ..
    } = subject_api::create_session(
        state,
        conn,
        &credential,
        provider.methods(&claims),
        Client::Browser,
        &[],
        lifetime,
        details.dpop_jkt.clone(),
    )
    .await
    .map_err(|_| Failure::Provider)?;
    let session = match provider.passed_claims(&claims) {
        Some(passed) => konklav_store::sessions::set_identity_claims(conn, session.id, &passed)
            .await
            .map_err(|_| Failure::Provider)?,
        None => session,
    };
    signed_in(state, conn, &session, &refresh).await
}

/// The redirect parameter and cookies for a new federated session. One
/// that still needs MFA gets no refresh token: the page picks its partial
/// access token up from `POST /v1/login/oidc/partial`.
async fn signed_in(
    state: &AppState,
    conn: &mut Connection,
    session: &konklav_store::sessions::Session,
    refresh: &konklav_authn::RefreshToken,
) -> Result<((&'static str, &'static str), Vec<HeaderValue>), Failure> {
    let browser = state.auth.browser.as_ref().ok_or(Failure::Provider)?;
    if session.stage == Stage::Partial {
        let token = crate::issue::access_token(conn, &state.auth, session)
            .await
            .map_err(|_| Failure::Provider)?;
        let max_age = state.auth.access_ttl.num_seconds();
        return Ok((
            ("signed_in", "mfa_required"),
            vec![partial_cookie(browser, &token.access_token, max_age)],
        ));
    }
    let max_age = (session.expires_at - Utc::now()).num_seconds();
    Ok((
        ("signed_in", "true"),
        subject_api::refresh_cookies(browser, refresh.as_str(), max_age),
    ))
}

/// A subject for an account nobody linked yet, if the provider's policy
/// allows one: the subject whose login identifier is the account's verified
/// email, in a domain the provider may link, or else a new subject when the
/// provider creates them. Both kinds of failure look the same to the
/// browser, so existing identifiers aren't revealed.
// r[impl federation.provisioning]
// r[impl federation.linking]
async fn provision(
    conn: &mut Connection,
    provider: &Provider,
    claims: &crate::federation::IdClaims,
    identifier: String,
) -> Result<Option<credentials::Credential>, StoreError> {
    let settings = &provider.settings;
    conn.transaction::<_, StoreError, _>(async |conn| {
        let mut subject = None;
        if let (Some(email), Some(true)) = (&claims.email, claims.email_verified) {
            let domain = email.rsplit_once('@').map(|(_, d)| d.to_lowercase());
            if domain.is_some_and(|d| settings.link_verified_email_domains.contains(&d)) {
                for kind in [CredentialKind::Password, CredentialKind::EmailLink] {
                    if let Some(found) = credentials::find_active(conn, kind, email).await? {
                        subject = Some(found.subject_id);
                        break;
                    }
                }
            }
        }
        if subject.is_none() && settings.provisioning == Provisioning::Create {
            let id = SubjectId::new_v7();
            subjects::create(conn, id, SubjectKind::Human).await?;
            subject = Some(id);
        }
        let Some(subject) = subject else {
            return Ok(None);
        };
        let credential = credentials::insert(
            conn,
            NewCredential {
                id: CredentialId::new_v7(),
                subject_id: subject,
                identifier,
                data: CredentialData::Federated(FederatedData {
                    provider: settings.id.clone(),
                    subject: claims.sub.clone(),
                    email: claims.email.clone(),
                    email_verified: claims.email_verified,
                }),
                mfa_factors_required: settings.local_mfa_factors,
                replaces: None,
                metadata: konklav_store::metadata::empty(),
            },
        )
        .await?;
        Ok(Some(credential))
    })
    .await
}
