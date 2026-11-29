//! `GET /v1/login/methods`: the interactive sign-in methods this instance
//! accepts, so a login application or relying system offers exactly those.
//! Anyone may read it, from any origin: it shows what any sign-in screen
//! shows anyway, and nothing of a provider's configuration.

use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::federation::Protocol;
use crate::{AppState, cors};

/// The routes' `OpenAPI` description, for the subject-facing API document.
pub(crate) fn documented() -> utoipa_axum::router::OpenApiRouter<AppState> {
    utoipa_axum::router::OpenApiRouter::new().routes(utoipa_axum::routes!(methods))
}

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/login/methods",
        get(methods)
            .options(cors::preflight)
            .layer(middleware::from_fn(cors::public)),
    )
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = LoginMethods)]
struct Methods {
    /// `POST /v1/login/password`, which every instance accepts.
    password: bool,
    /// `POST /v1/login/passkey`, when passkeys are configured.
    passkeys: bool,
    identity_providers: Vec<IdentityProvider>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = LoginMethodProvider)]
struct IdentityProvider {
    id: String,
    /// What to call it, as in "Continue with GitHub".
    name: String,
    /// `oidc` or `github`.
    kind: &'static str,
    /// Where to send the browser to sign in through it, with `return_to`
    /// (one of the provider's return URLs) and optionally `dpop_jkt`.
    start_url: String,
}

/// Lists the sign-in methods.
///
/// The interactive sign-in methods this instance accepts, so a login
/// application offers exactly those. Public, and readable from any origin.
// r[impl authn.login.offered]
#[utoipa::path(get, path = "/login/methods", operation_id = "login_methods", tag = "login",
    responses((status = 200, body = Methods)))]
async fn methods(State(state): State<AppState>) -> impl IntoResponse {
    let issuer = state.auth.issuer.trim_end_matches('/');
    let identity_providers = state
        .auth
        .identity_providers
        .iter()
        .map(|provider| {
            let settings = &provider.settings;
            IdentityProvider {
                id: settings.id.clone(),
                name: settings.name.clone().unwrap_or_else(|| settings.id.clone()),
                kind: match settings.protocol {
                    Protocol::Oidc => "oidc",
                    Protocol::GitHub(_) => "github",
                },
                start_url: format!("{issuer}/v1/login/oidc/{}/start", settings.id),
            }
        })
        .collect();
    (
        // Changes only with the configuration.
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        )],
        Json(Methods {
            password: true,
            passkeys: state.auth.passkeys.is_some(),
            identity_providers,
        }),
    )
}
