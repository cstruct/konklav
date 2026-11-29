//! The `OpenAPI` documents for the control-plane and relying surfaces.

use utoipa::openapi::extensions::ExtensionsBuilder;
use utoipa::openapi::path::{Operation, PathItem};
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::{ContentBuilder, Ref, ResponseBuilder};
use utoipa::{Modify, OpenApi};
use utoipa_axum::router::OpenApiRouter;

use crate::{
    AppState, access_requests, capabilities, control_api, federation_api, flows, invites,
    login_methods, native_handoff, oidc_api, passkeys_api, relying_api, subject_api,
};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Konklav control plane",
        description = "Every operation's `x-konklav-capability` names the capability its caller needs. The bootstrap token and `konklav:control:all` hold them all. A batch (`POST /v1/batch`) needs none of its own: each of its operations needs the capability it needs alone.",
    ),
    components(schemas(konklav_api::ErrorResponse)),
    security(("bearer" = [])),
)]
struct ControlPlaneDoc;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Konklav relying surface",
        description = "For relying systems, authenticated as service principals with an access token from `POST /v1/login/secret-key` on the subject-facing surface. Signing keys are at `/.well-known/jwks.json`, outside `/v1`. Event payloads are described in Konklav's change-feed reference.",
    ),
    components(schemas(konklav_api::ErrorResponse)),
    security(("bearer" = [])),
)]
struct RelyingDoc;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Konklav subject-facing surface",
        description = "For people and software signing in to Konklav and managing their own sessions. Operations that name the `bearer` scheme take a Konklav access token, under the `DPoP` scheme with a DPoP proof when the session is bound to a DPoP key. Browser clients use the refresh cookie instead of a refresh token and must send `Origin` and `X-Konklav-Client`. The OAuth 2.0 and OpenID Connect endpoints under `/v1/oauth2/` follow their RFCs; discovery at `/.well-known/openid-configuration` lists them.",
    ),
    components(schemas(konklav_api::ErrorResponse))
)]
struct SubjectDoc;

/// The login-request paths kept as deprecated aliases, and the paths they
/// stand for.
const DEPRECATED_ALIASES: [(&str, &str); 3] = [
    ("/v1/oauth2/login-requests/{id}", "/v1/login-requests/{id}"),
    (
        "/v1/oauth2/login-requests/{id}/accept",
        "/v1/login-requests/{id}/accept",
    ),
    (
        "/v1/oauth2/login-requests/{id}/reject",
        "/v1/login-requests/{id}/reject",
    ),
];

/// Adds what every operation of a document shares: bearer authentication
/// and the error envelope as the default response.
struct Shared;

impl Modify for Shared {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
        );

        let error = ResponseBuilder::new()
            .description("An error; branch on `error.code`")
            .content(
                "application/json",
                ContentBuilder::new()
                    .schema(Some(Ref::from_schema_name("ErrorResponse")))
                    .build(),
            )
            .build();
        for operation in openapi.paths.paths.values_mut().flat_map(operations) {
            operation
                .responses
                .responses
                .insert("default".into(), error.clone().into());
        }
    }
}

/// Every operation on a path.
fn operations(item: &mut PathItem) -> impl Iterator<Item = &mut Operation> {
    [
        &mut item.get,
        &mut item.put,
        &mut item.post,
        &mut item.delete,
        &mut item.patch,
    ]
    .into_iter()
    .flatten()
}

/// Records on each of a group's operations the capability its guard
/// requires, as `x-konklav-capability`.
// r[impl item.api.capabilities]
fn requires(mut group: OpenApiRouter<AppState>, capability: &str) -> OpenApiRouter<AppState> {
    for operation in group
        .get_openapi_mut()
        .paths
        .paths
        .values_mut()
        .flat_map(operations)
    {
        let extension = ExtensionsBuilder::new()
            .add("x-konklav-capability", capability)
            .build();
        operation
            .extensions
            .get_or_insert_with(Default::default)
            .merge(extension);
    }
    group
}

/// The control-plane surface's `OpenAPI` document, as pretty-printed JSON.
///
/// # Panics
///
/// Never: the document is built from types that always serialize.
// r[impl item.api.document]
#[must_use]
pub fn control_plane() -> String {
    let mut openapi = control_api::groups()
        .into_iter()
        .fold(
            OpenApiRouter::with_openapi(ControlPlaneDoc::openapi()),
            |doc, (group, capability)| doc.nest("/v1", requires(group, capability)),
        )
        // Any operator may send a batch; each operation needs its own.
        .nest("/v1", crate::batch_api::batch())
        .into_openapi();
    Shared.modify(&mut openapi);
    openapi.to_pretty_json().expect("the document serializes")
}

/// The relying surface's `OpenAPI` document, as pretty-printed JSON.
///
/// # Panics
///
/// Never: the document is built from types that always serialize.
// r[impl item.api.document]
#[must_use]
pub fn relying() -> String {
    let mut openapi = OpenApiRouter::with_openapi(RelyingDoc::openapi())
        .nest("/v1", relying_api::routes())
        .into_openapi();
    Shared.modify(&mut openapi);
    openapi.to_pretty_json().expect("the document serializes")
}

/// The subject-facing surface's `OpenAPI` document, as pretty-printed JSON.
///
/// The surface's routes are served by their own routers, with layers this
/// document doesn't describe; each module's `documented` router describes
/// the same routes from the handlers' `#[utoipa::path]`, and a test checks
/// the two name the same methods and paths.
///
/// # Panics
///
/// Never: the document is built from types that always serialize.
// r[impl item.api.document]
#[must_use]
pub fn subject() -> String {
    let documented = [
        subject_api::documented(),
        federation_api::documented(),
        oidc_api::documented(),
        native_handoff::documented(),
        flows::documented(),
        passkeys_api::documented(),
        invites::subject_documented(),
        access_requests::subject_documented(),
        login_methods::documented(),
        capabilities::documented(),
    ];
    let mut openapi = documented
        .into_iter()
        .fold(
            OpenApiRouter::with_openapi(SubjectDoc::openapi()),
            |doc, routes| doc.nest("/v1", routes),
        )
        .into_openapi();
    for (alias, path) in DEPRECATED_ALIASES {
        if let Some(item) = openapi.paths.paths.get(path) {
            let mut item = item.clone();
            for operation in operations(&mut item) {
                operation.deprecated = Some(utoipa::openapi::Deprecated::True);
                operation.operation_id = operation
                    .operation_id
                    .as_ref()
                    .map(|id| format!("{id}_deprecated_alias"));
            }
            openapi.paths.paths.insert(alias.to_owned(), item);
        }
    }
    Shared.modify(&mut openapi);
    openapi
        .components
        .get_or_insert_with(Default::default)
        .add_security_scheme(
            "refresh_cookie",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("konklav_refresh"))),
        );
    openapi.to_pretty_json().expect("the document serializes")
}

#[cfg(test)]
mod tests {
    /// The committed documents match the code. Rerun with
    /// `KONKLAV_UPDATE_OPENAPI=1` to rewrite them after an API change.
    // r[verify item.api.document]
    // r[verify item.api.schemas]
    #[test]
    fn committed_document_is_current() {
        for (file, generated) in [
            ("control-plane.json", super::control_plane()),
            ("relying.json", super::relying()),
            ("subject.json", super::subject()),
        ] {
            let committed = format!("{}/openapi/{file}", env!("CARGO_MANIFEST_DIR"));
            let generated = generated + "\n";
            if std::env::var_os("KONKLAV_UPDATE_OPENAPI").is_some() {
                std::fs::write(&committed, &generated).expect("writes the document");
                continue;
            }
            let current = std::fs::read_to_string(&committed).unwrap_or_default();
            assert!(
                current == generated,
                "{committed} is stale; rerun with KONKLAV_UPDATE_OPENAPI=1"
            );
        }
    }

    /// Every operation names the capability its guard requires.
    // r[verify item.api.capabilities]
    #[test]
    fn every_operation_names_its_capability() {
        let document: serde_json::Value =
            serde_json::from_str(&super::control_plane()).expect("the document is JSON");
        let guarded: std::collections::BTreeSet<&str> = crate::control_api::groups()
            .iter()
            .map(|(_, capability)| *capability)
            .collect();
        for (path, item) in document["paths"].as_object().expect("paths") {
            for (method, operation) in item.as_object().expect("operations") {
                let capability = operation["x-konklav-capability"].as_str();
                if path == "/v1/batch" {
                    assert_eq!(capability, None, "a batch needs only an operator");
                    continue;
                }
                assert!(
                    capability.is_some_and(|capability| guarded.contains(capability)),
                    "{method} {path} names no guarding capability"
                );
            }
        }
        let sessions = &document["paths"]["/v1/sessions"]["get"]["x-konklav-capability"];
        assert_eq!(sessions, crate::capabilities::SESSIONS);
    }
}
