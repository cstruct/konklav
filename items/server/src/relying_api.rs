//! The relying surface's authorization endpoints: entitlement sets, the
//! central check API, the holders of a role, and the list of erased
//! subjects. Callers authenticate as service principals.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use konklav_api::{
    CheckRequest, CheckResponse, ErasedSubject, ErasedSubjectPage, ErasedSubjectQuery,
    RegisteredScope, RoleHolderPage, RoleHolderQuery,
};
use konklav_authz::Scope;
use konklav_authz::{Decision, EntitlementSet, evaluate_with_route_authority};
use konklav_core::{SubjectId, TenantId};
use konklav_store::sessions::Stage;
use konklav_store::subjects::{self, SubjectKind};
use konklav_store::{Connection, StoreError, compile_input};
use konklav_store::{registered_scopes, roles};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::error::{ApiError, ApiJson, ErrorCode};
use crate::subject_api::{authenticate, verify_access_token_for};
use crate::{AppState, capabilities, transport};

/// The relying surface's `/v1` routes: authorization and the change feed,
/// with the `OpenAPI`
/// description of each taken from its handler's `#[utoipa::path]`.
pub(crate) fn routes() -> OpenApiRouter<AppState> {
    authorization().merge(crate::feed::routes())
}

fn authorization() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(global_entitlements))
        .routes(routes!(tenant_entitlements))
        .routes(routes!(check))
        .routes(routes!(registered_scope))
        .routes(routes!(role_holders))
        .routes(routes!(erased_subjects))
}

/// Only service principals may use the relying surface, with a session
/// that finished logging in.
pub(crate) async fn require_service(
    state: &AppState,
    conn: &mut Connection,
    headers: &HeaderMap,
) -> Result<SubjectId, ApiError> {
    let (claims, session) = authenticate(state, conn, headers).await?;
    if session.stage == Stage::Partial {
        return Err(ApiError::new(ErrorCode::Forbidden, "complete MFA first"));
    }
    let caller = subjects::get(conn, claims.sub).await?;
    if caller.kind == SubjectKind::Service {
        Ok(caller.id)
    } else {
        Err(ApiError::new(
            ErrorCode::Forbidden,
            "only service principals can use the relying surface",
        ))
    }
}

async fn compile_for(
    conn: &mut Connection,
    subject: SubjectId,
    tenant: Option<TenantId>,
) -> Result<EntitlementSet, ApiError> {
    let input = compile_input::load(conn, subject, tenant).await?;
    Ok(EntitlementSet {
        subject_id: subject,
        tenant_id: tenant,
        revision: input.revision,
        entitlements: input.compile(),
        restrictive_flags: input.document.restrictive_flags(),
        registered_kinds: input.document.registered_kinds(),
        confinements: input.confinements(),
    })
}

fn parse_subject(value: &str) -> Result<SubjectId, ApiError> {
    value
        .parse()
        .map_err(|_| ApiError::invalid_request("subject is not a valid identifier"))
}

/// A subject's global entitlement set.
///
/// The entitlements its global role assignments grant, for tokens that
/// name no tenant.
#[utoipa::path(get, path = "/entitlements/{subject}", operation_id = "global_entitlements", tag = "entitlements",
    params(("subject" = SubjectId, Path)),
    responses((status = 200, body = EntitlementSet)))]
async fn global_entitlements(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(subject): Path<String>,
) -> Result<Json<EntitlementSet>, ApiError> {
    let subject = parse_subject(&subject)?;
    let mut conn = state.pool.get().await?;
    require_service(&state, &mut conn, &headers).await?;
    Ok(Json(compile_for(&mut conn, subject, None).await?))
}

/// A subject's entitlement set in a tenant.
///
/// What its membership's and its global role assignments grant there, with
/// the tenant's portable facts.
// r[impl authz.api.entitlements]
#[utoipa::path(get, path = "/entitlements/{subject}/{tenant}", operation_id = "tenant_entitlements", tag = "entitlements",
    params(("subject" = SubjectId, Path), ("tenant" = String, Path, description = "A tenant id, a tenant key or `root`")),
    responses((status = 200, body = EntitlementSet)))]
async fn tenant_entitlements(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((subject, tenant)): Path<(String, String)>,
) -> Result<Json<EntitlementSet>, ApiError> {
    let subject = parse_subject(&subject)?;
    let mut conn = state.pool.get().await?;
    require_service(&state, &mut conn, &headers).await?;
    let tenant = crate::tenant_refs::require(&mut conn, &tenant).await?;
    Ok(Json(compile_for(&mut conn, subject, Some(tenant)).await?))
}

/// Decides from current state.
///
/// Verifies the token, including whether its session is still valid, and
/// evaluates the requirements against the subject's current entitlements.
/// A refused token is a `deny` with reason `invalid_token`, not an error.
// r[impl authz.api.check]
// r[impl authz.api.check-equivalence]
// r[impl authz.api.check-route-authority]
// r[depends item.authz.single-evaluator]
#[utoipa::path(post, path = "/check", operation_id = "check", tag = "decisions",
    request_body = CheckRequest,
    responses((status = 200, body = CheckResponse)))]
async fn check(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CheckRequest>,
) -> Result<Json<CheckResponse>, ApiError> {
    let mut conn = state.pool.get().await?;
    require_service(&state, &mut conn, &headers).await?;
    // A sender-constrained token is decided without its DPoP proof: the
    // relying system calling this has checked the proof already.
    // r[impl relying.verify.dpop-before-check]
    // r[impl authz.api.check-audiences]
    let audiences = body
        .audiences
        .unwrap_or_else(|| vec![state.auth.audience.clone()]);
    let verified = verify_access_token_for(&state, &mut conn, &body.token, &audiences).await;
    let (claims, _) = match verified {
        Ok(verified) => verified,
        Err(error)
            if matches!(
                error.code,
                ErrorCode::Unauthenticated | ErrorCode::SessionEnded
            ) =>
        {
            return Ok(Json(CheckResponse {
                decision: Decision::Deny {
                    reason: konklav_authz::DenyReason::InvalidToken,
                },
                revision: None,
            }));
        }
        Err(error) => return Err(error),
    };
    let set = compile_for(&mut conn, claims.sub, claims.tid).await?;
    let registered = registered_scopes::for_requirements(
        &mut conn,
        set.registered_kinds.clone(),
        &body.requirements,
    )
    .await?;
    let decision = evaluate_with_route_authority(
        &body.requirements,
        body.route_authority.as_ref(),
        &claims,
        &set.restrictive_flags,
        &set.confinements,
        &set.entitlements,
        &registered,
        Utc::now().timestamp(),
    );
    Ok(Json(CheckResponse {
        decision,
        revision: Some(set.revision),
    }))
}

/// A registered scope.
///
/// Its tenant, state and containing scopes, so a relying core can decide
/// requirements that name it.
// r[impl authz.registered.api]
#[utoipa::path(get, path = "/registered-scopes/{kind}/{id}", operation_id = "registered_scope", tag = "registered-scopes",
    params(("kind" = String, Path, description = "A registered scope kind"), ("id" = String, Path)),
    responses((status = 200, body = RegisteredScope)))]
async fn registered_scope(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((kind, id)): Path<(String, String)>,
) -> Result<Json<RegisteredScope>, ApiError> {
    let mut conn = state.pool.get().await?;
    require_service(&state, &mut conn, &headers).await?;
    let scope = registered_scopes::get(&mut conn, &Scope { kind, id }).await?;
    Ok(Json(transport::registered_scope(scope)))
}

/// The tenant `tenant` names, when the calling service principal holds
/// `konklav:tenant:holders` tenant-wide there, or globally. A tenant that
/// doesn't exist is refused as one the caller may not list in.
// r[impl authz.api.role-holders.capability]
// r[impl authz.tenant-capability]
async fn holder_lister(
    conn: &mut Connection,
    caller: SubjectId,
    tenant: &str,
) -> Result<TenantId, ApiError> {
    let refused = || {
        ApiError::new(
            ErrorCode::Forbidden,
            "listing role holders in this tenant needs `konklav:tenant:holders` there",
        )
    };
    let tenant = crate::tenant_refs::resolve(conn, tenant)
        .await?
        .ok_or_else(refused)?;
    let entitlements = compile_input::load(conn, caller, Some(tenant))
        .await?
        .compile();
    if entitlements.tenant.contains(capabilities::TENANT_HOLDERS)
        || entitlements.global.contains(capabilities::TENANT_HOLDERS)
    {
        Ok(tenant)
    } else {
        Err(refused())
    }
}

/// Lists a role's holders.
///
/// The subjects that hold the role in its tenant now, by subject id: active
/// subjects whose active membership of the active tenant has an assignment
/// of the role that isn't at a scope. A global role is named in `root`, and
/// its holders have a global assignment of it. Needs
/// `konklav:tenant:holders` in the tenant, or globally.
#[utoipa::path(get, path = "/role-holders/{tenant}/{role}", operation_id = "role_holders", tag = "roles",
    params(
        ("tenant" = String, Path, description = "A tenant id, a tenant key or `root`"),
        ("role" = String, Path, description = "The key of one of the tenant's roles"),
        RoleHolderQuery,
    ),
    responses((status = 200, body = RoleHolderPage)))]
async fn role_holders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((tenant, role)): Path<(String, String)>,
    Query(query): Query<RoleHolderQuery>,
) -> Result<Json<RoleHolderPage>, ApiError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let mut conn = state.pool.get().await?;
    let caller = require_service(&state, &mut conn, &headers).await?;
    let tenant = holder_lister(&mut conn, caller, &tenant).await?;
    let role = match roles::get(&mut conn, tenant, &role).await {
        Err(StoreError::NotFound) => return Err(ApiError::not_found("role")),
        other => other?,
    };
    let subjects = roles::holders(&mut conn, &role, query.after, limit).await?;
    let next = (i64::try_from(subjects.len()) == Ok(limit))
        .then(|| subjects.last().copied())
        .flatten();
    Ok(Json(RoleHolderPage { subjects, next }))
}

/// Lists erased subjects.
///
/// The erased subjects in the order they were erased, so a relying system
/// that missed `subject.erased` events can catch up. Unlike the feed, the
/// list is never pruned.
// r[impl subject.erasure.list]
#[utoipa::path(get, path = "/erased-subjects", operation_id = "erased_subjects", tag = "erasure",
    params(ErasedSubjectQuery),
    responses((status = 200, body = ErasedSubjectPage)))]
async fn erased_subjects(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ErasedSubjectQuery>,
) -> Result<Json<ErasedSubjectPage>, ApiError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let since = query
        .since
        .map(|since| {
            DateTime::<Utc>::from_timestamp(since, 0)
                .ok_or_else(|| ApiError::invalid_request("`since` is not a valid time"))
        })
        .transpose()?;
    let mut conn = state.pool.get().await?;
    require_service(&state, &mut conn, &headers).await?;
    let erased = match subjects::erased(&mut conn, since, query.after, limit).await {
        Err(StoreError::NotFound) => {
            return Err(ApiError::invalid_request(
                "`after` is not the id of an erased subject",
            ));
        }
        other => other?,
    };
    let next = (i64::try_from(erased.len()) == Ok(limit))
        .then(|| erased.last().map(|last| last.id))
        .flatten();
    Ok(Json(ErasedSubjectPage {
        subjects: erased
            .iter()
            .map(|erased| ErasedSubject {
                subject: erased.id,
                erased_at: erased.erased_at.timestamp(),
            })
            .collect(),
        next,
    }))
}
