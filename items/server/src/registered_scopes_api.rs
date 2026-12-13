//! The control-plane surface for registered scopes: recording which tenant
//! and containing scopes a relying system's object belongs to, so
//! requirements can name the object alone. Records are read on the
//! relying surface.

use axum::Json;
use axum::extract::{Path, Query};
use diesel_async::AsyncConnection;
use konklav_api::{
    RecordRegisteredScope, RegisteredScope, RegisteredScopeBatch, RegisteredScopeChanges,
    RegisteredScopePage, RegisteredScopeQuery, RegisteredScopeState,
};
use konklav_authz::Scope;
use konklav_store::events;
use konklav_store::registered_scopes::{self, Change};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::control_api::Written;
use crate::db::Db;
use crate::error::{ApiError, ApiJson};
use crate::{AppState, transport};

/// Registered scopes, with the `OpenAPI` description of each route taken
/// from its handler's `#[utoipa::path]`.
pub(crate) fn registered_scopes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(record, remove))
        .routes(routes!(batch, list))
}

/// Lists registered scopes.
///
/// Active and removed, in kind and then id order, optionally only one
/// tenant's, one kind or one state.
// r[impl authz.registered.list]
#[utoipa::path(get, path = "/registered-scopes", operation_id = "list_registered_scopes", tag = "registered-scopes",
    params(RegisteredScopeQuery),
    responses((status = 200, body = RegisteredScopePage)))]
async fn list(
    db: Db,
    Query(query): Query<RegisteredScopeQuery>,
) -> Result<Json<RegisteredScopePage>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let after = match (query.after_kind, query.after_id) {
        (Some(kind), Some(id)) => Some(Scope { kind, id }),
        (None, None) => None,
        _ => {
            return Err(ApiError::invalid_request(
                "after_kind and after_id go together",
            ));
        }
    };
    let mut conn = db.get().await?;
    let tenant = crate::tenant_refs::require_some(&mut conn, query.tenant.as_deref()).await?;
    let filter = registered_scopes::ScopeFilter {
        tenant,
        kind: query.kind.as_deref(),
        state: query.state.map(|state| match state {
            RegisteredScopeState::Active => registered_scopes::RegisteredState::Active,
            RegisteredScopeState::Removed => registered_scopes::RegisteredState::Removed,
        }),
    };
    let found = registered_scopes::list_by(&mut conn, filter, after.as_ref(), limit).await?;
    let next = (i64::try_from(found.len()) == Ok(limit))
        .then(|| found.last().map(registered_scopes::RegisteredScope::scope))
        .flatten();
    Ok(Json(RegisteredScopePage {
        scopes: found.into_iter().map(transport::registered_scope).collect(),
        next,
    }))
}

// r[impl authz.registered.capability]

/// Applies `changes` in a transaction of its own, with the write cursor.
async fn apply(
    db: &Db,
    changes: &[Change],
) -> Result<(Vec<Option<RegisteredScope>>, Option<konklav_core::Cursor>), ApiError> {
    let mut conn = db.get().await?;
    let (scopes, cursor) = conn
        .transaction::<_, ApiError, _>(async |conn| {
            let scopes = registered_scopes::apply(conn, changes).await?;
            Ok((scopes, events::last_in_transaction(conn).await?))
        })
        .await?;
    let scopes = scopes
        .into_iter()
        .map(|scope| scope.map(transport::registered_scope))
        .collect();
    Ok((scopes, cursor))
}

/// Records a registered scope.
///
/// Records the scope in a tenant, or replaces its containing scopes.
#[utoipa::path(put, path = "/registered-scopes/{kind}/{id}", operation_id = "record_registered_scope", tag = "registered-scopes",
    params(("kind" = String, Path, description = "A registered scope kind"), ("id" = String, Path)),
    request_body = RecordRegisteredScope,
    responses((status = 200, body = Written<RegisteredScope>)))]
async fn record(
    db: Db,
    Path((kind, id)): Path<(String, String)>,
    ApiJson(body): ApiJson<RecordRegisteredScope>,
) -> Result<Json<Written<RegisteredScope>>, ApiError> {
    let (mut scopes, cursor) = apply(
        &db,
        &[Change::Record {
            kind,
            id,
            tenant: body.tenant,
            containers: body.containers,
        }],
    )
    .await?;
    let value = scopes
        .pop()
        .flatten()
        .ok_or_else(|| ApiError::not_found("registered scope"))?;
    Ok(Json(Written { value, cursor }))
}

/// Removes a registered scope.
///
/// The scope keeps its tenant, so it can only be recorded again in the same
/// one.
#[utoipa::path(delete, path = "/registered-scopes/{kind}/{id}", operation_id = "remove_registered_scope", tag = "registered-scopes",
    params(("kind" = String, Path, description = "A registered scope kind"), ("id" = String, Path)),
    responses((status = 200, body = Written<RegisteredScope>)))]
async fn remove(
    db: Db,
    Path((kind, id)): Path<(String, String)>,
) -> Result<Json<Written<RegisteredScope>>, ApiError> {
    let (mut scopes, cursor) = apply(&db, &[Change::Remove { kind, id }]).await?;
    let value = scopes
        .pop()
        .flatten()
        .ok_or_else(|| ApiError::not_found("registered scope"))?;
    Ok(Json(Written { value, cursor }))
}

/// Records and removes registered scopes in a batch.
///
/// Applies up to 1000 changes, all or nothing.
// r[impl authz.registered.batch]
#[utoipa::path(post, path = "/registered-scopes", operation_id = "change_registered_scopes", tag = "registered-scopes",
    request_body = RegisteredScopeChanges,
    responses((status = 200, body = Written<RegisteredScopeBatch>)))]
async fn batch(
    db: Db,
    ApiJson(body): ApiJson<RegisteredScopeChanges>,
) -> Result<Json<Written<RegisteredScopeBatch>>, ApiError> {
    let changes: Vec<Change> = body
        .changes
        .into_iter()
        .map(transport::registered_scope_change)
        .collect();
    let (scopes, cursor) = apply(&db, &changes).await?;
    Ok(Json(Written {
        value: RegisteredScopeBatch { scopes },
        cursor,
    }))
}
