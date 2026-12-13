//! The audit log: a route layer on the control plane that writes one audit
//! record for every change that succeeds, in the change's own transaction.
//! See `docs/architecture/audit.md`.

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Body;
use axum::extract::{MatchedPath, Query, Request, State};
use axum::http::{Method, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use diesel_async::{AsyncConnection, TransactionManager};
use konklav_api::{AuditPage, AuditQuery};
use konklav_store::audit::{self, AuditFilter, AuditRecord};
use konklav_store::{Connection, events};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::capabilities::Operator;
use crate::db::{Db, Pending, Shared};
use crate::error::ApiError;

type Transactions = <Connection as AsyncConnection>::TransactionManager;

/// The batch an operation runs in, put in its request extensions.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BatchId(pub(crate) uuid::Uuid);

/// Operations sent as `POST` that only read, so change nothing to audit.
const READS: [&str; 1] = ["POST /v1/subjects/{id}/explain-decision"];

/// The most of an answer read to find what it created.
const ANSWER_LIMIT: usize = 4 * 1024 * 1024;

type Audited = std::pin::Pin<Box<dyn Future<Output = Response> + Send>>;
type AuditLayer = middleware::FromFnLayer<
    fn(State<AppState>, Request, Next) -> Audited,
    AppState,
    (State<AppState>, Request),
>;

/// The layer that audits a control-plane route group.
pub(crate) fn layer(state: &AppState) -> AuditLayer {
    middleware::from_fn_with_state(state.clone(), record as fn(_, _, _) -> _)
}

fn record(State(state): State<AppState>, request: Request, next: Next) -> Audited {
    Box::pin(audited(state, request, next))
}

// r[impl audit.record]
async fn audited(state: AppState, mut request: Request, next: Next) -> Response {
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return next.run(request).await;
    }
    let draft = Draft::of(&request);
    if READS.contains(&draft.operation.as_str()) {
        return next.run(request).await;
    }
    if let Some(Shared(conn)) = request.extensions().get::<Shared>().cloned() {
        // In a batch, which commits or rolls back everything itself.
        let response = next.run(request).await;
        if !response.status().is_success() {
            return response;
        }
        let (response, record) = draft.finish(response).await;
        let mut conn = conn.lock().await;
        return match write(&state, &mut conn, &record).await {
            Ok(()) => response,
            Err(error) => error.into_response(),
        };
    }
    let pending = Pending::new();
    request.extensions_mut().insert(pending.clone());
    let response = next.run(request).await;
    let mut slot = pending.0.lock().await;
    let Some(conn) = slot.as_mut() else {
        // The handler never reached the database, so nothing changed.
        return response;
    };
    if !response.status().is_success() {
        // A failed rollback leaves the transaction open, so the pool
        // discards the connection.
        let _ = Transactions::rollback_transaction(&mut **conn).await;
        return response;
    }
    let (response, record) = draft.finish(response).await;
    let committed = async {
        write(&state, conn, &record).await?;
        Transactions::commit_transaction(&mut **conn).await?;
        Ok::<_, ApiError>(())
    };
    match committed.await {
        Ok(()) => response,
        Err(error) => {
            let _ = Transactions::rollback_transaction(&mut **conn).await;
            error.into_response()
        }
    }
}

/// Writes `record`, and its event when configured.
async fn write(
    state: &AppState,
    conn: &mut Connection,
    record: &AuditRecord,
) -> Result<(), ApiError> {
    audit::insert(conn, record).await?;
    // r[impl audit.event]
    if state.auth.audit_events {
        let value = serde_json::to_value(transport(record.clone())).map_err(ApiError::internal)?;
        events::append(conn, "audit.recorded", value).await?;
    }
    Ok(())
}

/// What is known of a record before the handler answers.
struct Draft {
    operator: Option<Operator>,
    operation: String,
    path: String,
    targets: BTreeMap<String, String>,
    batch: Option<uuid::Uuid>,
}

impl Draft {
    fn of(request: &Request) -> Self {
        let path = with_v1(request.uri().path());
        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map_or_else(|| path.clone(), |matched| with_v1(matched.as_str()));
        Self {
            operator: request.extensions().get::<Operator>().copied(),
            operation: format!("{} {route}", request.method()),
            targets: targets(&route, &path),
            path,
            batch: request.extensions().get::<BatchId>().map(|batch| batch.0),
        }
    }

    /// The record for `response`, which is handed back whole.
    async fn finish(self, response: Response) -> (Response, AuditRecord) {
        let (parts, body) = response.into_parts();
        let json = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"));
        // Only a created answer names what was created: others answer with
        // the object changed, which the path names already.
        let (body, created) = if json && parts.status == axum::http::StatusCode::CREATED {
            match axum::body::to_bytes(body, ANSWER_LIMIT).await {
                Ok(bytes) => {
                    let created = serde_json::from_slice(&bytes)
                        .ok()
                        .and_then(|answer| created(&answer));
                    (Body::from(bytes), created)
                }
                Err(_) => (Body::empty(), None),
            }
        } else {
            (body, None)
        };
        let mut target_ids: Vec<String> = self.targets.values().cloned().collect();
        target_ids.extend(created.clone());
        target_ids.sort();
        target_ids.dedup();
        let record = AuditRecord {
            id: uuid::Uuid::now_v7(),
            recorded_at: Utc::now(),
            actor_subject_id: self.operator.and_then(|o| o.subject).map(|s| *s.as_uuid()),
            actor_session_id: self.operator.and_then(|o| o.session).map(|s| *s.as_uuid()),
            operation: self.operation,
            path: self.path,
            targets: serde_json::to_value(&self.targets).unwrap_or_default(),
            created_id: created,
            target_ids,
            status: i16::try_from(parts.status.as_u16()).unwrap_or(i16::MAX),
            batch_id: self.batch,
        };
        (Response::from_parts(parts, body), record)
    }
}

/// `path` under `/v1`, as it is called alone: a batch's operations name
/// their paths without it.
fn with_v1(path: &str) -> String {
    if path.starts_with("/v1/") {
        path.to_owned()
    } else {
        format!("/v1{path}")
    }
}

/// The ids `path` gives `route`'s parameters, decoded.
fn targets(route: &str, path: &str) -> BTreeMap<String, String> {
    route
        .split('/')
        .zip(path.split('/'))
        .filter_map(|(template, value)| {
            let name = template.strip_prefix('{')?.strip_suffix('}')?;
            let value = percent_encoding::percent_decode_str(value).decode_utf8_lossy();
            Some((name.trim_start_matches('*').to_owned(), value.into_owned()))
        })
        .collect()
}

/// The id of what an answer created, when it names one.
fn created(answer: &serde_json::Value) -> Option<String> {
    ["id", "invite_id"]
        .iter()
        .find_map(|key| answer.get(key))
        .or_else(|| answer.get("credential").and_then(|c| c.get("id")))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

pub(crate) fn transport(record: AuditRecord) -> konklav_api::AuditRecord {
    let actor = record.actor();
    let session = record.session();
    konklav_api::AuditRecord {
        id: record.id,
        recorded_at: record.recorded_at,
        actor,
        session,
        operation: record.operation,
        path: record.path,
        targets: serde_json::from_value(record.targets).unwrap_or_default(),
        created: record.created_id,
        status: u16::try_from(record.status).unwrap_or_default(),
        batch: record.batch_id,
    }
}

/// Reading the audit log, with the `OpenAPI` description of its route.
pub(crate) fn audit() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_audit))
}

/// Lists audit records.
///
/// Newest first, optionally only one actor's, those naming an id, those of
/// one operation, or those written in a time range.
// r[impl audit.read]
#[utoipa::path(get, path = "/audit", operation_id = "list_audit_records", tag = "audit",
    params(AuditQuery),
    responses((status = 200, body = AuditPage)))]
async fn list_audit(db: Db, Query(query): Query<AuditQuery>) -> Result<Json<AuditPage>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let filter = AuditFilter {
        actor: query.actor,
        target: query
            .target
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty()),
        operation: query
            .operation
            .as_deref()
            .map(str::trim)
            .filter(|o| !o.is_empty()),
        since: query.since,
        until: query.until,
    };
    let mut conn = db.get().await?;
    let found = audit::list(&mut conn, filter, query.before, limit).await?;
    let next = (i64::try_from(found.len()) == Ok(limit))
        .then(|| found.last().map(|record| record.id))
        .flatten();
    Ok(Json(AuditPage {
        records: found.into_iter().map(transport).collect(),
        next,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_the_paths_parameters() {
        let found = targets(
            "/v1/credentials/{id}/slots/{slot}/expiry",
            "/v1/credentials/c%201/slots/a/expiry",
        );
        assert_eq!(found["id"], "c 1");
        assert_eq!(found["slot"], "a");
        assert!(targets("/v1/invites", "/v1/invites").is_empty());
    }

    #[test]
    fn batch_paths_are_named_as_alone() {
        assert_eq!(with_v1("/subjects/s1"), "/v1/subjects/s1");
        assert_eq!(with_v1("/v1/subjects/s1"), "/v1/subjects/s1");
    }

    #[test]
    fn answers_name_what_they_created() {
        assert_eq!(
            created(&serde_json::json!({"id": "t1"})).as_deref(),
            Some("t1")
        );
        assert_eq!(
            created(&serde_json::json!({"invite_id": "i1", "token": "x"})).as_deref(),
            Some("i1")
        );
        assert_eq!(
            created(&serde_json::json!({"credential": {"id": "c1"}})).as_deref(),
            Some("c1")
        );
        assert_eq!(created(&serde_json::json!({"revoked": []})), None);
    }
}
