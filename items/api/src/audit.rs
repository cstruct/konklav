use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use konklav_core::{SessionId, SubjectId};
use serde::{Deserialize, Serialize};

/// A control-plane change that succeeded: who made it, what it was, and the
/// ids it touched. Never a request or answer body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AuditRecord {
    pub id: uuid::Uuid,
    pub recorded_at: DateTime<Utc>,
    /// The operator's subject; `null` for the bootstrap token.
    #[schema(required)]
    pub actor: Option<SubjectId>,
    /// The operator's session; `null` for the bootstrap token.
    #[schema(required)]
    pub session: Option<SessionId>,
    /// The method and route, such as `PUT /v1/subjects/{id}`.
    pub operation: String,
    /// The path called.
    pub path: String,
    /// The ids the path names, by parameter name.
    pub targets: BTreeMap<String, String>,
    /// The id of what the request created, when its answer named one.
    #[schema(required)]
    pub created: Option<String>,
    /// The answer's HTTP status.
    pub status: u16,
    /// The batch the change was part of, if any.
    #[schema(required)]
    pub batch: Option<uuid::Uuid>,
}

/// Which audit records to list, newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    /// Only changes by this operator's subject.
    pub actor: Option<SubjectId>,
    /// Only records naming this id, in their path or as what was created.
    pub target: Option<String>,
    /// Only this operation, such as `PUT /v1/subjects/{id}`.
    pub operation: Option<String>,
    /// Only records written at or after this time.
    pub since: Option<DateTime<Utc>>,
    /// Only records written before this time.
    pub until: Option<DateTime<Utc>>,
    pub before: Option<uuid::Uuid>,
    pub limit: Option<i64>,
}

/// A page of audit records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AuditPage {
    pub records: Vec<AuditRecord>,
    #[schema(required)]
    pub next: Option<uuid::Uuid>,
}
