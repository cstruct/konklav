//! The audit log: one record per control-plane change that succeeded,
//! written in its transaction and never changed afterwards.

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use konklav_core::{SessionId, SubjectId};

use crate::StoreResult;
use crate::schema::audit_record;

/// One audit record.
#[derive(Clone, Debug, PartialEq, Eq, Queryable, Selectable, Insertable)]
#[diesel(table_name = audit_record)]
pub struct AuditRecord {
    pub id: uuid::Uuid,
    pub recorded_at: DateTime<Utc>,
    /// The operator's subject; `None` for the bootstrap token.
    pub actor_subject_id: Option<uuid::Uuid>,
    pub actor_session_id: Option<uuid::Uuid>,
    /// Method and route, such as `PUT /v1/subjects/{id}`.
    pub operation: String,
    pub path: String,
    /// The ids the path names, by parameter name.
    pub targets: serde_json::Value,
    /// The id of what the request created, when its answer names one.
    pub created_id: Option<String>,
    /// Every id the record names, to find the records about an object.
    pub target_ids: Vec<String>,
    pub status: i16,
    pub batch_id: Option<uuid::Uuid>,
}

impl AuditRecord {
    #[must_use]
    pub fn actor(&self) -> Option<SubjectId> {
        self.actor_subject_id.map(SubjectId::from)
    }

    #[must_use]
    pub fn session(&self) -> Option<SessionId> {
        self.actor_session_id.map(SessionId::from)
    }
}

/// Writes `record`.
// r[impl audit.record]
pub async fn insert(conn: &mut AsyncPgConnection, record: &AuditRecord) -> StoreResult<()> {
    diesel::insert_into(audit_record::table)
        .values(record)
        .execute(conn)
        .await?;
    Ok(())
}

/// Which records [`list`] lists.
#[derive(Clone, Debug, Default)]
pub struct AuditFilter<'a> {
    pub actor: Option<SubjectId>,
    /// Only records naming this id, in their path or as created.
    pub target: Option<&'a str>,
    pub operation: Option<&'a str>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

/// Up to `limit` records matching `filter`, newest first, before `before`.
// r[impl audit.read]
pub async fn list(
    conn: &mut AsyncPgConnection,
    filter: AuditFilter<'_>,
    before: Option<uuid::Uuid>,
    limit: i64,
) -> StoreResult<Vec<AuditRecord>> {
    let mut query = audit_record::table
        .select(AuditRecord::as_select())
        .order(audit_record::id.desc())
        .limit(limit)
        .into_boxed();
    if let Some(actor) = filter.actor {
        query = query.filter(audit_record::actor_subject_id.eq(*actor.as_uuid()));
    }
    if let Some(target) = filter.target {
        query = query.filter(audit_record::target_ids.contains(vec![target.to_owned()]));
    }
    if let Some(operation) = filter.operation {
        query = query.filter(audit_record::operation.eq(operation.to_owned()));
    }
    if let Some(since) = filter.since {
        query = query.filter(audit_record::recorded_at.ge(since));
    }
    if let Some(until) = filter.until {
        query = query.filter(audit_record::recorded_at.lt(until));
    }
    if let Some(before) = before {
        query = query.filter(audit_record::id.lt(before));
    }
    Ok(query.load(conn).await?)
}
