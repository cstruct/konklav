//! The relying surface's requests and responses: the check API, role
//! holders, erased subjects and the change feed's pages.

use konklav_authz::{Decision, Requirements, RouteAuthority};
use konklav_core::{Cursor, SubjectId};
use serde::{Deserialize, Serialize};

/// A `POST /v1/check` request: a token presented to the relying system and
/// what the operation requires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CheckRequest {
    /// The access token presented to the relying system.
    pub token: String,
    #[serde(default)]
    pub requirements: Requirements,
    /// The audiences the relying system accepts; Konklav's own when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audiences: Option<Vec<String>>,
    /// The route authority of the request's allowed route decision, for a
    /// later decision of the same request; absent for a route decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_authority: Option<RouteAuthority>,
}

/// A decision from current state, with the cursor it was made at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CheckResponse {
    #[serde(flatten)]
    pub decision: Decision,
    /// The change-feed cursor the decision reflects; absent when the token
    /// was refused before any state was read.
    pub revision: Option<Cursor>,
}

/// A page of `GET /v1/erased-subjects`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ErasedSubjectQuery {
    /// Only subjects erased at or after this time, in seconds since the
    /// epoch; every erased subject when absent.
    pub since: Option<i64>,
    /// The `next` of the previous page.
    pub after: Option<SubjectId>,
    /// At most this many, from 1 to 1000; 100 by default.
    pub limit: Option<i64>,
}

/// One erased subject, in the form of a `subject.erased` event's payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ErasedSubject {
    pub subject: SubjectId,
    /// Seconds since the epoch.
    pub erased_at: i64,
}

/// Erased subjects in the order they were erased.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ErasedSubjectPage {
    pub subjects: Vec<ErasedSubject>,
    /// Pass as `after`, with the same `since`, for the next page; absent on
    /// the last.
    pub next: Option<SubjectId>,
}

/// A page of `GET /v1/role-holders/{tenant}/{role}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RoleHolderQuery {
    /// The `next` of the previous page.
    pub after: Option<SubjectId>,
    /// At most this many, from 1 to 1000; 100 by default.
    pub limit: Option<i64>,
}

/// The subjects holding a role in its tenant now, by subject id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RoleHolderPage {
    pub subjects: Vec<SubjectId>,
    /// Pass as `after` for the next page; absent on the last.
    pub next: Option<SubjectId>,
}

/// Which events `GET /v1/events` and `GET /v1/events/batch` serve.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventQuery {
    /// Comma-separated event kinds; every kind when absent.
    pub kinds: Option<String>,
    /// Resume after this cursor. On the stream, `Last-Event-ID` wins.
    pub after: Option<i64>,
    /// For a batch: at most this many events, from 1 to 1000; 200 by
    /// default.
    pub limit: Option<i64>,
}

/// A page of the change feed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EventPage {
    pub events: Vec<konklav_core::feed::FeedEvent>,
    /// Pass as `after` to continue.
    pub next: Cursor,
    /// The requested cursor couldn't be resumed: treat cached state as
    /// stale.
    pub reset: bool,
}
