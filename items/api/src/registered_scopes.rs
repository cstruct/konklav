use chrono::{DateTime, Utc};
use konklav_authz::Scope;
use konklav_core::TenantId;
use serde::{Deserialize, Serialize};

/// Whether a registered scope is recorded, or has been removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RegisteredScopeState {
    Active,
    Removed,
}

/// A relying system's object, recorded with its tenant and containing
/// scopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RegisteredScope {
    pub kind: String,
    pub id: String,
    /// The owner tenant. A removed scope keeps it, so it can only be
    /// recorded again in the same one.
    pub tenant: TenantId,
    /// Scopes of kinds that aren't registered which the scope belongs to.
    pub containers: Vec<Scope>,
    pub state: RegisteredScopeState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Which registered scopes to list, in kind and then id order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RegisteredScopeQuery {
    /// Only scopes owned by this tenant (a UUID, a tenant key or `root`).
    pub tenant: Option<String>,
    /// Only scopes of this kind.
    pub kind: Option<String>,
    /// Only active or only removed scopes.
    pub state: Option<RegisteredScopeState>,
    /// The page after this scope: the previous page's `next.kind`.
    pub after_kind: Option<String>,
    /// With `after_kind`: the previous page's `next.id`.
    pub after_id: Option<String>,
    pub limit: Option<i64>,
}

/// A page of registered scopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RegisteredScopePage {
    pub scopes: Vec<RegisteredScope>,
    /// The last scope of this page, to pass as `after_kind` and `after_id`
    /// for the next; `null` on the last page.
    #[schema(required)]
    pub next: Option<Scope>,
}

/// Records a scope in a tenant, or replaces its containing scopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RecordRegisteredScope {
    pub tenant: TenantId,
    #[serde(default)]
    pub containers: Vec<Scope>,
}

/// One change to a registered scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RegisteredScopeChange {
    /// Records the scope in `tenant`, or replaces its containers.
    #[schema(title = "RegisteredScopeChangeRecord")]
    Record {
        kind: String,
        id: String,
        tenant: TenantId,
        #[serde(default)]
        containers: Vec<Scope>,
    },
    /// Removes the scope. Removing an unknown or removed scope changes
    /// nothing.
    #[schema(title = "RegisteredScopeChangeRemove")]
    Remove { kind: String, id: String },
}

/// Up to 1000 changes, applied in order, all or nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RegisteredScopeChanges {
    pub changes: Vec<RegisteredScopeChange>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RegisteredScopeBatch {
    /// Each change's scope afterwards, in order; `null` for removing an
    /// unknown scope.
    pub scopes: Vec<Option<RegisteredScope>>,
}
