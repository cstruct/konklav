//! The Konklav endpoints the console calls.

use serde_json::{Value, json};

use super::request::{Method, Request, encode};

// --- Signing in (subject-facing) ---------------------------------------------

/// A browser login, so the refresh token comes back as a cookie.
#[must_use]
pub fn login_password(identifier: &str, password: &str) -> Request {
    Request::subject(Method::Post, "/login/password")
        .json(json!({"identifier": identifier, "password": password, "client": "browser"}))
        .anonymous()
}

#[must_use]
pub fn mfa_factors() -> Request {
    Request::subject(Method::Get, "/mfa")
}

#[must_use]
pub fn send_mfa_code(factor: &str) -> Request {
    Request::subject(Method::Post, format!("/mfa/{}/send", encode(factor)))
}

#[must_use]
pub fn complete_mfa(factor: &str, code: &str) -> Request {
    Request::subject(Method::Post, "/login/mfa")
        .json(json!({"factor_id": factor, "code": code.trim()}))
}

/// Starts a passkey login; no identifier is needed.
#[must_use]
pub fn passkey_login_options() -> Request {
    Request::subject(Method::Post, "/login/passkey/options")
        .json(json!({}))
        .anonymous()
}

/// A browser login with the passkey the browser returned.
#[must_use]
pub fn login_passkey(ceremony: &str, credential: &Value) -> Request {
    Request::subject(Method::Post, "/login/passkey")
        .json(json!({"ceremony": ceremony, "credential": credential, "client": "browser"}))
        .anonymous()
}

/// The signed-in operator's own passkeys.
#[must_use]
pub fn own_passkeys() -> Request {
    Request::subject(Method::Get, "/passkeys")
}

#[must_use]
pub fn passkey_registration_options(label: &str) -> Request {
    Request::subject(Method::Post, "/passkeys/registration/options")
        .json(json!({"label": label.trim()}))
}

#[must_use]
pub fn register_passkey(ceremony: &str, credential: &Value) -> Request {
    Request::subject(Method::Post, "/passkeys/registration")
        .json(json!({"ceremony": ceremony, "credential": credential}))
}

#[must_use]
pub fn remove_passkey(id: &str) -> Request {
    Request::subject(Method::Delete, format!("/passkeys/{}", encode(id)))
}

#[must_use]
pub fn step_up_passkey_options() -> Request {
    Request::subject(Method::Post, "/step-up/passkey/options").json(json!({}))
}

#[must_use]
pub fn step_up_password(password: &str) -> Request {
    Request::subject(Method::Post, "/step-up").json(json!({"password": password}))
}

#[must_use]
pub fn step_up_passkey(ceremony: &str, credential: &Value) -> Request {
    Request::subject(Method::Post, "/step-up")
        .json(json!({"ceremony": ceremony, "passkey": credential}))
}

/// Exchanges the refresh cookie for a new access token.
#[must_use]
pub fn refresh() -> Request {
    Request::subject(Method::Post, "/refresh").anonymous()
}

#[must_use]
pub fn sign_out() -> Request {
    Request::subject(Method::Post, "/sign-out")
}

#[must_use]
pub fn own_capabilities() -> Request {
    Request::subject(Method::Get, "/capabilities")
}

// --- Subjects and credentials ------------------------------------------------

#[must_use]
pub fn subjects(kind: &str, identifier: &str, metadata: &str, before: Option<&str>) -> Request {
    Request::control(Method::Get, "/subjects")
        .query("kind", Some(kind))
        .query("identifier", Some(identifier))
        .query("metadata", Some(metadata))
        .query("before", before)
}

#[must_use]
pub fn subject(id: &str) -> Request {
    Request::control(Method::Get, format!("/subjects/{}", encode(id)))
}

#[must_use]
pub fn create_subject(id: &str, kind: &str) -> Request {
    Request::control(Method::Put, format!("/subjects/{}", encode(id))).json(json!({"kind": kind}))
}

#[must_use]
pub fn set_subject_enabled(id: &str, enabled: bool) -> Request {
    let action = if enabled { "enable" } else { "disable" };
    Request::control(Method::Post, format!("/subjects/{}/{action}", encode(id)))
}

/// Erases the subject: everything personal Konklav holds about it goes, for
/// good.
#[must_use]
pub fn erase_subject(id: &str) -> Request {
    Request::control(Method::Post, format!("/subjects/{}/erase", encode(id)))
}

/// The subject's personal data report.
#[must_use]
pub fn personal_data(id: &str) -> Request {
    Request::control(
        Method::Get,
        format!("/subjects/{}/personal-data", encode(id)),
    )
}

/// `body` is a credential definition tagged by `kind`, as the control plane
/// takes it.
#[must_use]
pub fn create_credential(subject: &str, body: Value) -> Request {
    Request::control(
        Method::Post,
        format!("/subjects/{}/credentials", encode(subject)),
    )
    .json(body)
}

#[must_use]
pub fn revoke_credential(id: &str, reason: &str) -> Request {
    let request = Request::control(Method::Post, format!("/credentials/{}/revoke", encode(id)));
    if reason.trim().is_empty() {
        request
    } else {
        request.json(json!({"reason": reason.trim()}))
    }
}

#[must_use]
pub fn replace_password(id: &str, password: &str) -> Request {
    Request::control(Method::Post, format!("/credentials/{}/replace", encode(id)))
        .json(json!({"password": password}))
}

#[must_use]
pub fn set_break_glass(id: &str, break_glass: bool) -> Request {
    Request::control(
        Method::Put,
        format!("/credentials/{}/break-glass", encode(id)),
    )
    .json(json!({"break_glass": break_glass}))
}

#[must_use]
pub fn rotate_slot(id: &str, slot: &str) -> Request {
    Request::control(
        Method::Post,
        format!("/credentials/{}/slots/{}/rotate", encode(id), encode(slot)),
    )
}

/// Sets how many MFA factors a password credential requires, and whether
/// its subject has yet to set them up.
#[must_use]
pub fn set_mfa_requirement(id: &str, factors: i16, setup_pending: bool) -> Request {
    Request::control(
        Method::Put,
        format!("/credentials/{}/mfa-requirement", encode(id)),
    )
    .json(json!({"mfa_factors_required": factors, "mfa_setup_pending": setup_pending}))
}

/// Sets when a secret-key slot stops working, or clears it with `None`.
#[must_use]
pub fn set_slot_expiry(id: &str, slot: &str, expires_at: Option<&str>) -> Request {
    Request::control(
        Method::Put,
        format!("/credentials/{}/slots/{}/expiry", encode(id), encode(slot)),
    )
    .json(json!({"expires_at": expires_at}))
}

#[must_use]
pub fn set_session_flags(id: &str, flags: &[String]) -> Request {
    Request::control(
        Method::Put,
        format!("/credentials/{}/session-flags", encode(id)),
    )
    .json(json!({"session_flags": flags}))
}

// --- Metadata ----------------------------------------------------------------

/// What carries metadata, by its control-plane path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    Subject(String),
    Credential(String),
    Tenant(String),
    Membership(String),
    Invite(String),
    Share(String),
    OidcClient(String),
}

impl Owner {
    fn path(&self) -> String {
        match self {
            Self::Subject(id) => format!("/subjects/{}", encode(id)),
            Self::Credential(id) => format!("/credentials/{}", encode(id)),
            Self::Tenant(id) => format!("/tenants/{}", encode(id)),
            Self::Membership(id) => format!("/memberships/{}", encode(id)),
            Self::Invite(id) => format!("/invites/{}", encode(id)),
            Self::Share(id) => format!("/shares/{}", encode(id)),
            Self::OidcClient(id) => format!("/oidc/clients/{}", encode(id)),
        }
    }
}

/// Merge-patches `owner`'s metadata, only if it is still at `etag`.
#[must_use]
pub fn patch_metadata(owner: &Owner, patch: Value, etag: &str) -> Request {
    Request::control(Method::Patch, format!("{}/metadata", owner.path())).merge_patch(patch, etag)
}

// --- Sessions ----------------------------------------------------------------

/// Filters for listing or revoking sessions. Blank fields don't filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionFilter {
    pub session: String,
    pub subject: String,
    pub credential: String,
    pub tenant: String,
    pub membership: String,
}

impl SessionFilter {
    #[must_use]
    pub fn subject(id: &str) -> Self {
        Self {
            subject: id.to_owned(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn session(id: &str) -> Self {
        Self {
            session: id.to_owned(),
            ..Self::default()
        }
    }

    fn fields(&self) -> [(&'static str, &str); 5] {
        [
            ("session", &self.session),
            ("subject", &self.subject),
            ("credential", &self.credential),
            ("tenant", &self.tenant),
            ("membership", &self.membership),
        ]
    }

    /// Whether nothing would be filtered, which Konklav refuses for
    /// revocation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields()
            .iter()
            .all(|(_, value)| value.trim().is_empty())
    }
}

/// Lists sessions. Only subject and credential filter listings.
#[must_use]
pub fn sessions(filter: &SessionFilter, active: bool, before: Option<&str>) -> Request {
    Request::control(Method::Get, "/sessions")
        .query("subject", Some(&filter.subject))
        .query("credential", Some(&filter.credential))
        .query("active", active.then_some(true))
        .query("before", before)
}

#[must_use]
pub fn session(id: &str) -> Request {
    Request::control(Method::Get, format!("/sessions/{}", encode(id)))
}

#[must_use]
pub fn revoke_sessions(filter: &SessionFilter, reason: &str) -> Request {
    let mut body = serde_json::Map::new();
    for (key, value) in filter.fields() {
        if !value.trim().is_empty() {
            body.insert(key.to_owned(), Value::from(value.trim()));
        }
    }
    if !reason.trim().is_empty() {
        body.insert("reason".to_owned(), Value::from(reason.trim()));
    }
    Request::control(Method::Post, "/sessions/revoke").json(Value::Object(body))
}

// --- Tenants and memberships -------------------------------------------------

#[must_use]
pub fn tenants(parent: &str, metadata: &str, before: Option<&str>) -> Request {
    Request::control(Method::Get, "/tenants")
        .query("parent", Some(parent))
        .query("metadata", Some(metadata))
        .query("before", before)
}

/// A tenant's shares, on one side or both.
#[must_use]
pub fn tenant_shares(tenant: &str, side: &str) -> Request {
    Request::control(Method::Get, format!("/tenants/{}/shares", encode(tenant)))
        .query("side", Some(side))
}

#[must_use]
pub fn share(id: &str) -> Request {
    Request::control(Method::Get, format!("/shares/{}", encode(id)))
}

/// Offers a share, or changes its terms; `terms` is the body as given.
#[must_use]
pub fn offer_share(id: &str, terms: Value) -> Request {
    Request::control(Method::Put, format!("/shares/{}", encode(id))).json(terms)
}

#[must_use]
pub fn accept_share(id: &str) -> Request {
    Request::control(Method::Post, format!("/shares/{}/accept", encode(id)))
}

/// Revokes a share as its `owner` or `recipient`.
#[must_use]
pub fn revoke_share(id: &str, by: &str) -> Request {
    Request::control(Method::Post, format!("/shares/{}/revoke", encode(id))).json(json!({"by": by}))
}

// --- Registered scopes -------------------------------------------------------

/// Records a scope in `tenant`, with the scopes containing it.
#[must_use]
pub fn record_registered_scope(kind: &str, id: &str, tenant: &str, containers: &Value) -> Request {
    Request::control(
        Method::Put,
        format!(
            "/registered-scopes/{}/{}",
            encode(kind.trim()),
            encode(id.trim())
        ),
    )
    .json(json!({"tenant": tenant.trim(), "containers": containers}))
}

/// Registered scopes in kind and id order, after `after` (`(kind, id)`),
/// optionally of one tenant, kind or state.
#[must_use]
pub fn registered_scopes(
    tenant: &str,
    kind: &str,
    state: &str,
    after: Option<(&str, &str)>,
) -> Request {
    Request::control(Method::Get, "/registered-scopes")
        .query("tenant", Some(tenant))
        .query("kind", Some(kind))
        .query("state", Some(state))
        .query("after_kind", after.map(|(kind, _)| kind))
        .query("after_id", after.map(|(_, id)| id))
}

#[must_use]
pub fn remove_registered_scope(kind: &str, id: &str) -> Request {
    Request::control(
        Method::Delete,
        format!(
            "/registered-scopes/{}/{}",
            encode(kind.trim()),
            encode(id.trim())
        ),
    )
}

// --- Audit -------------------------------------------------------------------

/// Which audit records to list; blank fields don't filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditFilter {
    pub actor: String,
    pub target: String,
    pub operation: String,
    /// RFC 3339.
    pub since: String,
    /// RFC 3339.
    pub until: String,
}

/// Audit records, newest first, matching `filter`.
#[must_use]
pub fn audit(filter: &AuditFilter, before: Option<&str>) -> Request {
    Request::control(Method::Get, "/audit")
        .query("actor", Some(&filter.actor))
        .query("target", Some(&filter.target))
        .query("operation", Some(&filter.operation))
        .query("since", Some(&filter.since))
        .query("until", Some(&filter.until))
        .query("before", before)
}

// --- Batch -------------------------------------------------------------------

/// Applies a batch document (`{"operations": [...]}`) as given.
#[must_use]
pub fn batch(document: Value) -> Request {
    Request::control(Method::Post, "/batch").json(document)
}

#[must_use]
pub fn tenant(id: &str) -> Request {
    Request::control(Method::Get, format!("/tenants/{}", encode(id)))
}

/// A tenant under `parent` (root when blank), with `key` unless blank.
#[must_use]
pub fn create_tenant(
    id: &str,
    parent: &str,
    key: &str,
    facts: &Value,
    templates: &[String],
) -> Request {
    let parent = if parent.trim().is_empty() {
        "root"
    } else {
        parent.trim()
    };
    let mut body = json!({"parent": parent, "facts": facts, "templates": templates});
    if !key.trim().is_empty() {
        body["key"] = json!(key.trim());
    }
    Request::control(Method::Put, format!("/tenants/{}", encode(id))).json(body)
}

/// Gives a tenant that has none a key, for good.
#[must_use]
pub fn set_tenant_key(id: &str, key: &str) -> Request {
    Request::control(Method::Put, format!("/tenants/{}/key", encode(id)))
        .json(json!({"key": key.trim()}))
}

#[must_use]
pub fn set_tenant_facts(id: &str, facts: Value) -> Request {
    Request::control(Method::Put, format!("/tenants/{}/facts", encode(id))).json(facts)
}

#[must_use]
pub fn set_tenant_state(id: &str, state: &str) -> Request {
    Request::control(Method::Put, format!("/tenants/{}/state", encode(id)))
        .json(json!({"state": state}))
}

#[must_use]
pub fn memberships(tenant: &str, active: bool, metadata: &str) -> Request {
    Request::control(
        Method::Get,
        format!("/tenants/{}/memberships", encode(tenant)),
    )
    .query("active", active.then_some(true))
    .query("metadata", Some(metadata))
}

#[must_use]
pub fn membership(id: &str) -> Request {
    Request::control(Method::Get, format!("/memberships/{}", encode(id)))
}

#[must_use]
pub fn create_membership(id: &str, subject: &str, tenant: &str, facts: &Value) -> Request {
    Request::control(Method::Put, format!("/memberships/{}", encode(id)))
        .json(json!({"subject": subject.trim(), "tenant": tenant, "facts": facts}))
}

#[must_use]
pub fn set_membership_facts(id: &str, facts: Value) -> Request {
    Request::control(Method::Put, format!("/memberships/{}/facts", encode(id))).json(facts)
}

#[must_use]
pub fn end_membership(id: &str) -> Request {
    Request::control(Method::Post, format!("/memberships/{}/end", encode(id)))
}

// --- Catalog, templates, roles and assignments -------------------------------

#[must_use]
pub fn catalog() -> Request {
    Request::control(Method::Get, "/catalog")
}

#[must_use]
pub fn put_catalog(document: Value) -> Request {
    Request::control(Method::Put, "/catalog").json(document)
}

#[must_use]
pub fn templates() -> Request {
    Request::control(Method::Get, "/templates")
}

#[must_use]
pub fn put_template(key: &str, body: Value) -> Request {
    Request::control(Method::Put, format!("/templates/{}", encode(key))).json(body)
}

#[must_use]
pub fn roles(tenant: &str) -> Request {
    Request::control(Method::Get, format!("/tenants/{}/roles", encode(tenant)))
}

#[must_use]
pub fn put_role(tenant: &str, key: &str, body: Value) -> Request {
    Request::control(
        Method::Put,
        format!("/tenants/{}/roles/{}", encode(tenant), encode(key)),
    )
    .json(body)
}

#[must_use]
pub fn delete_role(tenant: &str, key: &str) -> Request {
    Request::control(
        Method::Delete,
        format!("/tenants/{}/roles/{}", encode(tenant), encode(key)),
    )
}

#[must_use]
pub fn global_assignments(subject: &str) -> Request {
    Request::control(
        Method::Get,
        format!("/subjects/{}/global-assignments", encode(subject)),
    )
}

#[must_use]
pub fn assign_global_role(subject: &str, role: &str) -> Request {
    Request::control(
        Method::Post,
        format!("/subjects/{}/global-assignments", encode(subject)),
    )
    .json(json!({"role": role.trim()}))
}

/// Assigns a tenant role to a membership, tenant-wide unless a scope kind
/// and id are both given.
#[must_use]
pub fn assign_membership_role(
    membership: &str,
    role: &str,
    scope_kind: &str,
    scope_id: &str,
) -> Request {
    let scope = (!scope_kind.trim().is_empty() && !scope_id.trim().is_empty())
        .then(|| json!({"kind": scope_kind.trim(), "id": scope_id.trim()}));
    Request::control(
        Method::Post,
        format!("/memberships/{}/assignments", encode(membership)),
    )
    .json(json!({"role": role.trim(), "scope": scope}))
}

#[must_use]
pub fn unassign(assignment: &str) -> Request {
    Request::control(
        Method::Delete,
        format!("/assignments/{}", encode(assignment)),
    )
}

#[must_use]
pub fn entitlements(subject: &str, tenant: &str) -> Request {
    Request::control(
        Method::Get,
        format!("/subjects/{}/entitlements", encode(subject)),
    )
    .query("tenant", Some(tenant))
}

#[must_use]
pub fn explain(subject: &str, tenant: &str, action: &str) -> Request {
    Request::control(
        Method::Get,
        format!("/subjects/{}/explain", encode(subject)),
    )
    .query("tenant", Some(tenant))
    .query("action", Some(action))
}

/// Explains the decision for `requirements`, optionally for one of the
/// subject's sessions, or as of `at` (RFC 3339) when history is enabled.
#[must_use]
pub fn explain_decision(
    subject: &str,
    tenant: &str,
    session: &str,
    at: &str,
    requirements: &Value,
) -> Request {
    let mut body = json!({"requirements": requirements});
    if !tenant.trim().is_empty() {
        body["tenant"] = json!(tenant.trim());
    }
    if !session.trim().is_empty() {
        body["session"] = json!(session.trim());
    }
    if !at.trim().is_empty() {
        body["at"] = json!(at.trim());
    }
    Request::control(
        Method::Post,
        format!("/subjects/{}/explain-decision", encode(subject)),
    )
    .json(body)
}

// --- Invites -----------------------------------------------------------------

/// An invite to `email`, or a link-only one when it is blank.
#[must_use]
pub fn create_invite(email: &str, tenant: &str, roles: &[String], hours: i64) -> Request {
    let tenant = (!tenant.trim().is_empty()).then(|| tenant.trim().to_owned());
    let mut body = json!({
        "tenant": tenant,
        "roles": roles,
        "expires_in_hours": hours,
    });
    if !email.trim().is_empty() {
        body["email"] = json!(email.trim());
    }
    Request::control(Method::Post, "/invites").json(body)
}

/// Which invites to list; blank fields don't filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InviteFilter {
    pub tenant: String,
    pub state: String,
    pub email: String,
    pub metadata: String,
}

/// Invites, newest first, matching `filter`.
#[must_use]
pub fn invites(filter: &InviteFilter, before: Option<&str>) -> Request {
    Request::control(Method::Get, "/invites")
        .query("tenant", Some(&filter.tenant))
        .query("state", Some(&filter.state))
        .query("email", Some(&filter.email))
        .query("metadata", Some(&filter.metadata))
        .query("before", before)
}

#[must_use]
pub fn invite(id: &str) -> Request {
    Request::control(Method::Get, format!("/invites/{}", encode(id)))
}

#[must_use]
pub fn revoke_invite(id: &str) -> Request {
    Request::control(Method::Post, format!("/invites/{}/revoke", encode(id)))
}

// --- Access requests ---------------------------------------------------------

/// Access requests, newest first, optionally for one tenant or in one state.
#[must_use]
pub fn access_requests(tenant: &str, state: &str, before: Option<&str>) -> Request {
    Request::control(Method::Get, "/access-requests")
        .query("tenant", Some(tenant))
        .query("state", Some(state))
        .query("before", before)
}

#[must_use]
pub fn access_request(id: &str) -> Request {
    Request::control(Method::Get, format!("/access-requests/{}", encode(id)))
}

/// Approves a request, making its subject a member with `roles`.
#[must_use]
pub fn approve_access_request(id: &str, roles: &[String]) -> Request {
    Request::control(
        Method::Post,
        format!("/access-requests/{}/approve", encode(id)),
    )
    .json(json!({"roles": roles}))
}

#[must_use]
pub fn deny_access_request(id: &str) -> Request {
    Request::control(
        Method::Post,
        format!("/access-requests/{}/deny", encode(id)),
    )
}

// --- OIDC clients ------------------------------------------------------------

#[must_use]
pub fn oidc_clients() -> Request {
    Request::control(Method::Get, "/oidc/clients")
}

#[must_use]
pub fn oidc_client(id: &str) -> Request {
    Request::control(Method::Get, format!("/oidc/clients/{}", encode(id)))
}

#[must_use]
pub fn put_oidc_client(id: &str, definition: Value) -> Request {
    Request::control(Method::Put, format!("/oidc/clients/{}", encode(id))).json(definition)
}

#[must_use]
pub fn new_client_secret(id: &str) -> Request {
    Request::control(Method::Post, format!("/oidc/clients/{}/secret", encode(id)))
}

#[must_use]
pub fn disable_oidc_client(id: &str) -> Request {
    Request::control(Method::Delete, format!("/oidc/clients/{}", encode(id)))
}

// --- Signing keys ------------------------------------------------------------

#[must_use]
pub fn signing_keys() -> Request {
    Request::control(Method::Get, "/signing-keys")
}

#[must_use]
pub fn revoke_signing_key(kid: &str) -> Request {
    Request::control(
        Method::Post,
        format!("/signing-keys/{}/revoke", encode(kid)),
    )
}

/// Splits a comma- or whitespace-separated list, dropping blanks.
///
/// ```
/// assert_eq!(
///     konklav_console::api::endpoints::list("admin, viewer  billing,"),
///     vec!["admin", "viewer", "billing"],
/// );
/// ```
#[must_use]
pub fn list(value: &str) -> Vec<String> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Method, Surface};

    #[test]
    fn logins_ask_for_a_browser_session_without_a_token() {
        let request = login_password("ada@example.com", "pw");
        assert_eq!(request.surface, Surface::Subject);
        assert!(!request.authenticated);
        assert_eq!(request.body.unwrap()["client"], "browser");
        assert!(!refresh().authenticated, "the cookie authenticates refresh");
    }

    #[test]
    fn erasure_and_the_report_are_control_plane_calls_for_one_subject() {
        let erase = erase_subject("s 1");
        assert_eq!(erase.url(), "/control/v1/subjects/s%201/erase");
        assert!(erase.authenticated);
        assert!(erase.body.is_none());
        assert_eq!(
            personal_data("s1").url(),
            "/control/v1/subjects/s1/personal-data"
        );
    }

    #[test]
    fn revocation_names_only_the_given_filters() {
        let filter = SessionFilter {
            subject: " s1 ".into(),
            tenant: "t1".into(),
            ..SessionFilter::default()
        };
        assert!(!filter.is_empty());
        assert!(SessionFilter::default().is_empty());
        let request = revoke_sessions(&filter, "");
        assert_eq!(request.url(), "/control/v1/sessions/revoke");
        assert_eq!(
            request.body.unwrap(),
            json!({"subject": "s1", "tenant": "t1"})
        );
    }

    #[test]
    fn session_listings_filter_by_subject_and_credential_only() {
        let filter = SessionFilter {
            subject: "s1".into(),
            tenant: "ignored".into(),
            ..SessionFilter::default()
        };
        assert_eq!(
            sessions(&filter, true, Some("x")).url(),
            "/control/v1/sessions?subject=s1&active=true&before=x"
        );
    }

    #[test]
    fn membership_assignments_are_scoped_only_with_kind_and_id() {
        let tenant_wide = assign_membership_role("m1", "editor", "project", "");
        assert_eq!(tenant_wide.body.unwrap()["scope"], Value::Null);
        let scoped = assign_membership_role("m1", "editor", "project", "p1");
        assert_eq!(
            scoped.body.unwrap()["scope"],
            json!({"kind": "project", "id": "p1"})
        );
    }

    #[test]
    fn decisions_are_explained_as_of_a_time_only_when_given() {
        let requirements = json!({"tenant": ["document:read"]});
        let now = explain_decision("s1", "t1", "", " ", &requirements);
        assert_eq!(now.body.unwrap().get("at"), None);
        let then = explain_decision("s1", "t1", "", " 2026-11-01T12:00:00Z ", &requirements);
        assert_eq!(then.body.unwrap()["at"], "2026-11-01T12:00:00Z");
    }

    #[test]
    fn invites_without_an_address_are_link_only() {
        let link_only = create_invite(" ", "", &[], 72).body.unwrap();
        assert_eq!(link_only.get("email"), None);
        let emailed = create_invite(" ada@example.com ", "", &[], 72)
            .body
            .unwrap();
        assert_eq!(emailed["email"], "ada@example.com");
    }

    #[test]
    fn access_requests_are_listed_and_decided_on_the_control_plane() {
        assert_eq!(
            access_requests(" t1 ", "pending", None).url(),
            "/control/v1/access-requests?tenant=t1&state=pending"
        );
        assert_eq!(
            access_requests("", "", None).url(),
            "/control/v1/access-requests"
        );
        let approve = approve_access_request("r/1", &list("viewer, admin"));
        assert_eq!(approve.url(), "/control/v1/access-requests/r%2F1/approve");
        assert_eq!(approve.body.unwrap(), json!({"roles": ["viewer", "admin"]}));
        assert_eq!(
            deny_access_request("r1").url(),
            "/control/v1/access-requests/r1/deny"
        );
    }

    #[test]
    fn tenants_default_to_the_root_parent() {
        let request = create_tenant("t1", " ", " ", &json!({}), &[]);
        let body = request.body.unwrap();
        assert_eq!(body["parent"], "root");
        assert_eq!(body.get("key"), None, "no key unless one is given");
        let keyed = create_tenant("t1", "acme", " acme-north ", &json!({}), &[]);
        assert_eq!(keyed.body.unwrap()["key"], "acme-north");
        assert_eq!(
            set_tenant_key("t1", "acme").url(),
            "/control/v1/tenants/t1/key"
        );
    }

    #[test]
    fn metadata_is_merge_patched_against_its_etag() {
        let request = patch_metadata(&Owner::Credential("c 1".into()), json!({"a": null}), "e1");
        assert_eq!(request.method, Method::Patch);
        assert_eq!(request.url(), "/control/v1/credentials/c%201/metadata");
        assert!(request.merge_patch);
        assert_eq!(request.if_match.as_deref(), Some("e1"));
        let unconditional = patch_metadata(&Owner::OidcClient("app".into()), json!({}), "");
        assert_eq!(unconditional.url(), "/control/v1/oidc/clients/app/metadata");
        assert_eq!(unconditional.if_match, None);
    }

    #[test]
    fn credential_settings_have_their_own_endpoints() {
        assert_eq!(
            set_mfa_requirement("c1", 1, true).body.unwrap(),
            json!({"mfa_factors_required": 1, "mfa_setup_pending": true})
        );
        let clear = set_slot_expiry("c1", "a", None);
        assert_eq!(clear.url(), "/control/v1/credentials/c1/slots/a/expiry");
        assert_eq!(clear.body.unwrap(), json!({"expires_at": null}));
        assert_eq!(
            set_session_flags("c1", &list("ops")).body.unwrap(),
            json!({"session_flags": ["ops"]})
        );
    }

    #[test]
    fn invites_are_listed_by_tenant_and_metadata() {
        let filter = InviteFilter {
            tenant: "acme".into(),
            state: "pending".into(),
            metadata: r#"{"team":"x"}"#.into(),
            ..InviteFilter::default()
        };
        assert_eq!(
            invites(&filter, Some("i1")).url(),
            "/control/v1/invites?tenant=acme&state=pending&metadata=%7B%22team%22%3A%22x%22%7D&before=i1"
        );
        assert_eq!(revoke_invite("i1").url(), "/control/v1/invites/i1/revoke");
    }

    #[test]
    fn registered_scopes_are_named_by_kind_and_id() {
        let record = record_registered_scope(" project ", "p/1", "t1", &json!([]));
        assert_eq!(record.url(), "/control/v1/registered-scopes/project/p%2F1");
        assert_eq!(
            record.body.unwrap(),
            json!({"tenant": "t1", "containers": []})
        );
        assert_eq!(
            remove_registered_scope("project", "p1").method,
            Method::Delete
        );
        assert_eq!(
            registered_scopes("t1", "", "removed", Some(("doc", "a b"))).url(),
            "/control/v1/registered-scopes?tenant=t1&state=removed&after_kind=doc&after_id=a%20b"
        );
    }

    #[test]
    fn shares_are_revoked_by_one_side() {
        assert_eq!(
            tenant_shares("t1", "").url(),
            "/control/v1/tenants/t1/shares"
        );
        assert_eq!(
            revoke_share("s1", "owner").body.unwrap(),
            json!({"by": "owner"})
        );
    }

    #[test]
    fn the_audit_log_is_filtered_by_what_is_given() {
        let filter = AuditFilter {
            target: "t1".into(),
            operation: "PUT /v1/tenants/{id}".into(),
            ..AuditFilter::default()
        };
        assert_eq!(
            audit(&filter, Some("a1")).url(),
            "/control/v1/audit?target=t1&operation=PUT%20%2Fv1%2Ftenants%2F%7Bid%7D&before=a1"
        );
    }

    #[test]
    fn user_input_cannot_escape_its_path_segment() {
        assert_eq!(
            subject("../signing-keys").url(),
            "/control/v1/subjects/..%2Fsigning-keys"
        );
    }
}
