//! What Konklav returns, as far as the console reads it.
//!
//! These are transport DTOs owned by the console, not the server's models:
//! they keep only the fields the console shows, and documents the operator
//! edits as a whole (facts, policies, the catalog) stay JSON.

use serde::Deserialize;
use serde_json::Value;

/// An access token from login, MFA or refresh.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    /// `partial`, `identity` or `tenant`.
    pub token_kind: String,
    pub expires_in: i64,
    pub session_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Factor {
    pub id: String,
    /// `totp` or `email_code`.
    pub kind: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct OwnCapabilities {
    pub subject: String,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Subject {
    pub id: String,
    /// `human` or `service`.
    pub kind: String,
    /// `active`, `disabled` or `erased`.
    pub state: String,
    pub created_at: String,
    /// When the subject was erased, if it was.
    #[serde(default)]
    pub erased_at: Option<String>,
    /// What it signs in as; only listings carry it.
    #[serde(default)]
    pub identifiers: Vec<String>,
    /// An object, opaque to Konklav.
    #[serde(default)]
    pub metadata: Value,
    /// Sent back as `If-Match` when patching `metadata`.
    #[serde(default)]
    pub metadata_etag: String,
}

impl Subject {
    /// Whether the subject was erased: only its id, kind and state are
    /// left, and nothing can be attached to it.
    #[must_use]
    pub fn is_erased(&self) -> bool {
        self.state == "erased"
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SubjectPage {
    pub subjects: Vec<Subject>,
    pub next: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SubjectDetail {
    #[serde(flatten)]
    pub subject: Subject,
    pub credentials: Vec<Credential>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Slot {
    pub created_at: String,
    pub expires_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Slots {
    pub a: Slot,
    pub b: Slot,
}

/// The account a federated credential stands for at its identity provider.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Federated {
    pub provider: String,
    pub subject: String,
    pub email: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Credential {
    pub id: String,
    pub subject_id: String,
    pub kind: String,
    pub identifier: String,
    pub mfa_factors_required: i16,
    #[serde(default)]
    pub slots: Option<Slots>,
    #[serde(default)]
    pub federated: Option<Federated>,
    pub replaces: Option<String>,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub revoked_reason: Option<String>,
    pub break_glass: bool,
    /// Whether its subject has yet to set up the MFA factors it requires.
    #[serde(default)]
    pub mfa_setup_pending: bool,
    #[serde(default)]
    pub session_flags: Vec<String>,
    /// An object, opaque to Konklav.
    #[serde(default)]
    pub metadata: Value,
    /// Sent back as `If-Match` when patching `metadata`.
    #[serde(default)]
    pub metadata_etag: String,
}

impl Credential {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    /// Only active local passwords and secret keys can be break-glass
    /// credentials.
    #[must_use]
    pub fn can_be_break_glass(&self) -> bool {
        self.is_active() && matches!(self.kind.as_str(), "password" | "secret_key")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SecretKeys {
    pub a: String,
    pub b: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CreatedCredential {
    pub credential: Credential,
    #[serde(default)]
    pub secret_keys: Option<SecretKeys>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct RotatedSlot {
    pub slot: String,
    pub secret_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Session {
    pub id: String,
    pub subject_id: String,
    /// None only for an ended session of an erased subject.
    pub credential_id: Option<String>,
    pub tenant_id: Option<String>,
    pub membership_id: Option<String>,
    pub stage: String,
    pub client_kind: String,
    pub amr: Vec<String>,
    pub flags: Vec<String>,
    pub impersonator_subject_id: Option<String>,
    #[serde(default)]
    pub parent_session_id: Option<String>,
    pub oidc_client_id: Option<String>,
    #[serde(default)]
    pub oidc_scopes: Vec<String>,
    /// MFA factors verified in the session.
    #[serde(default)]
    pub mfa_factors: Vec<String>,
    /// The DPoP key thumbprint of a bound session.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    #[serde(default)]
    pub auth_time: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub revoked_reason: Option<String>,
}

impl Session {
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SessionPage {
    pub sessions: Vec<Session>,
    pub next: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct RevokedSessions {
    pub revoked: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Tenant {
    pub id: String,
    pub parent_id: Option<String>,
    /// `active`, `suspended` or `deleted`.
    pub state: String,
    pub facts: Value,
    /// Its tenant key, usable instead of its id; it never changes.
    #[serde(default)]
    pub key: Option<String>,
    pub created_at: String,
    /// An object, opaque to Konklav.
    #[serde(default)]
    pub metadata: Value,
    /// Sent back as `If-Match` when patching `metadata`.
    #[serde(default)]
    pub metadata_etag: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct TenantPage {
    pub tenants: Vec<Tenant>,
    pub next: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Membership {
    pub id: String,
    pub subject_id: String,
    pub tenant_id: String,
    /// `active` or `ended`.
    pub state: String,
    pub facts: Value,
    pub managed_by: Option<String>,
    pub created_at: String,
    /// An object, opaque to Konklav.
    #[serde(default)]
    pub metadata: Value,
    /// Sent back as `If-Match` when patching `metadata`.
    #[serde(default)]
    pub metadata_etag: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct MembershipDetail {
    #[serde(flatten)]
    pub membership: Membership,
    pub assignments: Vec<Assignment>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AssignmentTarget {
    /// `membership` or `subject`.
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Scope {
    pub kind: String,
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Assignment {
    pub id: String,
    pub role_id: String,
    pub target: AssignmentTarget,
    pub scope: Option<Scope>,
    pub managed_by: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Role {
    pub id: String,
    pub tenant_id: String,
    pub key: String,
    pub template: Option<String>,
    pub priority: i32,
    pub metadata: Value,
    pub policies: Value,
    #[serde(default)]
    pub builtin: bool,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Template {
    pub key: String,
    pub description: String,
    pub metadata: Value,
    pub policies: Value,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Entitlements {
    pub global: Vec<String>,
    pub tenant: Vec<String>,
    pub scoped: Vec<ScopedActions>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ScopedActions {
    pub kind: String,
    pub id: String,
    pub actions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Explanation {
    pub action: String,
    pub contributions: Vec<Contribution>,
    pub granted_at: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Contribution {
    pub assignment: String,
    pub level: String,
    pub policy: String,
    pub effect: String,
    pub priority: i32,
    pub from_template: bool,
}

/// Why a decision allows or denies.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct DecisionExplanation {
    /// The check API's decision, when explained for a session.
    #[serde(default)]
    pub decision: Option<Value>,
    pub allowed: bool,
    pub checks: Vec<DecisionCheck>,
    pub actions: Vec<ActionExplanation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct DecisionCheck {
    pub check: String,
    pub passed: bool,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ActionExplanation {
    pub action: String,
    pub level: String,
    #[serde(default)]
    pub owner_tenant: Option<String>,
    pub granted: bool,
    pub message: String,
    pub contributions: Vec<Contribution>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SigningKey {
    pub kid: String,
    pub algorithm: String,
    pub published_at: String,
    pub activated_at: Option<String>,
    pub retired_at: Option<String>,
    pub revoked_at: Option<String>,
}

impl SigningKey {
    /// `active`, `published` (not yet signing), `retired` or `revoked`.
    #[must_use]
    pub fn status(&self) -> &'static str {
        if self.revoked_at.is_some() {
            "revoked"
        } else if self.retired_at.is_some() {
            "retired"
        } else if self.activated_at.is_some() {
            "active"
        } else {
            "published"
        }
    }
}

/// An OIDC client registration. `raw` keeps the whole registration so the
/// operator can edit its definition.
#[derive(Clone, Debug, PartialEq)]
pub struct OidcClient {
    pub id: String,
    pub kind: String,
    pub audience: String,
    pub redirect_uris: Vec<String>,
    pub has_secret: bool,
    pub disabled_at: Option<String>,
    pub metadata: Value,
    pub metadata_etag: String,
    pub raw: Value,
}

impl<'de> Deserialize<'de> for OidcClient {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            id: String,
            kind: String,
            audience: String,
            #[serde(default)]
            redirect_uris: Vec<String>,
            #[serde(default)]
            has_secret: bool,
            disabled_at: Option<String>,
            #[serde(default)]
            metadata: Value,
            #[serde(default)]
            metadata_etag: String,
        }
        let raw = Value::deserialize(deserializer)?;
        let fields = Fields::deserialize(&raw).map_err(serde::de::Error::custom)?;
        Ok(Self {
            id: fields.id,
            kind: fields.kind,
            audience: fields.audience,
            redirect_uris: fields.redirect_uris,
            has_secret: fields.has_secret,
            disabled_at: fields.disabled_at,
            metadata: fields.metadata,
            metadata_etag: fields.metadata_etag,
            raw,
        })
    }
}

impl OidcClient {
    /// The registration as `PUT /v1/oidc/clients/{id}` takes it: without
    /// the fields Konklav keeps itself.
    #[must_use]
    pub fn definition(&self) -> Value {
        let mut definition = self.raw.clone();
        if let Some(fields) = definition.as_object_mut() {
            for key in [
                "id",
                "has_secret",
                "disabled_at",
                "metadata_etag",
                "created_at",
                "updated_at",
            ] {
                fields.remove(key);
            }
        }
        definition
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NewClientSecret {
    pub client_secret: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CreatedInvite {
    pub invite_id: String,
    pub expires_at: String,
    /// A link-only invite's token, shown only once.
    #[serde(default)]
    pub token: Option<String>,
}

/// An invite, without its token.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Invite {
    pub id: String,
    /// None for a link-only invite.
    pub email: Option<String>,
    pub tenant: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub global_roles: Vec<String>,
    pub membership: Option<String>,
    /// `pending`, `redeemed`, `revoked` or `expired`.
    pub state: String,
    pub expires_at: String,
    /// When it was redeemed or revoked.
    pub consumed_at: Option<String>,
    #[serde(default)]
    pub sign_up: bool,
    #[serde(default)]
    pub mfa_factors_required: i32,
    #[serde(default)]
    pub public_metadata: Value,
    pub invited_by: Option<String>,
    /// An object, opaque to Konklav.
    #[serde(default)]
    pub metadata: Value,
    /// Sent back as `If-Match` when patching `metadata`.
    #[serde(default)]
    pub metadata_etag: String,
}

impl Invite {
    /// Who it is for: an address, or whoever holds its link.
    #[must_use]
    pub fn addressee(&self) -> String {
        self.email
            .clone()
            .unwrap_or_else(|| "a link-only invite".to_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct InvitePage {
    pub invites: Vec<Invite>,
    pub next: Option<String>,
}

/// A share of one tenant's scope with another tenant.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Share {
    pub id: String,
    pub owner: String,
    pub recipient: String,
    pub scope: Scope,
    #[serde(default)]
    pub recipient_scope: Option<Scope>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub attributes: Value,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
    /// `offered`, `accepted` or `revoked`.
    pub state: String,
    pub accepted_at: Option<String>,
    pub revoked_at: Option<String>,
    /// `owner` or `recipient`.
    pub revoked_by: Option<String>,
    pub created_at: String,
    /// An object, opaque to Konklav.
    #[serde(default)]
    pub metadata: Value,
    /// Sent back as `If-Match` when patching `metadata`.
    #[serde(default)]
    pub metadata_etag: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ShareList {
    pub shares: Vec<Share>,
}

/// A relying system's object, recorded with its tenant.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct RegisteredScope {
    pub kind: String,
    pub id: String,
    pub tenant: String,
    #[serde(default)]
    pub containers: Vec<Scope>,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct RegisteredScopePage {
    pub scopes: Vec<RegisteredScope>,
    /// The last scope listed, when there may be more.
    pub next: Option<Scope>,
}

/// A control-plane change that succeeded.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct AuditRecord {
    pub id: String,
    pub recorded_at: String,
    /// `None` for the bootstrap token.
    pub actor: Option<String>,
    pub session: Option<String>,
    /// Method and route, such as `PUT /v1/subjects/{id}`.
    pub operation: String,
    pub path: String,
    #[serde(default)]
    pub targets: std::collections::BTreeMap<String, String>,
    pub created: Option<String>,
    pub status: u16,
    pub batch: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct AuditPage {
    pub records: Vec<AuditRecord>,
    pub next: Option<String>,
}

/// One operation's answer in a committed batch.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct BatchResult {
    pub status: u16,
    pub body: Value,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct BatchResults {
    pub results: Vec<BatchResult>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn client_definitions_drop_what_konklav_keeps() {
        let client: OidcClient = serde_json::from_value(json!({
            "id": "tool",
            "kind": "confidential",
            "redirect_uris": ["https://tool.example/cb"],
            "scopes": ["openid"],
            "audience": "tool",
            "has_secret": true,
            "disabled_at": null,
            "created_at": "2026-10-01T00:00:00Z",
            "updated_at": "2026-10-01T00:00:00Z",
        }))
        .unwrap();
        assert!(client.has_secret);
        assert_eq!(
            client.definition(),
            json!({
                "kind": "confidential",
                "redirect_uris": ["https://tool.example/cb"],
                "scopes": ["openid"],
                "audience": "tool",
            })
        );
    }

    #[test]
    fn subject_details_flatten_the_subject() {
        let detail: SubjectDetail = serde_json::from_value(json!({
            "id": "s1", "kind": "human", "state": "active",
            "created_at": "2026-10-01T00:00:00Z",
            "credentials": [{
                "id": "c1", "subject_id": "s1", "kind": "password",
                "identifier": "ada@example.com", "mfa_factors_required": 0,
                "replaces": null, "created_at": "2026-10-01T00:00:00Z",
                "revoked_at": null, "revoked_reason": null, "break_glass": false,
            }],
        }))
        .unwrap();
        assert_eq!(detail.subject.kind, "human");
        assert!(!detail.subject.is_erased());
        assert!(detail.credentials[0].can_be_break_glass());
    }

    #[test]
    fn an_erased_subject_reads_as_erased() {
        let erased: Subject = serde_json::from_value(json!({
            "id": "s1", "kind": "human", "state": "erased",
            "created_at": "2026-10-01T00:00:00Z",
            "erased_at": "2026-11-11T16:03:26Z",
        }))
        .unwrap();
        assert!(erased.is_erased());
        assert_eq!(erased.erased_at.as_deref(), Some("2026-11-11T16:03:26Z"));
    }

    #[test]
    fn only_active_local_credentials_can_be_break_glass() {
        let mut credential = Credential {
            id: "c1".into(),
            subject_id: "s1".into(),
            kind: "email_link".into(),
            identifier: "ada@example.com".into(),
            mfa_factors_required: 0,
            slots: None,
            federated: None,
            replaces: None,
            created_at: String::new(),
            revoked_at: None,
            revoked_reason: None,
            break_glass: false,
            mfa_setup_pending: false,
            session_flags: Vec::new(),
            metadata: Value::Null,
            metadata_etag: String::new(),
        };
        assert!(!credential.can_be_break_glass());
        credential.kind = "secret_key".into();
        assert!(credential.can_be_break_glass());
        credential.revoked_at = Some("2026-10-02T00:00:00Z".into());
        assert!(!credential.can_be_break_glass());
    }

    #[test]
    fn signing_key_status_follows_its_lifecycle() {
        let mut key = SigningKey {
            kid: "k".into(),
            algorithm: "EdDSA".into(),
            published_at: String::new(),
            activated_at: None,
            retired_at: None,
            revoked_at: None,
        };
        assert_eq!(key.status(), "published");
        key.activated_at = Some(String::new());
        assert_eq!(key.status(), "active");
        key.retired_at = Some(String::new());
        assert_eq!(key.status(), "retired");
        key.revoked_at = Some(String::new());
        assert_eq!(key.status(), "revoked");
    }
}

/// Browser options for a passkey ceremony, and the token that finishes it.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct Ceremony {
    pub ceremony: String,
    pub options: serde_json::Value,
}

/// One of the operator's own passkeys.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Passkey {
    pub id: String,
    pub label: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// A signed-in person's request for a membership in a tenant.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AccessRequest {
    pub id: String,
    pub subject_id: String,
    pub tenant_id: String,
    /// `pending`, `approved`, `denied` or `withdrawn`.
    pub state: String,
    pub membership_id: Option<String>,
    pub created_at: String,
    pub decided_at: Option<String>,
    /// Who approved, denied or withdrew it; none for the bootstrap token.
    #[serde(default)]
    pub decided_by: Option<String>,
}

impl AccessRequest {
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.state == "pending"
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AccessRequestPage {
    pub access_requests: Vec<AccessRequest>,
    pub next: Option<String>,
}
