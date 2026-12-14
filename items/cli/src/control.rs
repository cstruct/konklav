//! Typed control-plane calls over `konklav-api`, for the CLI's commands.
//!
//! Each call is one request with the session's bound token. Konklav's
//! errors come back as [`Error::Api`].

use konklav_api::{
    AccessRequest, AccessRequestPage, AccessRequestQuery, ApproveAccessRequest, AssignRole,
    AuditPage, AuditQuery, Batch, BatchResults, CatalogDocument, CreateCredential, CreateInvite,
    CreateMembership, CreateSubject, CreateTenant, CreatedCredential, CreatedInvite, Credential,
    Deleted, EntitlementQuery, Entitlements, Explanation, Invite, InvitePage, InviteQuery,
    Membership, MembershipDetail, MembershipQuery, MfaRequirement, OidcClient,
    OidcClientDefinition, OidcClientSecret, PersonalDataReport, PutRole, PutTemplate,
    ReplacePassword, RevokeCredential, RevokeSessions, RevokedKey, RevokedSessions, Role,
    RoleAssignment, RotateSlot, RotatedSlot, SecretSlot, Session as KonklavSession, SessionPage,
    SessionQuery, SetTenantKey, SetTenantState, SigningKey, SlotExpiry, Subject, SubjectDetail,
    SubjectPage, SubjectQuery, Template, Tenant, TenantPage, TenantQuery, TenantState, Written,
};
use konklav_core::TenantId;
use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{Error, Result};
use crate::session::{Session, Surface};

/// A path segment, percent-encoded so that an argument can't reach another
/// endpoint.
#[must_use]
pub fn segment(value: &str) -> String {
    // A URL parser resolves `.` and `..` segments, so their dots are
    // encoded too.
    if value == "." || value == ".." {
        return value.replace('.', "%2E");
    }
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// `path` with `query`'s set fields as its query string.
///
/// # Errors
///
/// A local error when `query` can't be serialized.
///
/// # Panics
///
/// Never: the URL it builds on is a constant.
pub fn with_query(path: &str, query: &impl Serialize) -> Result<String> {
    let value = serde_json::to_value(query).map_err(|e| Error::local(e.to_string()))?;
    let mut url = url::Url::parse("http://query.invalid").expect("a valid URL");
    {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in value.as_object().into_iter().flatten() {
            match value {
                serde_json::Value::Null | serde_json::Value::Bool(false) => {}
                serde_json::Value::String(text) => {
                    pairs.append_pair(key, text);
                }
                other => {
                    pairs.append_pair(key, &other.to_string());
                }
            }
        }
    }
    Ok(match url.query() {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_owned(),
    })
}

impl Session {
    /// Sends a control-plane request and reads Konklav's answer as `T`.
    ///
    /// # Errors
    ///
    /// [`Error::Api`] when Konklav refuses, and the session's own errors.
    pub async fn call<T: DeserializeOwned>(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T> {
        let body = body
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| Error::local(e.to_string()))?;
        let response = self
            .send(method, Surface::Control, path, body)
            .await?
            .ok()?;
        serde_json::from_slice(&response.body)
            .map_err(|e| Error::local(format!("unexpected answer from {path}: {e}")))
    }

    async fn get<T: DeserializeOwned>(&mut self, path: &str) -> Result<T> {
        self.call(Method::GET, path, None::<&()>).await
    }

    // --- Tenants ---------------------------------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn tenants(&mut self, query: &TenantQuery) -> Result<TenantPage> {
        self.get(&with_query("/v1/tenants", query)?).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn tenant(&mut self, id: &str) -> Result<Tenant> {
        self.get(&format!("/v1/tenants/{}", segment(id))).await
    }

    /// Creates a tenant with a new id.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn create_tenant(&mut self, tenant: &CreateTenant) -> Result<Tenant> {
        let id = uuid::Uuid::now_v7();
        let written: Written<Tenant> = self
            .call(Method::PUT, &format!("/v1/tenants/{id}"), Some(tenant))
            .await?;
        Ok(written.value)
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn set_tenant_state(&mut self, id: &str, state: TenantState) -> Result<Tenant> {
        let written: Written<Tenant> = self
            .call(
                Method::PUT,
                &format!("/v1/tenants/{}/state", segment(id)),
                Some(&SetTenantState { state }),
            )
            .await?;
        Ok(written.value)
    }

    // --- Subjects --------------------------------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn subjects(&mut self, query: &SubjectQuery) -> Result<SubjectPage> {
        self.get(&with_query("/v1/subjects", query)?).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn subject(&mut self, id: &str) -> Result<SubjectDetail> {
        self.get(&format!("/v1/subjects/{}", segment(id))).await
    }

    /// Creates a subject with a new id.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn create_subject(&mut self, subject: &CreateSubject) -> Result<Subject> {
        let id = uuid::Uuid::now_v7();
        self.call(Method::PUT, &format!("/v1/subjects/{id}"), Some(subject))
            .await
    }

    /// Disables (`enable` false) or enables a subject.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn set_subject_enabled(&mut self, id: &str, enable: bool) -> Result<Subject> {
        let verb = if enable { "enable" } else { "disable" };
        let written: Written<Subject> = self
            .call(
                Method::POST,
                &format!("/v1/subjects/{}/{verb}", segment(id)),
                None::<&()>,
            )
            .await?;
        Ok(written.value)
    }

    /// Sets how many MFA factors a password credential requires, and
    /// whether its subject sets them up when next signing in.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn set_mfa_requirement(
        &mut self,
        credential: &str,
        requirement: &MfaRequirement,
    ) -> Result<Credential> {
        self.call(
            Method::PUT,
            &format!("/v1/credentials/{}/mfa-requirement", segment(credential)),
            Some(requirement),
        )
        .await
    }

    // --- Invites ---------------------------------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn invites(&mut self, query: &InviteQuery) -> Result<InvitePage> {
        self.get(&with_query("/v1/invites", query)?).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn audit(&mut self, query: &AuditQuery) -> Result<AuditPage> {
        self.get(&with_query("/v1/audit", query)?).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn invite(&mut self, id: &str) -> Result<Invite> {
        self.get(&format!("/v1/invites/{}", segment(id))).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn create_invite(&mut self, invite: &CreateInvite) -> Result<CreatedInvite> {
        let written: Written<CreatedInvite> =
            self.call(Method::POST, "/v1/invites", Some(invite)).await?;
        Ok(written.value)
    }

    /// The login page's link that redeems a link-only invite's `token`,
    /// `{url}/login/#invite=<token>`, or `None` when the server doesn't
    /// serve the login page (or can't be asked). The token goes in the
    /// fragment, which browsers never send to a server.
    ///
    /// # Errors
    ///
    /// A usage error when the profile's URL can't be joined with the
    /// page's path.
    // r[impl item.cli.invite-link]
    pub async fn invite_link(&self, token: &str) -> Result<Option<String>> {
        let context = self.context();
        let config = context.url(Surface::Subject, "/login/config.json")?;
        let served = context
            .http()
            .get(config)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success());
        if !served {
            return Ok(None);
        }
        let mut page = context.url(Surface::Subject, "/login/")?;
        page.set_fragment(Some(&format!("invite={token}")));
        Ok(Some(page.into()))
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn revoke_invite(&mut self, id: &str) -> Result<Invite> {
        self.call(
            Method::POST,
            &format!("/v1/invites/{}/revoke", segment(id)),
            None::<&()>,
        )
        .await
    }

    // --- Roles -----------------------------------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn roles(&mut self, tenant: &str) -> Result<Vec<Role>> {
        self.get(&format!("/v1/tenants/{}/roles", segment(tenant)))
            .await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn role(&mut self, tenant: &str, key: &str) -> Result<Role> {
        self.get(&format!(
            "/v1/tenants/{}/roles/{}",
            segment(tenant),
            segment(key)
        ))
        .await
    }

    /// Creates or replaces a role.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn put_role(&mut self, tenant: &str, key: &str, role: &PutRole) -> Result<Role> {
        let written: Written<Role> = self
            .call(
                Method::PUT,
                &format!("/v1/tenants/{}/roles/{}", segment(tenant), segment(key)),
                Some(role),
            )
            .await?;
        Ok(written.value)
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn delete_role(&mut self, tenant: &str, key: &str) -> Result<Deleted> {
        let written: Written<Deleted> = self
            .call(
                Method::DELETE,
                &format!("/v1/tenants/{}/roles/{}", segment(tenant), segment(key)),
                None::<&()>,
            )
            .await?;
        Ok(written.value)
    }

    // --- Assignments -----------------------------------------------------

    /// A subject's global role assignments.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn global_assignments(&mut self, subject: &str) -> Result<Vec<RoleAssignment>> {
        self.get(&format!(
            "/v1/subjects/{}/global-assignments",
            segment(subject)
        ))
        .await
    }

    /// Assigns a role to a subject globally, or within a membership.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn assign(&mut self, target: &Target, assign: &AssignRole) -> Result<RoleAssignment> {
        let path = match target {
            Target::Subject(id) => format!("/v1/subjects/{}/global-assignments", segment(id)),
            Target::Membership(id) => format!("/v1/memberships/{}/assignments", segment(id)),
        };
        let written: Written<RoleAssignment> = self.call(Method::POST, &path, Some(assign)).await?;
        Ok(written.value)
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn unassign(&mut self, id: &str) -> Result<Deleted> {
        let written: Written<Deleted> = self
            .call(
                Method::DELETE,
                &format!("/v1/assignments/{}", segment(id)),
                None::<&()>,
            )
            .await?;
        Ok(written.value)
    }

    // --- Sessions, explain and batches ----------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn sessions(&mut self, query: &SessionQuery) -> Result<SessionPage> {
        self.get(&with_query("/v1/sessions", query)?).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn konklav_session(&mut self, id: &str) -> Result<KonklavSession> {
        self.get(&format!("/v1/sessions/{}", segment(id))).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn revoke_sessions(&mut self, revoke: &RevokeSessions) -> Result<RevokedSessions> {
        self.call(Method::POST, "/v1/sessions/revoke", Some(revoke))
            .await
    }

    /// Why `subject` may or may not do `action`, in `tenant` if given.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn explain(
        &mut self,
        subject: &str,
        action: &str,
        tenant: Option<&str>,
    ) -> Result<Explanation> {
        let query = konklav_api::ExplainQuery {
            tenant: tenant.map(str::to_owned),
            action: action.to_owned(),
        };
        self.get(&with_query(
            &format!("/v1/subjects/{}/explain", segment(subject)),
            &query,
        )?)
        .await
    }

    // --- Paging and the tenant keys of filters --------------------------

    /// Every row of a paged list: follows each page's `next`, as `before`,
    /// until there is none. `rows` names the page's field holding them.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    // r[impl item.cli.all-pages]
    pub async fn all_pages(
        &mut self,
        path: &str,
        query: &impl Serialize,
        rows: &str,
    ) -> Result<Vec<Value>> {
        let mut query = serde_json::to_value(query).map_err(|e| Error::local(e.to_string()))?;
        let mut all = Vec::new();
        loop {
            let page: Value = self.get(&with_query(path, &query)?).await?;
            all.extend(page[rows].as_array().into_iter().flatten().cloned());
            match &page["next"] {
                Value::Null => return Ok(all),
                next => query["before"] = next.clone(),
            }
        }
    }

    /// A tenant's id, from its id, its key or `root`. Filters that take
    /// only ids, such as revoking a tenant's sessions, take keys this way.
    ///
    /// # Errors
    ///
    /// See [`Session::call`]; `NOT_FOUND` for no such tenant.
    pub async fn tenant_id(&mut self, tenant: &str) -> Result<TenantId> {
        if let Ok(id) = tenant.parse() {
            return Ok(id);
        }
        Ok(self.tenant(tenant).await?.id)
    }

    // --- Tenant edits and memberships -----------------------------------

    /// Replaces a tenant's facts.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn set_tenant_facts(&mut self, tenant: &str, facts: &Value) -> Result<Tenant> {
        let written: Written<Tenant> = self
            .call(
                Method::PUT,
                &format!("/v1/tenants/{}/facts", segment(tenant)),
                Some(facts),
            )
            .await?;
        Ok(written.value)
    }

    /// Gives a tenant that has none a key.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn set_tenant_key(&mut self, tenant: &str, key: &str) -> Result<Tenant> {
        let written: Written<Tenant> = self
            .call(
                Method::PUT,
                &format!("/v1/tenants/{}/key", segment(tenant)),
                Some(&SetTenantKey {
                    key: key.to_owned(),
                }),
            )
            .await?;
        Ok(written.value)
    }

    /// A tenant's memberships.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn memberships(
        &mut self,
        tenant: &str,
        query: &MembershipQuery,
    ) -> Result<Vec<Membership>> {
        self.get(&with_query(
            &format!("/v1/tenants/{}/memberships", segment(tenant)),
            query,
        )?)
        .await
    }

    /// A membership with its role assignments.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn membership(&mut self, id: &str) -> Result<MembershipDetail> {
        self.get(&format!("/v1/memberships/{}", segment(id))).await
    }

    /// Creates a membership with a new id.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn create_membership(&mut self, membership: &CreateMembership) -> Result<Membership> {
        let id = uuid::Uuid::now_v7();
        let written: Written<Membership> = self
            .call(
                Method::PUT,
                &format!("/v1/memberships/{id}"),
                Some(membership),
            )
            .await?;
        Ok(written.value)
    }

    /// Ends a membership.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn end_membership(&mut self, id: &str) -> Result<Membership> {
        let written: Written<Membership> = self
            .call(
                Method::POST,
                &format!("/v1/memberships/{}/end", segment(id)),
                None::<&()>,
            )
            .await?;
        Ok(written.value)
    }

    /// Replaces a membership's facts.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn set_membership_facts(&mut self, id: &str, facts: &Value) -> Result<Membership> {
        let written: Written<Membership> = self
            .call(
                Method::PUT,
                &format!("/v1/memberships/{}/facts", segment(id)),
                Some(facts),
            )
            .await?;
        Ok(written.value)
    }

    // --- Credentials -----------------------------------------------------

    /// Creates a credential for a subject. A secret key's secrets come back
    /// once, in `secret_keys`.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn create_credential(
        &mut self,
        subject: &str,
        credential: &CreateCredential,
    ) -> Result<CreatedCredential> {
        self.call(
            Method::POST,
            &format!("/v1/subjects/{}/credentials", segment(subject)),
            Some(credential),
        )
        .await
    }

    /// Revokes a credential.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn revoke_credential(
        &mut self,
        id: &str,
        revoke: &RevokeCredential,
    ) -> Result<Credential> {
        let written: Written<Credential> = self
            .call(
                Method::POST,
                &format!("/v1/credentials/{}/revoke", segment(id)),
                Some(revoke),
            )
            .await?;
        Ok(written.value)
    }

    /// Replaces a password credential with a new one.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn replace_password(
        &mut self,
        id: &str,
        replace: &ReplacePassword,
    ) -> Result<Credential> {
        let written: Written<Credential> = self
            .call(
                Method::POST,
                &format!("/v1/credentials/{}/replace", segment(id)),
                Some(replace),
            )
            .await?;
        Ok(written.value)
    }

    /// Rotates one slot of a secret key; its new secret comes back once.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn rotate_slot(
        &mut self,
        id: &str,
        slot: SecretSlot,
        rotate: &RotateSlot,
    ) -> Result<RotatedSlot> {
        self.call(
            Method::POST,
            &format!(
                "/v1/credentials/{}/slots/{}/rotate",
                segment(id),
                slot_name(slot)
            ),
            Some(rotate),
        )
        .await
    }

    /// Sets when one slot of a secret key expires.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn set_slot_expiry(
        &mut self,
        id: &str,
        slot: SecretSlot,
        expiry: &SlotExpiry,
    ) -> Result<Credential> {
        self.call(
            Method::PUT,
            &format!(
                "/v1/credentials/{}/slots/{}/expiry",
                segment(id),
                slot_name(slot)
            ),
            Some(expiry),
        )
        .await
    }

    // --- Subjects: erasure and personal data ----------------------------

    /// Erases a subject. It can't be undone.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn erase_subject(&mut self, id: &str) -> Result<Subject> {
        let written: Written<Subject> = self
            .call(
                Method::POST,
                &format!("/v1/subjects/{}/erase", segment(id)),
                None::<&()>,
            )
            .await?;
        Ok(written.value)
    }

    /// Everything Konklav holds about a subject.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn personal_data(&mut self, id: &str) -> Result<PersonalDataReport> {
        self.get(&format!("/v1/subjects/{}/personal-data", segment(id)))
            .await
    }

    /// A subject's entitlements, globally or in a tenant.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn entitlements(
        &mut self,
        subject: &str,
        query: &EntitlementQuery,
    ) -> Result<Entitlements> {
        self.get(&with_query(
            &format!("/v1/subjects/{}/entitlements", segment(subject)),
            query,
        )?)
        .await
    }

    // --- Access requests -------------------------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn access_requests(
        &mut self,
        query: &AccessRequestQuery,
    ) -> Result<AccessRequestPage> {
        self.get(&with_query("/v1/access-requests", query)?).await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn access_request(&mut self, id: &str) -> Result<AccessRequest> {
        self.get(&format!("/v1/access-requests/{}", segment(id)))
            .await
    }

    /// Approves an access request: its subject becomes a member.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn approve_access_request(
        &mut self,
        id: &str,
        approve: &ApproveAccessRequest,
    ) -> Result<AccessRequest> {
        let written: Written<AccessRequest> = self
            .call(
                Method::POST,
                &format!("/v1/access-requests/{}/approve", segment(id)),
                Some(approve),
            )
            .await?;
        Ok(written.value)
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn deny_access_request(&mut self, id: &str) -> Result<AccessRequest> {
        let written: Written<AccessRequest> = self
            .call(
                Method::POST,
                &format!("/v1/access-requests/{}/deny", segment(id)),
                None::<&()>,
            )
            .await?;
        Ok(written.value)
    }

    // --- Templates and the catalog --------------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn templates(&mut self) -> Result<Vec<Template>> {
        self.get("/v1/templates").await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn template(&mut self, key: &str) -> Result<Template> {
        self.get(&format!("/v1/templates/{}", segment(key))).await
    }

    /// Creates or replaces a role template.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn put_template(&mut self, key: &str, template: &PutTemplate) -> Result<Template> {
        let written: Written<Template> = self
            .call(
                Method::PUT,
                &format!("/v1/templates/{}", segment(key)),
                Some(template),
            )
            .await?;
        Ok(written.value)
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn catalog(&mut self) -> Result<CatalogDocument> {
        self.get("/v1/catalog").await
    }

    /// Replaces the action catalog.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn put_catalog(&mut self, catalog: &CatalogDocument) -> Result<CatalogDocument> {
        let written: Written<CatalogDocument> =
            self.call(Method::PUT, "/v1/catalog", Some(catalog)).await?;
        Ok(written.value)
    }

    // --- OIDC clients and signing keys ----------------------------------

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn oidc_clients(&mut self) -> Result<Vec<OidcClient>> {
        self.get("/v1/oidc/clients").await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn oidc_client(&mut self, id: &str) -> Result<OidcClient> {
        self.get(&format!("/v1/oidc/clients/{}", segment(id))).await
    }

    /// Registers or replaces an OIDC client.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn put_oidc_client(
        &mut self,
        id: &str,
        definition: &OidcClientDefinition,
    ) -> Result<OidcClient> {
        self.call(
            Method::PUT,
            &format!("/v1/oidc/clients/{}", segment(id)),
            Some(definition),
        )
        .await
    }

    /// Disables an OIDC client; its registration stays.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn disable_oidc_client(&mut self, id: &str) -> Result<OidcClient> {
        self.call(
            Method::DELETE,
            &format!("/v1/oidc/clients/{}", segment(id)),
            None::<&()>,
        )
        .await
    }

    /// Issues a new client secret, shown only once.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn new_client_secret(&mut self, id: &str) -> Result<OidcClientSecret> {
        self.call(
            Method::POST,
            &format!("/v1/oidc/clients/{}/secret", segment(id)),
            None::<&()>,
        )
        .await
    }

    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn signing_keys(&mut self) -> Result<Vec<SigningKey>> {
        self.get("/v1/signing-keys").await
    }

    /// Revokes a signing key: tokens it signed stop verifying.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn revoke_signing_key(&mut self, kid: &str) -> Result<RevokedKey> {
        self.call(
            Method::POST,
            &format!("/v1/signing-keys/{}/revoke", segment(kid)),
            None::<&()>,
        )
        .await
    }

    // --- Metadata --------------------------------------------------------

    /// Merge-patches the metadata of the object at `path`, such as
    /// `/v1/subjects/{id}`, if its entity tag is still `if_match` when
    /// given. Answers the patched object.
    ///
    /// # Errors
    ///
    /// See [`Session::call`]; `PRECONDITION_FAILED` when the metadata
    /// changed since `if_match` was read.
    pub async fn patch_metadata(
        &mut self,
        path: &str,
        patch: &Value,
        if_match: Option<&str>,
    ) -> Result<Value> {
        let response = self
            .send_with(
                Method::PATCH,
                Surface::Control,
                &format!("{path}/metadata"),
                Some(patch.clone()),
                if_match,
            )
            .await?
            .ok()?;
        response.json()
    }

    /// Applies a batch. Without an idempotency key, one is made, so that a
    /// retry of this call can't apply it twice.
    ///
    /// # Errors
    ///
    /// See [`Session::call`].
    pub async fn apply_batch(&mut self, batch: &Batch) -> Result<BatchResults> {
        let mut batch = batch.clone();
        batch
            .idempotency_key
            .get_or_insert_with(|| uuid::Uuid::new_v4().to_string());
        self.call(Method::POST, "/v1/batch", Some(&batch)).await
    }
}

/// A secret key slot's name in a path.
fn slot_name(slot: SecretSlot) -> &'static str {
    match slot {
        SecretSlot::A => "a",
        SecretSlot::B => "b",
    }
}

/// Who a role is assigned to.
#[derive(Debug, Clone)]
pub enum Target {
    /// A subject, globally.
    Subject(String),
    /// A membership, within its tenant.
    Membership(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_stay_in_their_segment() {
        assert_eq!(segment("acme-north"), "acme-north");
        assert_eq!(segment("../sign-out"), "..%2Fsign-out");
        assert_eq!(segment("a b?c#d"), "a%20b%3Fc%23d");
        assert_eq!(segment(".."), "%2E%2E");
    }

    #[test]
    fn queries_carry_only_what_is_set() {
        let query = SessionQuery {
            active: true,
            limit: Some(5),
            ..SessionQuery::default()
        };
        assert_eq!(
            with_query("/v1/sessions", &query).unwrap(),
            "/v1/sessions?active=true&limit=5"
        );
        assert_eq!(
            with_query("/v1/sessions", &SessionQuery::default()).unwrap(),
            "/v1/sessions"
        );
        let query = TenantQuery {
            parent: Some("root".into()),
            ..TenantQuery::default()
        };
        assert_eq!(
            with_query("/v1/tenants", &query).unwrap(),
            "/v1/tenants?parent=root"
        );
    }
}
