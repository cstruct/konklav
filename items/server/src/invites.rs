//! Invites: an operator invites someone, optionally into a tenant with
//! roles. An emailed invite's token is delivered to the address, whose owner
//! redeems it with a password. A link-only invite's token is shown once, for
//! the relying system to share; whoever holds it redeems it, signed in or
//! with an existing account's password, or, if the invite lets a newcomer
//! sign up, with a new one's. Anyone holding a token may preview the invite
//! first. A tenant's member holding `konklav:tenant:invite` there makes
//! link-only invites into it on the subject-facing surface, giving only
//! roles they hold there. Every invite records who made it.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{Duration, Utc};
use diesel_async::AsyncConnection;
use konklav_api::{
    CreateInvite, CreateTenantInvite, CreatedInvite, Invite, InvitePage, InvitePreview,
    InviteQuery, InviteState, PreviewState, TenantInviteQuery,
};

use crate::client_address::ClientAddress;
use crate::control_api::{Written, created_status};
use crate::db::Db;
use konklav_authn::{PasswordCheck, generate_secret, hash_challenge_secret};
use konklav_core::{CredentialId, MembershipId, SubjectId, TenantId};
use konklav_store::challenges::{self, NewChallenge, Purpose};
use konklav_store::credentials::{
    self, CredentialData, CredentialKind, NewCredential, PasswordData,
};
use konklav_store::roles::{self, AssignmentTarget};
use konklav_store::subjects::{self, SubjectKind, SubjectState};
use konklav_store::{compile_input, events, memberships, tenants};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::capabilities::Operator;
use crate::error::{ApiError, ApiJson, ErrorCode};
use crate::subject_api::{
    Client, SessionRequest, begin_attempt, begin_token_attempt, check_password,
    invalid_credentials, start_passwordless_session, start_session,
};
use crate::{AppState, capabilities, metadata, pacing};

/// Creating invites on the control plane, with the `OpenAPI` description
/// taken from the handler's `#[utoipa::path]`. Redeeming one is on the
/// subject-facing surface.
pub(crate) fn invites() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create_invite, list_invites))
        .routes(routes!(get_invite))
        .routes(routes!(revoke_invite))
}

/// Previewing and redeeming invites, paced; and making, listing and
/// revoking a tenant's link-only invites, for a member holding
/// `konklav:tenant:invite` there.
/// The routes' `OpenAPI` description, for the subject-facing API document.
pub(crate) fn subject_documented() -> utoipa_axum::router::OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(redeem_invite))
        .routes(routes!(preview_invite))
        .routes(routes!(create_tenant_invite, list_tenant_invites))
        .routes(routes!(invitable_roles))
        .routes(routes!(revoke_tenant_invite))
}

pub fn subject_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/invites/redeem", post(redeem_invite))
        .route("/invites/preview", post(preview_invite))
        .route_layer(middleware::from_fn_with_state(state.clone(), pacing::pace))
        .route(
            "/tenants/{id}/invites",
            post(create_tenant_invite).get(list_tenant_invites),
        )
        .route("/tenants/{id}/invites/roles", get(invitable_roles))
        .route(
            "/tenants/{id}/invites/{invite}/revoke",
            post(revoke_tenant_invite),
        )
}

#[derive(Serialize, Deserialize, Default)]
struct InviteDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    roles: Vec<String>,
    #[serde(default = "empty_object")]
    facts: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    membership: Option<MembershipId>,
    /// Left out when empty, so invites created before it existed compare
    /// equal on an idempotent repeat.
    #[serde(default = "empty_object", skip_serializing_if = "is_empty_object")]
    public_metadata: serde_json::Value,
    /// Left out when false, as `public_metadata` is when empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    sign_up: bool,
    /// How many MFA factors a newcomer's credential requires; left out
    /// when none, as `public_metadata` is when empty.
    #[serde(default, skip_serializing_if = "is_zero")]
    mfa_factors_required: i16,
    /// Global role keys; left out when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    global_roles: Vec<String>,
    /// Who made it; left out of the comparison of an idempotent repeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invited_by: Option<SubjectId>,
}

/// An invite's details without its inviter, as an idempotent repeat
/// compares them.
// r[impl authn.invite.inviter]
fn without_inviter(details: &serde_json::Value) -> serde_json::Value {
    let mut details = details.clone();
    if let Some(object) = details.as_object_mut() {
        object.remove("invited_by");
    }
    details
}

fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &i16) -> bool {
    *value == 0
}

fn is_empty_object(value: &serde_json::Value) -> bool {
    value.as_object().is_some_and(serde_json::Map::is_empty)
}

/// The size limit of an invite's public metadata, in bytes of compact JSON.
const PUBLIC_METADATA_LIMIT: usize = 1024;

/// A link-only invite has no recipient.
fn is_link_only(invite: &challenges::Challenge) -> bool {
    invite.recipient.is_empty()
}

fn token_of(invite: uuid::Uuid, secret: &str) -> String {
    format!("{invite}.{secret}")
}

/// Invites someone, optionally to a tenant.
///
/// With an `email`, the invite token is delivered (as `delivery.requested`)
/// and never returned. Without one, the invite is link-only: nothing is
/// delivered, and `token` shows the token once, for the relying system to
/// share as a link that whoever holds it may redeem.
/// Idempotent on a caller-chosen `id`: repeating the request with the same
/// content returns 200 and delivers nothing again; for a pending link-only
/// invite it shows a new token and stops accepting the first.
#[utoipa::path(post, path = "/invites", tag = "invites",
    request_body = CreateInvite,
    responses(
        (status = 201, description = "Created. An emailed invite's token is delivered to the address, never returned; a link-only invite's is in `token`, shown only once.", body = Written<CreatedInvite>),
        (status = 200, description = "Already existed with the same content; nothing is delivered again. A pending link-only invite's new token is in `token`.", body = Written<CreatedInvite>),
    ))]
// r[impl metadata.write.create]
// r[impl metadata.invites]
// r[impl authn.invite.emailed]
// r[impl authn.invite.link-only]
// r[impl authn.invite.inviter]
async fn create_invite(
    db: Db,
    Extension(operator): Extension<Operator>,
    limit: metadata::Limit,
    ApiJson(body): ApiJson<CreateInvite>,
) -> Result<(StatusCode, Json<Written<CreatedInvite>>), ApiError> {
    create(db, limit, body, Inviter::Operator(operator)).await
}

/// Who makes an invite.
#[derive(Clone, Copy)]
enum Inviter {
    /// An operator, with `konklav:invites:manage`.
    Operator(Operator),
    /// A member of the invite's tenant, with `konklav:tenant:invite` there.
    Member(SubjectId),
}

impl Inviter {
    fn subject(self) -> Option<SubjectId> {
        match self {
            Self::Operator(operator) => operator.subject,
            Self::Member(subject) => Some(subject),
        }
    }
}

async fn create(
    db: Db,
    limit: metadata::Limit,
    body: CreateInvite,
    inviter: Inviter,
) -> Result<(StatusCode, Json<Written<CreatedInvite>>), ApiError> {
    limit.check(&body.metadata)?;
    check_request(&body, inviter)?;
    let mut conn = db.get().await?;
    let tenant = stored_tenant(&mut conn, body.tenant.as_deref()).await?;
    let id = body.id.unwrap_or_else(uuid::Uuid::now_v7);
    let secret = generate_secret();
    let expires_at = Utc::now() + Duration::hours(body.expires_in_hours.clamp(1, 24 * 30));
    // A link-only invite has no recipient.
    let recipient = body
        .email
        .as_deref()
        .map(credentials::normalize_identifier)
        .unwrap_or_default();
    let details = serde_json::to_value(InviteDetails {
        tenant: tenant.clone(),
        roles: body.roles.clone(),
        facts: body.facts.clone(),
        membership: body.membership,
        public_metadata: body.public_metadata.clone(),
        sign_up: body.sign_up,
        mfa_factors_required: body.mfa_factors_required,
        global_roles: body.global_roles.clone(),
        invited_by: inviter.subject(),
    })
    .unwrap_or_default();
    let (expires_at, created, token, cursor) = conn
        .transaction::<_, ApiError, _>(async |conn| {
            // r[impl platform.idempotency.client-ids]
            if body.id.is_some()
                && let Ok(existing) = challenges::get(conn, id).await
            {
                return repeat(
                    conn,
                    &existing,
                    (&recipient, &details, &body.metadata),
                    &secret,
                )
                .await;
            }
            if let Some(reference) = &tenant {
                check_roles(conn, reference, &body.roles, inviter).await?;
            }
            if let Inviter::Operator(operator) = inviter {
                check_global_roles(conn, &body.global_roles, operator).await?;
            }
            // What Postgres stored, to the microsecond, so a repeat answers
            // the same `expires_at`.
            let created = challenges::create_with_metadata(
                conn,
                NewChallenge {
                    id,
                    purpose: Purpose::Invite,
                    subject_id: None,
                    credential_id: None,
                    mfa_factor_id: None,
                    session_id: None,
                    recipient: recipient.clone(),
                    secret_hash: hash_challenge_secret(&id.to_string(), &secret),
                    details: details.clone(),
                    expires_at,
                },
                &body.metadata,
            )
            .await?;
            let token = if is_link_only(&created) {
                Some(token_of(id, &secret))
            } else {
                request_delivery(conn, &created, &secret).await?;
                None
            };
            Ok((
                created.expires_at,
                true,
                token,
                events::last_in_transaction(conn).await?,
            ))
        })
        .await?;
    Ok((
        created_status(created),
        Json(Written {
            value: CreatedInvite {
                invite_id: id,
                expires_at,
                token,
            },
            cursor,
        }),
    ))
}

/// Checks what an invite asks for, before anything is stored.
fn check_request(body: &CreateInvite, inviter: Inviter) -> Result<(), ApiError> {
    // r[impl metadata.public]
    check_public_metadata(&body.public_metadata)?;
    if body
        .email
        .as_ref()
        .is_some_and(|email| !email.contains('@'))
    {
        return Err(ApiError::invalid_request("email must be an email address"));
    }
    // r[impl authn.invite.sign-up]
    if body.sign_up && body.email.is_some() {
        return Err(ApiError::invalid_request(
            "only a link-only invite can let a newcomer sign up",
        ));
    }
    // r[impl authn.invite.sign-up-mfa]
    if body.mfa_factors_required < 0 {
        return Err(ApiError::invalid_request(
            "mfa_factors_required must not be negative",
        ));
    }
    if body.mfa_factors_required > 0 && !body.sign_up {
        return Err(ApiError::invalid_request(
            "only an invite that lets a newcomer sign up can require MFA factors",
        ));
    }
    // r[impl authn.invite.global-roles]
    if !body.global_roles.is_empty() && matches!(inviter, Inviter::Member(_)) {
        return Err(ApiError::invalid_request(
            "a member's invite can't give global roles",
        ));
    }
    if (!body.roles.is_empty() || body.membership.is_some()) && body.tenant.is_none() {
        return Err(ApiError::invalid_request(
            "roles and memberships need a tenant",
        ));
    }
    Ok(())
}

/// The tenant an invite keeps: an id as given, or the id of the tenant a
/// key names, resolved now.
async fn stored_tenant(
    conn: &mut konklav_store::Connection,
    reference: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let Some(reference) = reference else {
        return Ok(None);
    };
    Ok(Some(match crate::tenant_refs::parse(reference)? {
        tenants::Reference::Key(_) => crate::tenant_refs::require(conn, reference)
            .await?
            .to_string(),
        tenants::Reference::Id(_) => reference.to_owned(),
    }))
}

/// Checks that the tenant `reference` names exists and has each of `roles`.
/// A member may give only roles their membership there holds tenant-wide,
/// and none that names a `konklav:` action.
async fn check_roles(
    conn: &mut konklav_store::Connection,
    reference: &str,
    keys: &[String],
    inviter: Inviter,
) -> Result<(), ApiError> {
    let tenant = crate::tenant_refs::require(conn, reference).await?;
    tenants::get(conn, tenant)
        .await
        .map_err(|_| ApiError::not_found("tenant"))?;
    let held = match inviter {
        Inviter::Operator(_) => None,
        Inviter::Member(subject) => Some(held_roles(conn, subject, tenant).await?),
    };
    for key in keys {
        let role = roles::get(conn, tenant, key)
            .await
            .map_err(|_| ApiError::not_found("role"))?;
        let Some(held) = &held else { continue };
        // r[impl authn.invite.tenant-roles]
        if !held.contains(&role.id) {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                format!("you can only invite others into roles you hold, and not `{key}`"),
            ));
        }
        if capabilities::named_by_role(conn, &role).await? {
            return Err(ApiError::invalid_request(format!(
                "role `{key}` names a konklav: action, which a member's invite can't give"
            )));
        }
    }
    Ok(())
}

/// Checks that each of `keys` is a global role, and that the operator may
/// grant those that name a `konklav:` action, as assigning them directly
/// would require.
// r[impl authn.invite.global-roles]
// r[impl authz.control-plane.escalation]
async fn check_global_roles(
    conn: &mut konklav_store::Connection,
    keys: &[String],
    operator: Operator,
) -> Result<(), ApiError> {
    for key in keys {
        let role = roles::get(conn, tenants::ROOT, key)
            .await
            .map_err(|_| ApiError::not_found("global role"))?;
        if capabilities::named_by_role(conn, &role).await? {
            operator.require_all(&format!(
                "an invite giving global role `{key}`, which grants control-plane capabilities,"
            ))?;
        }
    }
    Ok(())
}

/// The roles `subject`'s active membership in `tenant` is assigned
/// tenant-wide; none without one.
// r[impl authn.invite.tenant-roles]
pub(crate) async fn held_roles(
    conn: &mut konklav_store::Connection,
    subject: SubjectId,
    tenant: TenantId,
) -> Result<Vec<uuid::Uuid>, ApiError> {
    let Some(membership) = memberships::find_active(conn, subject, tenant).await? else {
        return Ok(Vec::new());
    };
    Ok(roles::assignments_of_membership(conn, membership.id)
        .await?
        .into_iter()
        .filter(|assignment| assignment.scope.is_none())
        .map(|assignment| assignment.role_id)
        .collect())
}

/// Answers an idempotent repeat of a create: the same invite again, with a
/// new token for a pending link-only invite, since Konklav keeps only the
/// token's hash; or a conflict when the content differs.
// r[impl authn.invite.link-only]
async fn repeat(
    conn: &mut konklav_store::Connection,
    existing: &challenges::Challenge,
    (recipient, details, metadata): (&str, &serde_json::Value, &serde_json::Value),
    secret: &str,
) -> Result<
    (
        chrono::DateTime<Utc>,
        bool,
        Option<String>,
        Option<konklav_core::Cursor>,
    ),
    ApiError,
> {
    let id = existing.id;
    let same = existing.purpose == Purpose::Invite.as_str()
        && existing.recipient == recipient
        && without_inviter(&existing.details) == without_inviter(details)
        && existing.metadata == *metadata;
    if !same {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!("invite {id} already exists with other content"),
        ));
    }
    let shown = is_link_only(existing)
        && challenges::replace_secret(
            conn,
            id,
            &hash_challenge_secret(&id.to_string(), secret),
            Utc::now(),
        )
        .await?;
    Ok((
        existing.expires_at,
        false,
        shown.then(|| token_of(id, secret)),
        None,
    ))
}

/// Checks that `public_metadata` is an object within its small limit.
// r[impl metadata.public]
fn check_public_metadata(public_metadata: &serde_json::Value) -> Result<(), ApiError> {
    if !public_metadata.is_object() {
        return Err(ApiError::invalid_request(
            "public_metadata must be a JSON object",
        ));
    }
    let size = serde_json::to_vec(public_metadata).map_or(usize::MAX, |bytes| bytes.len());
    if size > PUBLIC_METADATA_LIMIT {
        return Err(ApiError::new(
            ErrorCode::MetadataTooLarge,
            format!(
                "public_metadata takes {size} bytes, more than the {PUBLIC_METADATA_LIMIT} allowed"
            ),
        ));
    }
    Ok(())
}

/// Asks for the invite's token to be delivered, with the invite's id and
/// metadata so the deliverer can write the message.
// r[impl metadata.invites]
async fn request_delivery(
    conn: &mut konklav_store::Connection,
    invite: &challenges::Challenge,
    secret: &str,
) -> Result<(), ApiError> {
    events::append(
        conn,
        "delivery.requested",
        serde_json::json!({
            "channel": "email",
            "recipient": invite.recipient,
            "purpose": "invite",
            "subject": null,
            "material": {"token": token_of(invite.id, secret)},
            "expires_at": invite.expires_at.timestamp(),
            "invite": invite.id,
            "metadata": invite.metadata,
        }),
    )
    .await?;
    Ok(())
}

/// Lists invites, newest first.
///
/// Optionally only those to one tenant or email address, in one state, or
/// whose metadata matches a filter.
// r[impl metadata.invites]
// r[impl metadata.filter]
// r[impl authn.invite.list-filters]
#[utoipa::path(get, path = "/invites", tag = "invites", params(InviteQuery),
    responses((status = 200, body = InvitePage)))]
async fn list_invites(
    db: Db,
    Query(query): Query<InviteQuery>,
) -> Result<Json<InvitePage>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let filter = metadata::filter(query.metadata.as_deref())?;
    let mut conn = db.get().await?;
    let tenant = crate::tenant_refs::require_some(&mut conn, query.tenant.as_deref()).await?;
    let email = query
        .email
        .as_deref()
        .map(credentials::normalize_identifier);
    let found = challenges::list_invites(
        &mut conn,
        challenges::InviteFilter {
            tenant,
            metadata: filter.as_ref(),
            link_only: false,
            email: email.as_deref(),
            state: query.state.map(|state| match state {
                InviteState::Pending => challenges::InviteState::Pending,
                InviteState::Redeemed => challenges::InviteState::Redeemed,
                InviteState::Revoked => challenges::InviteState::Revoked,
                InviteState::Expired => challenges::InviteState::Expired,
            }),
        },
        query.before,
        limit,
    )
    .await?;
    let next = (i64::try_from(found.len()) == Ok(limit))
        .then(|| found.last().map(|invite| invite.id))
        .flatten();
    Ok(Json(InvitePage {
        invites: found.into_iter().map(invite).collect(),
        next,
    }))
}

/// Gets an invite, without its token.
#[utoipa::path(get, path = "/invites/{id}", tag = "invites", params(("id" = uuid::Uuid, Path)),
    responses((status = 200, body = Invite)))]
async fn get_invite(db: Db, Path(id): Path<String>) -> Result<Json<Invite>, ApiError> {
    let id = parse_invite_id(&id)?;
    let mut conn = db.get().await?;
    Ok(Json(invite(find_invite(&mut conn, id).await?)))
}

/// Revokes an invite, so it can no longer be redeemed.
///
/// Redeeming a revoked invite fails as redeeming an expired one does.
/// Revoking it again answers the same; a redeemed invite can't be revoked.
// r[impl authn.invite.revoke]
#[utoipa::path(post, path = "/invites/{id}/revoke", tag = "invites", params(("id" = uuid::Uuid, Path)),
    responses(
        (status = 200, body = Invite),
        (status = 409, description = "Already redeemed", body = konklav_api::ErrorResponse),
    ))]
async fn revoke_invite(db: Db, Path(id): Path<String>) -> Result<Json<Invite>, ApiError> {
    let id = parse_invite_id(&id)?;
    let mut conn = db.get().await?;
    find_invite(&mut conn, id).await?;
    Ok(Json(revoke(&mut conn, id).await?))
}

/// Revokes the invite `id`, again harmlessly; a redeemed one conflicts.
// r[impl authn.invite.revoke]
async fn revoke(conn: &mut konklav_store::Connection, id: uuid::Uuid) -> Result<Invite, ApiError> {
    challenges::revoke(conn, id, Utc::now()).await?;
    let revoked = find_invite(conn, id).await?;
    if revoked.revoked_at.is_none() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the invite was already redeemed",
        ));
    }
    Ok(invite(revoked))
}

/// The calling member and the tenant in the path, if the member's own full
/// session holds `konklav:tenant:invite` tenant-wide there, or globally.
// r[impl authn.invite.tenant]
// r[impl authz.tenant-capability]
async fn tenant_inviter(
    state: &AppState,
    conn: &mut konklav_store::Connection,
    headers: &HeaderMap,
    tenant: &str,
) -> Result<(SubjectId, TenantId), ApiError> {
    let caller = crate::flows::own_session(state, conn, headers)
        .await?
        .subject_id;
    let refused = || {
        ApiError::new(
            ErrorCode::Forbidden,
            "inviting others into this tenant needs `konklav:tenant:invite` there",
        )
    };
    // A key no tenant has is refused as a tenant the caller may not invite into.
    let tenant = crate::tenant_refs::resolve(conn, tenant)
        .await?
        .ok_or_else(refused)?;
    let entitlements = compile_input::load(conn, caller, Some(tenant))
        .await?
        .compile();
    if entitlements.tenant.contains(capabilities::TENANT_INVITE)
        || entitlements.global.contains(capabilities::TENANT_INVITE)
    {
        Ok((caller, tenant))
    } else {
        Err(ApiError::new(
            ErrorCode::Forbidden,
            "inviting others into this tenant needs `konklav:tenant:invite` there",
        ))
    }
}

/// Invites someone into a tenant.
///
/// A link-only invite into the tenant, as the control plane's
/// `POST /v1/invites` makes one, its token shown once, and its inviter the
/// calling member, who needs `konklav:tenant:invite` there and may give
/// only roles they hold there. Idempotent on a caller-chosen `id`, as on
/// the control plane.
#[utoipa::path(post, path = "/tenants/{id}/invites", operation_id = "create_tenant_invite",
    tag = "invites",
    params(("id" = String, Path, description = "The tenant's id or key")),
    request_body = CreateTenantInvite,
    security(("bearer" = [])),
    responses(
        (status = 201, description = "Created; the token is in `token`, shown only once.", body = Written<CreatedInvite>),
        (status = 200, description = "Already existed with the same content; a pending invite's new token is in `token`.", body = Written<CreatedInvite>),
    ))]
// r[impl authn.invite.tenant]
// r[impl authn.invite.inviter]
async fn create_tenant_invite(
    State(state): State<AppState>,
    db: Db,
    limit: metadata::Limit,
    headers: HeaderMap,
    Path(tenant): Path<String>,
    ApiJson(body): ApiJson<CreateTenantInvite>,
) -> Result<(StatusCode, Json<Written<CreatedInvite>>), ApiError> {
    let (member, tenant) = {
        let mut conn = state.pool.get().await?;
        tenant_inviter(&state, &mut conn, &headers, &tenant).await?
    };
    create(
        db,
        limit,
        body.into_invite(tenant.to_string()),
        Inviter::Member(member),
    )
    .await
}

/// Lists a tenant's invites.
///
/// The tenant's link-only invites, newest first; never an emailed
/// invite's address. For a member holding `konklav:tenant:invite` there.
#[utoipa::path(get, path = "/tenants/{id}/invites", operation_id = "list_tenant_invites",
    tag = "invites",
    params(("id" = String, Path, description = "The tenant's id or key"), TenantInviteQuery),
    security(("bearer" = [])),
    responses((status = 200, body = InvitePage)))]
// r[impl authn.invite.tenant]
async fn list_tenant_invites(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
    Query(query): Query<TenantInviteQuery>,
) -> Result<Json<InvitePage>, ApiError> {
    let mut conn = state.pool.get().await?;
    let (_, tenant) = tenant_inviter(&state, &mut conn, &headers, &tenant).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let found = challenges::list_invites(
        &mut conn,
        challenges::InviteFilter {
            tenant: Some(tenant),
            link_only: true,
            ..challenges::InviteFilter::default()
        },
        query.before,
        limit,
    )
    .await?;
    let next = (i64::try_from(found.len()) == Ok(limit))
        .then(|| found.last().map(|invite| invite.id))
        .flatten();
    Ok(Json(InvitePage {
        invites: found.into_iter().map(invite).collect(),
        next,
    }))
}

/// The roles a member's invite may give.
#[derive(Serialize, utoipa::ToSchema)]
struct InvitableRoles {
    /// Their keys, sorted.
    roles: Vec<String>,
}

/// Lists the roles a member's invites may give.
///
/// The keys of the roles the calling member's invites may give in the
/// tenant: those their membership holds tenant-wide that name no
/// `konklav:` action. For a member holding `konklav:tenant:invite` there.
#[utoipa::path(get, path = "/tenants/{id}/invites/roles", operation_id = "list_invitable_roles",
    tag = "invites",
    params(("id" = String, Path, description = "The tenant's id or key")),
    security(("bearer" = [])),
    responses((status = 200, body = InvitableRoles)))]
// r[impl authn.invite.tenant-roles-listed]
async fn invitable_roles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(tenant): Path<String>,
) -> Result<Json<InvitableRoles>, ApiError> {
    let mut conn = state.pool.get().await?;
    let (member, tenant) = tenant_inviter(&state, &mut conn, &headers, &tenant).await?;
    let held = held_roles(&mut conn, member, tenant).await?;
    let mut keys = Vec::new();
    for role in roles::list(&mut conn, tenant).await? {
        if held.contains(&role.id) && !capabilities::named_by_role(&mut conn, &role).await? {
            keys.push(role.key);
        }
    }
    keys.sort();
    Ok(Json(InvitableRoles { roles: keys }))
}

/// Revokes a tenant's invite.
///
/// Revokes one of the tenant's link-only invites; any other is not found.
/// For a member holding `konklav:tenant:invite` there.
#[utoipa::path(post, path = "/tenants/{id}/invites/{invite}/revoke",
    operation_id = "revoke_tenant_invite", tag = "invites",
    params(("id" = String, Path, description = "The tenant's id or key"), ("invite" = uuid::Uuid, Path, description = "The invite's id")),
    security(("bearer" = [])),
    responses((status = 200, body = Invite)))]
// r[impl authn.invite.tenant]
async fn revoke_tenant_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((tenant, id)): Path<(String, String)>,
) -> Result<Json<Invite>, ApiError> {
    let mut conn = state.pool.get().await?;
    let (_, tenant) = tenant_inviter(&state, &mut conn, &headers, &tenant).await?;
    let id = parse_invite_id(&id)?;
    let found = find_invite(&mut conn, id).await?;
    let details: InviteDetails = serde_json::from_value(found.details.clone()).unwrap_or_default();
    let into = details.tenant.as_deref().and_then(tenants::parse_reference);
    if !is_link_only(&found) || into != Some(tenants::Reference::Id(tenant)) {
        return Err(ApiError::not_found("invite"));
    }
    Ok(Json(revoke(&mut conn, id).await?))
}

fn parse_invite_id(id: &str) -> Result<uuid::Uuid, ApiError> {
    id.parse()
        .map_err(|_| ApiError::invalid_request("invite id must be a UUID"))
}

async fn find_invite(
    conn: &mut konklav_store::Connection,
    id: uuid::Uuid,
) -> Result<challenges::Challenge, ApiError> {
    match challenges::get(conn, id).await {
        Ok(challenge) if challenge.purpose == Purpose::Invite.as_str() => Ok(challenge),
        _ => Err(ApiError::not_found("invite")),
    }
}

pub(crate) fn invite(challenge: challenges::Challenge) -> Invite {
    let state = if challenge.revoked_at.is_some() {
        InviteState::Revoked
    } else if challenge.consumed_at.is_some() {
        InviteState::Redeemed
    } else if challenge.is_usable(Utc::now()) {
        InviteState::Pending
    } else {
        InviteState::Expired
    };
    let details: InviteDetails = serde_json::from_value(challenge.details).unwrap_or_default();
    let link_only = challenge.recipient.is_empty();
    Invite {
        id: challenge.id,
        email: (!link_only).then_some(challenge.recipient),
        tenant: details.tenant,
        roles: details.roles,
        membership: details.membership,
        state,
        expires_at: challenge.expires_at,
        consumed_at: challenge.consumed_at,
        metadata_etag: metadata::etag(&challenge.metadata),
        metadata: challenge.metadata,
        public_metadata: details.public_metadata,
        sign_up: details.sign_up,
        mfa_factors_required: details.mfa_factors_required,
        global_roles: details.global_roles,
        invited_by: details.invited_by,
    }
}

/// An invite's redemption. Signed in, it takes only the token.
#[derive(Deserialize, utoipa::ToSchema)]
struct RedeemInvite {
    /// The invite's token.
    token: String,
    /// A new password for an emailed invite's address, or that address's
    /// existing one; or, with `identifier`, a link-only invite redeemer's.
    #[serde(default)]
    password: Option<String>,
    /// For a link-only invite redeemed without a session: the login
    /// identifier of the existing password credential `password` proves,
    /// or, with `sign_up`, of the new one it becomes.
    #[serde(default)]
    identifier: Option<String>,
    /// Signs up: makes a new account of `identifier` and `password`, if the
    /// invite lets a newcomer do so (`authn.invite.sign-up`).
    #[serde(default)]
    sign_up: bool,
    #[serde(flatten)]
    session: SessionRequest,
}

/// An invite to preview.
#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = InvitePreviewRequest)]
struct PreviewRequest {
    /// The invite's token.
    token: String,
}

/// The password credential already registered for `email`, if any, after
/// checking `password` against it: redeeming an invite to an existing
/// account proves ownership with that account's password. The check counts
/// toward the login limits, like any check of a password.
///
/// It checks out its own database connections and holds none while it
/// hashes; callers must hold none either.
// r[impl authn.login.hashing-bound]
// r[impl authn.login.rate-limit]
async fn existing_account(
    state: &AppState,
    email: &str,
    password: &str,
    address: ClientAddress,
) -> Result<Option<konklav_store::credentials::Credential>, ApiError> {
    // Taken first, so a check the queue has no place for counts nothing.
    let place = state.auth.hashing_place()?;
    let (existing, attempt) = {
        let mut conn = state.pool.get().await?;
        let kind = CredentialKind::Password;
        let Some(existing) = credentials::find_active(&mut conn, kind, email).await? else {
            return Ok(None);
        };
        let attempt = begin_attempt(
            &mut conn,
            &state.auth.rate_limits,
            kind,
            &existing.identifier,
            address,
        )
        .await?;
        (existing, attempt)
    };
    let CredentialData::Password(data) = &existing.data else {
        return Err(invalid_invite());
    };
    let (password, hash) = (password.to_owned(), data.hash.clone());
    let check = place
        .run(move |hasher| hasher.verify(&password, &hash))
        .await?;
    let matched = matches!(check, PasswordCheck::Match { .. });
    attempt
        .finish(&mut *state.pool.get().await?, matched)
        .await?;
    if matched {
        Ok(Some(existing))
    } else {
        Err(ApiError::new(
            ErrorCode::InvalidCredentials,
            "this address already has an account; use its password",
        ))
    }
}

fn invalid_invite() -> ApiError {
    ApiError::new(ErrorCode::InvalidCredentials, "invalid or expired invite")
}

/// Finds the invite `token` names and proves its secret, counting the check
/// against the client's address. An unknown token, a malformed one and one
/// with the wrong secret fail alike. The invite may no longer be usable.
// r[impl authn.invite.token-limits]
async fn check_token(
    conn: &mut konklav_store::Connection,
    limits: &crate::rate_limits::RateLimits,
    token: &str,
    address: ClientAddress,
) -> Result<challenges::Challenge, ApiError> {
    let parsed = token
        .split_once('.')
        .and_then(|(id, secret)| Some((id.parse::<uuid::Uuid>().ok()?, secret)));
    let attempt = begin_token_attempt(
        conn,
        limits,
        parsed.map_or(uuid::Uuid::nil(), |(id, _)| id),
        address,
    )
    .await?;
    let mut found = None;
    if let Some((id, secret)) = parsed
        && let Ok(challenge) = challenges::get(conn, id).await
    {
        let matches: bool = hash_challenge_secret(&id.to_string(), secret)
            .ct_eq(&challenge.secret_hash)
            .into();
        if matches && challenge.purpose == Purpose::Invite.as_str() {
            found = Some(challenge);
        }
    }
    attempt.finish(conn, found.is_some()).await?;
    found.ok_or_else(invalid_invite)
}

/// Previews an invite.
///
/// What an invite is for, shown to whoever holds its token before signing
/// in, so a login application can say who invites them to what. Invites
/// that can't be redeemed fail as redeeming them would, so a revoked invite
/// looks expired, or unknown. Public; rate limited and paced.
#[utoipa::path(post, path = "/invites/preview", operation_id = "preview_invite", tag = "invites",
    request_body = PreviewRequest,
    responses((status = 200, body = InvitePreview)))]
// r[impl authn.invite.preview]
// r[impl metadata.public]
async fn preview_invite(
    State(state): State<AppState>,
    address: ClientAddress,
    ApiJson(body): ApiJson<PreviewRequest>,
) -> Result<Json<InvitePreview>, ApiError> {
    let mut conn = state.pool.get().await?;
    let challenge = check_token(&mut conn, &state.auth.rate_limits, &body.token, address).await?;
    let state = match invite(challenge.clone()).state {
        InviteState::Pending => PreviewState::Pending,
        InviteState::Redeemed => PreviewState::Redeemed,
        InviteState::Revoked | InviteState::Expired => return Err(invalid_invite()),
    };
    let details: InviteDetails = serde_json::from_value(challenge.details).unwrap_or_default();
    Ok(Json(InvitePreview {
        state,
        expires_at: challenge.expires_at,
        link_only: challenge.recipient.is_empty(),
        sign_up: details.sign_up,
        public_metadata: details.public_metadata,
    }))
}

/// Redeems an invite.
///
/// An emailed invite links a password credential for the invited address
/// to a new subject, or proves the existing one. A link-only invite is
/// redeemed by whoever holds it: a signed-in subject (with an access
/// token, sending only the token), the owner of an existing password
/// account, or, if the invite lets them, a newcomer signing up. Either way
/// the invited membership is activated. Without an access token it signs in
/// and answers a session, as password login does; only an account that
/// requires MFA gets its partial session without redeeming anything, and
/// redeems signed in after MFA. Rate limited and paced.
#[utoipa::path(post, path = "/invites/redeem", operation_id = "redeem_invite", tag = "invites",
    params(("X-Konklav-Client" = Option<String>, Header, description = "Required from browser clients")),
    request_body = RedeemInvite,
    security((), ("bearer" = [])),
    responses((status = 200, body = RedeemResponse,
        description = "Signed in, a session; a browser client gets the refresh token as a cookie. Redeemed signed in, the redemption.")))]
// r[impl authn.invite.redeem]
// r[impl authn.login.session-request]
async fn redeem_invite(
    State(state): State<AppState>,
    crate::dpop::Bound(dpop_jkt): crate::dpop::Bound,
    address: ClientAddress,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RedeemInvite>,
) -> Result<Response, ApiError> {
    if headers.contains_key(header::AUTHORIZATION) {
        return redeem_signed_in(&state, address, &headers, body).await;
    }
    let password = body
        .password
        .clone()
        .ok_or_else(|| ApiError::invalid_request("a password is required without a session"))?;
    if (body.identifier.is_none() || body.sign_up) && password.chars().count() < 8 {
        return Err(ApiError::invalid_request(
            "passwords need at least 8 characters",
        ));
    }
    let mut conn = state.pool.get().await?;
    let browser = body.session.check(&state, &mut conn, &headers).await?;
    let challenge =
        usable(check_token(&mut conn, &state.auth.rate_limits, &body.token, address).await?)?;
    if body.sign_up {
        let identifier = body
            .identifier
            .as_deref()
            .ok_or_else(|| ApiError::invalid_request("signing up needs an identifier"))?;
        drop(conn);
        let credential = sign_up(&state, &challenge, identifier, &password).await?;
        let mut conn = state.pool.get().await?;
        return start_session(
            &state,
            &mut conn,
            &credential,
            &["pwd"],
            body.session.client,
            browser.as_ref(),
            &body.session.flags,
            dpop_jkt,
        )
        .await;
    }
    let credential = if is_link_only(&challenge) {
        // r[impl authn.invite.bearer]
        let identifier = body.identifier.as_deref().ok_or_else(|| {
            ApiError::invalid_request(
                "a link-only invite is redeemed signed in, or with the identifier and \
                 password of an existing account",
            )
        })?;
        // No connection is held while the password is hashed.
        drop(conn);
        let credential = check_password(&state, identifier, password.clone(), address).await?;
        conn = state.pool.get().await?;
        Some(credential)
    } else if body.identifier.is_some() {
        return Err(ApiError::invalid_request(
            "an invite to an address is redeemed with its password alone",
        ));
    } else {
        None
    };
    if let Some(credential) = credential {
        // A password alone doesn't prove an account that requires MFA, so
        // it redeems nothing: the invite waits for the full session.
        // r[impl authn.invite.mfa-first]
        if credential.mfa_factors_required == 0 {
            consume_and_join(&mut conn, &challenge, credential.subject_id).await?;
        }
        // The account signs in as password login would, MFA and all.
        return start_session(
            &state,
            &mut conn,
            &credential,
            &["pwd"],
            body.session.client,
            browser.as_ref(),
            &body.session.flags,
            dpop_jkt,
        )
        .await;
    }
    drop(conn);
    let credential = redeem_emailed(&state, &challenge, &password, address).await?;
    let mut conn = state.pool.get().await?;
    start_passwordless_session(
        &state,
        &mut conn,
        &credential,
        "pwd",
        &body.session,
        browser.as_ref(),
        dpop_jkt,
    )
    .await
}

/// `challenge` if it can still be redeemed.
fn usable(challenge: challenges::Challenge) -> Result<challenges::Challenge, ApiError> {
    if challenge.is_usable(Utc::now()) {
        Ok(challenge)
    } else {
        Err(invalid_invite())
    }
}

/// Redeems an emailed invite with `password`: links a password credential
/// for the address to a new subject, or proves the existing account's.
/// The caller holds no database connection: the passwords are hashed
/// before one is checked out for the redemption.
async fn redeem_emailed(
    state: &AppState,
    challenge: &challenges::Challenge,
    password: &str,
    address: ClientAddress,
) -> Result<konklav_store::credentials::Credential, ApiError> {
    let new = password.to_owned();
    let new_hash = state.auth.hashing(move |hasher| hasher.hash(&new)).await?;
    let existing = existing_account(state, &challenge.recipient, password, address).await?;
    let mut conn = state.pool.get().await?;
    // An account that can't log in redeems nothing: checked before the
    // invite is consumed or its membership activated.
    // r[impl authn.invite.active-subject]
    if let Some(credential) = &existing {
        let subject = subjects::get(&mut conn, credential.subject_id).await?;
        if subject.state != SubjectState::Active || subject.kind != SubjectKind::Human {
            return Err(invalid_credentials());
        }
    }
    conn.transaction::<_, ApiError, _>(async |conn| {
        let credential = match existing {
            Some(credential) => credential,
            None => {
                let subject = SubjectId::new_v7();
                subjects::create(conn, subject, SubjectKind::Human).await?;
                credentials::insert(
                    conn,
                    NewCredential {
                        id: CredentialId::new_v7(),
                        subject_id: subject,
                        identifier: challenge.recipient.clone(),
                        data: CredentialData::Password(PasswordData { hash: new_hash }),
                        mfa_factors_required: 0,
                        replaces: None,
                        metadata: konklav_store::metadata::empty(),
                    },
                )
                .await?
            }
        };
        consume_and_join(conn, challenge, credential.subject_id).await?;
        Ok(credential)
    })
    .await
}

/// Signs a newcomer up with a link-only invite that lets them: a human
/// subject and a password credential of `identifier`, unverified, made and
/// joined to the invite's tenant in one transaction, so a conflict leaves
/// the invite pending. The caller holds no database connection: the
/// password is hashed before one is checked out.
// r[impl authn.invite.sign-up]
async fn sign_up(
    state: &AppState,
    challenge: &challenges::Challenge,
    identifier: &str,
    password: &str,
) -> Result<konklav_store::credentials::Credential, ApiError> {
    let details: InviteDetails =
        serde_json::from_value(challenge.details.clone()).unwrap_or_default();
    if !is_link_only(challenge) || !details.sign_up {
        return Err(ApiError::invalid_request(
            "this invite doesn't let a newcomer sign up",
        ));
    }
    let identifier = credentials::normalize_identifier(identifier);
    if identifier.is_empty() {
        return Err(ApiError::invalid_request("signing up needs an identifier"));
    }
    let new = password.to_owned();
    let hash = state.auth.hashing(move |hasher| hasher.hash(&new)).await?;
    let mut conn = state.pool.get().await?;
    conn.transaction::<_, ApiError, _>(async |conn| {
        if credentials::find_active(conn, CredentialKind::Password, &identifier)
            .await?
            .is_some()
        {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "this address already has an account; sign in with its password to join",
            ));
        }
        let subject = SubjectId::new_v7();
        subjects::create(conn, subject, SubjectKind::Human).await?;
        let mut credential = credentials::insert(
            conn,
            NewCredential {
                id: CredentialId::new_v7(),
                subject_id: subject,
                identifier: identifier.clone(),
                data: CredentialData::Password(PasswordData { hash }),
                mfa_factors_required: 0,
                replaces: None,
                metadata: konklav_store::metadata::empty(),
            },
        )
        .await?;
        // The newcomer sets up the factors the invite requires while
        // signing in, in the partial session the caller starts.
        // r[impl authn.invite.sign-up-mfa]
        // r[impl authn.mfa.setup]
        if details.mfa_factors_required > 0 {
            credential = credentials::set_mfa_requirement(
                conn,
                credential.id,
                details.mfa_factors_required,
                true,
            )
            .await?;
        }
        consume_and_join(conn, challenge, subject).await?;
        Ok(credential)
    })
    .await
}

/// What a signed-in redemption answers: the membership it joined, if any,
/// and the change-feed cursor of its last event.
#[derive(Serialize, utoipa::ToSchema)]
#[schema(as = RedeemedInvite)]
struct Redeemed {
    /// The invite's id.
    invite: uuid::Uuid,
    /// The signed-in subject.
    subject: SubjectId,
    /// The tenant joined, if the invite was to one.
    tenant: Option<konklav_core::TenantId>,
    /// The membership joined, if the invite was to a tenant.
    membership: Option<MembershipId>,
    cursor: Option<konklav_core::Cursor>,
}

/// What redeeming an invite answers: a session when it signs in, or the
/// redemption when the subject is signed in already. Only describes the
/// response; the session is `TokenResponse`, which the login operations
/// describe.
struct RedeemResponse;

impl utoipa::PartialSchema for RedeemResponse {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::{OneOfBuilder, Ref};
        OneOfBuilder::new()
            .item(Ref::from_schema_name("TokenResponse"))
            .item(Ref::from_schema_name(<Redeemed as utoipa::ToSchema>::name()))
            .into()
    }
}

impl utoipa::ToSchema for RedeemResponse {
    fn name() -> std::borrow::Cow<'static, str> {
        "InviteRedemption".into()
    }

    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        schemas.push((
            <Redeemed as utoipa::ToSchema>::name().into_owned(),
            <Redeemed as utoipa::PartialSchema>::schema(),
        ));
        <Redeemed as utoipa::ToSchema>::schemas(schemas);
    }
}

/// Redeems a link-only invite for the signed-in subject. It starts no
/// session and leaves the caller's alone: restrictive flags can only be
/// asked for when signing in.
// r[impl authn.invite.bearer]
async fn redeem_signed_in(
    state: &AppState,
    address: ClientAddress,
    headers: &HeaderMap,
    body: RedeemInvite,
) -> Result<Response, ApiError> {
    let mut conn = state.pool.get().await?;
    let session = crate::flows::own_session(state, &mut conn, headers).await?;
    if body.password.is_some()
        || body.identifier.is_some()
        || body.sign_up
        || !body.session.flags.is_empty()
        || matches!(body.session.client, Client::Browser)
    {
        return Err(ApiError::invalid_request(
            "a signed-in redemption takes only the token: it starts no session",
        ));
    }
    let subject = subjects::get(&mut conn, session.subject_id).await?;
    if subject.state != SubjectState::Active || subject.kind != SubjectKind::Human {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "only people can redeem invites",
        ));
    }
    let challenge =
        usable(check_token(&mut conn, &state.auth.rate_limits, &body.token, address).await?)?;
    if !is_link_only(&challenge) {
        return Err(ApiError::invalid_request(
            "an invite to an address is redeemed with its password, not signed in",
        ));
    }
    let (membership, cursor) = conn
        .transaction::<_, ApiError, _>(async |conn| {
            let membership = consume_and_join(conn, &challenge, session.subject_id).await?;
            Ok((membership, events::last_in_transaction(conn).await?))
        })
        .await?;
    Ok(Json(Redeemed {
        invite: challenge.id,
        subject: session.subject_id,
        tenant: membership.as_ref().map(|m| m.tenant_id),
        membership: membership.as_ref().map(|m| m.id),
        cursor,
    })
    .into_response())
}

/// Consumes the invite, so it is redeemed at most once, joins its tenant
/// and emits `invite.redeemed`, all in one transaction.
// r[impl metadata.invites]
// r[impl authn.invite.redeemed-event]
async fn consume_and_join(
    conn: &mut konklav_store::Connection,
    challenge: &challenges::Challenge,
    subject: SubjectId,
) -> Result<Option<memberships::Membership>, ApiError> {
    conn.transaction::<_, ApiError, _>(async |conn| {
        if !challenges::consume(conn, challenge.id, Utc::now()).await? {
            return Err(invalid_invite());
        }
        let details: InviteDetails =
            serde_json::from_value(challenge.details.clone()).unwrap_or_default();
        let membership = join_invited_tenant(conn, &details, subject).await?;
        assign_global_roles(conn, &details, subject).await?;
        events::append(
            conn,
            "invite.redeemed",
            serde_json::json!({
                "invite": challenge.id,
                "subject": subject,
                "tenant": membership.as_ref().map(|m| m.tenant_id),
                "membership": membership.as_ref().map(|m| m.id),
                "metadata": challenge.metadata,
            }),
        )
        .await?;
        Ok(membership)
    })
    .await
}

/// Activates the membership an invite targets, if any, with its roles, and
/// returns it.
async fn join_invited_tenant(
    conn: &mut konklav_store::Connection,
    details: &InviteDetails,
    subject: SubjectId,
) -> Result<Option<memberships::Membership>, ApiError> {
    let Some(reference) = &details.tenant else {
        return Ok(None);
    };
    let tenant = match tenants::parse_reference(reference) {
        Some(reference) => tenants::resolve(conn, &reference).await?,
        None => None,
    }
    .ok_or_else(invalid_invite)?;
    // r[impl authn.invite.membership-id]
    let membership = match (
        details.membership,
        memberships::find_active(conn, subject, tenant).await?,
    ) {
        (Some(named), Some(active)) if named != active.id => {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "the subject is already a member of the invited tenant",
            ));
        }
        (_, Some(active)) => active,
        (named, None) => {
            memberships::create(
                conn,
                named.unwrap_or_else(MembershipId::new_v7),
                subject,
                tenant,
                &details.facts,
            )
            .await?
            .0
        }
    };
    for key in &details.roles {
        let role = roles::get(conn, tenant, key).await?;
        roles::assign(
            conn,
            role.id,
            AssignmentTarget::Membership(membership.id),
            None,
        )
        .await?;
    }
    Ok(Some(membership))
}

/// Assigns the global roles an invite gives to the subject that redeems it.
// r[impl authn.invite.global-roles]
async fn assign_global_roles(
    conn: &mut konklav_store::Connection,
    details: &InviteDetails,
    subject: SubjectId,
) -> Result<(), ApiError> {
    for key in &details.global_roles {
        let role = roles::get(conn, tenants::ROOT, key).await?;
        roles::assign(conn, role.id, AssignmentTarget::Subject(subject), None).await?;
    }
    Ok(())
}
