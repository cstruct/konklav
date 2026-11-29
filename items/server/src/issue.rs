//! Minting access tokens for sessions.

use std::collections::BTreeMap;

use chrono::Utc;
use konklav_store::Connection;
use konklav_store::catalog::{self, FactTarget};
use konklav_store::sessions::{self, Session, Stage};
use konklav_store::{memberships, oidc_clients, signing_keys, tenants};
use konklav_token::{AccessClaims, Actor, TokenKind};
use serde::Serialize;

use crate::AuthContext;
use crate::error::{ApiError, ErrorCode};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct IssuedToken {
    pub access_token: String,
    pub token_type: &'static str,
    pub token_kind: TokenKind,
    pub expires_in: i64,
    pub session_id: konklav_core::SessionId,
}

/// The portable facts of the session's tenant and membership.
// r[impl token.access.facts]
async fn portable_facts(
    conn: &mut Connection,
    session: &Session,
) -> Result<BTreeMap<String, serde_json::Value>, ApiError> {
    let (Some(tenant), Some(membership)) = (session.tenant_id, session.membership_id) else {
        return Ok(BTreeMap::new());
    };
    let document = catalog::load(conn).await?;
    let tenant = tenants::get(conn, tenant).await?;
    let membership = memberships::get(conn, membership).await?;
    let mut facts = catalog::portable_facts(&document, FactTarget::Tenant, &tenant.facts);
    facts.extend(catalog::portable_facts(
        &document,
        FactTarget::Membership,
        &membership.facts,
    ));
    Ok(facts)
}

/// Refuses `tenant` for a session carrying `flags` when the tenant's
/// facts don't match the confinement of one of them.
// r[impl session.flags.confine.tenant]
pub(crate) async fn check_confinement(
    conn: &mut Connection,
    flags: &[String],
    tenant: &tenants::Tenant,
) -> Result<(), ApiError> {
    if flags.is_empty() {
        return Ok(());
    }
    let confinements = catalog::load(conn).await?.confinements(&tenant.facts);
    match confinements.violated(flags, true) {
        Some(flag) => Err(ApiError::new(
            ErrorCode::Forbidden,
            format!(
                "session flag `{flag}` confines the session to tenants where {}",
                confinements.flags[flag].describe()
            ),
        )),
        None => Ok(()),
    }
}

/// Signs an access token for the session's current state.
///
/// Issuance stops while the configured signing key is revoked.
// r[impl token.access.ttl]
pub async fn access_token(
    conn: &mut Connection,
    auth: &AuthContext,
    session: &Session,
) -> Result<IssuedToken, ApiError> {
    let usable = signing_keys::list(conn)
        .await?
        .iter()
        .any(|key| key.kid == auth.signer.kid() && key.is_active());
    if !usable {
        return Err(ApiError::new(
            ErrorCode::SigningKeyUnavailable,
            "no signing key is available",
        ));
    }

    // However the token is asked for, a confined session gets none for a
    // tenant outside its confinement.
    if let (Stage::Tenant, Some(tenant), false) =
        (session.stage, session.tenant_id, session.flags.is_empty())
    {
        let tenant = tenants::get(conn, tenant).await?;
        check_confinement(conn, &session.flags, &tenant).await?;
    }

    let now = Utc::now();
    // Never outlive the session.
    // r[impl session.expiry]
    let expires_at = (now + auth.access_ttl).min(session.expires_at);
    let (token_kind, kind_name) = match session.stage {
        Stage::Partial => (TokenKind::Partial, "partial"),
        Stage::Identity => (TokenKind::Identity, "identity"),
        Stage::Tenant => (TokenKind::Tenant, "tenant"),
    };
    // r[impl oidc.provider.tokens]
    let aud = match &session.oidc_client_id {
        Some(client) => oidc_clients::get(conn, client).await?.audience.clone(),
        None => auth.audience.clone(),
    };
    let claims = AccessClaims {
        iss: auth.issuer.clone(),
        aud,
        sub: session.subject_id,
        jti: uuid::Uuid::now_v7().to_string(),
        iat: now.timestamp(),
        exp: expires_at.timestamp(),
        knd: token_kind,
        sid: session.id,
        cid: session.credential_id,
        sv: session.version,
        amr: session.amr.clone(),
        auth_time: session.auth_time.timestamp(),
        tid: session.tenant_id,
        mid: session.membership_id,
        sfl: session.flags.clone(),
        fct: portable_facts(conn, session).await?,
        act: match session.impersonator_subject_id {
            Some(sub) => {
                let tid = match session.parent_session_id {
                    Some(parent) => sessions::get(conn, parent).await?.tenant_id,
                    None => None,
                };
                Some(Actor { sub, tid })
            }
            None => None,
        },
        // r[impl token.dpop.cnf]
        cnf: session
            .dpop_jkt
            .clone()
            .map(|jkt| konklav_token::Confirmation { jkt }),
    };
    crate::telemetry::metrics::count(
        &crate::telemetry::metrics::METRICS.tokens_issued,
        "konklav.token.kind",
        kind_name,
    );
    Ok(IssuedToken {
        access_token: auth.signer.sign(&claims),
        token_type: "Bearer",
        token_kind,
        expires_in: (expires_at - now).num_seconds(),
        session_id: session.id,
    })
}
