//! `clients` and `signing-keys`.

use std::process::ExitCode;

use clap::Subcommand;
use konklav_api::OidcClientDefinition;
use konklav_cli::{Result, Session};

use super::{Opts, cell, fields, from_json, read_json, rows, show};

#[derive(Subcommand)]
pub enum Clients {
    /// List OIDC clients.
    List,
    /// Show an OIDC client's registration.
    Get {
        /// The client id.
        client: String,
    },
    /// Register or replace an OIDC client from a JSON definition.
    Put {
        /// The client id, chosen by you.
        client: String,
        /// Its definition, such as `{"kind": "confidential",
        /// "redirect_uris": [...], "audience": "..."}`: inline, `@file`, or
        /// `@-` for standard input.
        #[arg(long, short, value_name = "JSON")]
        data: String,
    },
    /// Disable an OIDC client: its sessions end and it can't get tokens
    /// any more. Its registration stays.
    Disable {
        /// The client id.
        client: String,
    },
    /// Issue a new client secret, printed only now. The old one stops
    /// working.
    Secret {
        /// The client id.
        client: String,
    },
}

impl Clients {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Disable { .. } | Self::Secret { .. })
    }
}

const CLIENT: [(&str, &str); 5] = [
    ("ID", "id"),
    ("KIND", "definition.kind"),
    ("AUDIENCE", "definition.audience"),
    ("SECRET", "has_secret"),
    ("DISABLED", "disabled_at"),
];

pub async fn clients(session: &mut Session, opts: Opts, command: Clients) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Clients::List => {
            let found = session.oidc_clients().await?;
            show(json, &found, |v| rows(v, &CLIENT))?;
        }
        Clients::Get { client } => {
            let found = session.oidc_client(&client).await?;
            show(json, &found, |v| {
                fields(
                    v,
                    &[
                        "id",
                        "definition.kind",
                        "definition.audience",
                        "definition.redirect_uris",
                        "definition.post_logout_redirect_uris",
                        "definition.scopes",
                        "definition.require_pkce",
                        "definition.require_dpop",
                        "has_secret",
                        "disabled_at",
                        "updated_at",
                    ],
                )
            })?;
        }
        Clients::Put { client, data } => {
            let definition: OidcClientDefinition =
                from_json(read_json(&data)?, "client definition")?;
            let written = session.put_oidc_client(&client, &definition).await?;
            show(json, &written, |v| {
                format!("Saved client {}.", cell(&v["id"]))
            })?;
        }
        Clients::Disable { client } => {
            opts.confirm(&format!(
                "Disable client {client}? Its sessions end and it can't get tokens any more."
            ))?;
            let disabled = session.disable_oidc_client(&client).await?;
            show(json, &disabled, |v| {
                format!("Disabled client {}.", cell(&v["id"]))
            })?;
        }
        Clients::Secret { client } => {
            opts.confirm(&format!(
                "Issue a new secret for client {client}? Its current secret stops working."
            ))?;
            let secret = session.new_client_secret(&client).await?;
            show(json, &secret, |v| {
                format!(
                    "Its new secret, shown only now: {}",
                    cell(&v["client_secret"])
                )
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand)]
pub enum SigningKeys {
    /// List the keys Konklav signs access tokens with, without their key
    /// material.
    List,
    /// Revoke a signing key: tokens it signed stop verifying.
    Revoke {
        /// The key id (`kid`).
        kid: String,
    },
}

impl SigningKeys {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Revoke { .. })
    }
}

pub async fn signing_keys(
    session: &mut Session,
    opts: Opts,
    command: SigningKeys,
) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        SigningKeys::List => {
            let found = session.signing_keys().await?;
            show(json, &found, |v| {
                rows(
                    v,
                    &[
                        ("KID", "kid"),
                        ("ALGORITHM", "algorithm"),
                        ("PUBLISHED", "published_at"),
                        ("ACTIVATED", "activated_at"),
                        ("RETIRED", "retired_at"),
                        ("REVOKED", "revoked_at"),
                    ],
                )
            })?;
        }
        SigningKeys::Revoke { kid } => {
            opts.confirm(&format!(
                "Revoke signing key {kid}? Tokens it signed stop verifying."
            ))?;
            let revoked = session.revoke_signing_key(&kid).await?;
            show(json, &revoked, |v| {
                if v["revoked"] == true {
                    format!("Revoked signing key {kid}.")
                } else {
                    format!("Signing key {kid} was already revoked.")
                }
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
