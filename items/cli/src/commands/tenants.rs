//! `tenants` and `memberships`.

use std::process::ExitCode;

use clap::Subcommand;
use konklav_api::{CreateMembership, CreateTenant, MembershipQuery, TenantQuery, TenantState};
use konklav_cli::{Error, Result, Session};
use serde_json::{Value, json};

use super::{Opts, Page, cell, fields, json_object, list, object, rows, show, table};

#[derive(Subcommand)]
pub enum Tenants {
    /// List tenants, newest first.
    List {
        /// Only children of this tenant (an id, a key or `root`).
        #[arg(long)]
        parent: Option<String>,
        #[command(flatten)]
        page: Page,
    },
    /// Show a tenant.
    Get {
        /// The tenant: an id, a key or `root`.
        tenant: String,
    },
    /// Create a tenant.
    Create {
        /// Its parent (an id, a key or `root`); the root tenant by default.
        #[arg(long, default_value = "root")]
        parent: String,
        /// A key to name it by, such as `acme-north`. It never changes.
        #[arg(long)]
        key: Option<String>,
        /// Its facts, as a JSON object.
        #[arg(long, value_parser = json_object)]
        facts: Option<Value>,
        /// A template to create its roles from; repeat for more.
        #[arg(long = "template", value_name = "KEY")]
        templates: Vec<String>,
        /// Metadata for relying systems, as a JSON object, `@file` or `@-`.
        #[arg(long, value_name = "JSON")]
        metadata: Option<String>,
    },
    /// Suspend a tenant: its members can't use it until it is activated.
    Suspend {
        /// The tenant: an id or a key.
        tenant: String,
    },
    /// Make a suspended tenant active again.
    Activate {
        /// The tenant: an id or a key.
        tenant: String,
    },
    /// Replace a tenant's facts.
    SetFacts {
        /// The tenant: an id, a key or `root`.
        tenant: String,
        /// The new facts, as a JSON object; they replace all the old ones.
        #[arg(long, value_parser = json_object)]
        facts: Value,
    },
    /// Give a tenant that has none a key. It never changes once set.
    SetKey {
        /// The tenant's id.
        tenant: String,
        /// Lowercase words joined by hyphens, such as `acme-north`.
        key: String,
    },
}

impl Tenants {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Suspend { .. })
    }
}

const TENANT: [(&str, &str); 4] = [
    ("ID", "id"),
    ("KEY", "key"),
    ("STATE", "state"),
    ("PARENT", "parent_id"),
];

pub async fn tenants(session: &mut Session, opts: Opts, command: Tenants) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Tenants::List { parent, page } => {
            let query = TenantQuery {
                parent,
                metadata: None,
                before: page.after()?,
                limit: page.limit,
            };
            list(
                session,
                opts,
                &page,
                "/v1/tenants",
                &query,
                "tenants",
                &TENANT,
            )
            .await?;
        }
        Tenants::Get { tenant } => {
            let found = session.tenant(&tenant).await?;
            show(json, &found, |v| {
                fields(
                    v,
                    &[
                        "id",
                        "key",
                        "state",
                        "parent_id",
                        "facts",
                        "metadata",
                        "created_at",
                    ],
                )
            })?;
        }
        Tenants::Create {
            parent,
            key,
            facts,
            templates,
            metadata,
        } => {
            let created = session
                .create_tenant(&CreateTenant {
                    parent: Some(parent),
                    key,
                    facts: facts.unwrap_or_else(|| json!({})),
                    templates,
                    metadata: object(metadata.as_deref(), "--metadata")?,
                })
                .await?;
            show(json, &created, |v| {
                format!("Created tenant {}.", cell(&v["id"]))
            })?;
        }
        Tenants::Suspend { tenant } => {
            opts.confirm(&format!(
                "Suspend tenant {tenant}? Its members can't use it until it is activated."
            ))?;
            let changed = session
                .set_tenant_state(&tenant, TenantState::Suspended)
                .await?;
            show(json, &changed, |v| format!("Suspended {}.", cell(&v["id"])))?;
        }
        Tenants::Activate { tenant } => {
            let changed = session
                .set_tenant_state(&tenant, TenantState::Active)
                .await?;
            show(json, &changed, |v| format!("Activated {}.", cell(&v["id"])))?;
        }
        Tenants::SetFacts { tenant, facts } => {
            let changed = session.set_tenant_facts(&tenant, &facts).await?;
            show(json, &changed, |v| {
                format!("Set the facts of {}.", cell(&v["id"]))
            })?;
        }
        Tenants::SetKey { tenant, key } => {
            let changed = session.set_tenant_key(&tenant, &key).await?;
            show(json, &changed, |v| {
                format!("Tenant {} is now {}.", cell(&v["id"]), cell(&v["key"]))
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand)]
pub enum Memberships {
    /// List a tenant's memberships.
    List {
        /// The tenant: an id, a key or `root`.
        #[arg(long)]
        tenant: String,
        /// Only memberships that haven't ended.
        #[arg(long)]
        active: bool,
    },
    /// Show a membership with its role assignments.
    Get {
        /// The membership's id.
        membership: String,
    },
    /// Make a subject a member of a tenant.
    Create {
        /// The tenant: an id, a key or `root`.
        #[arg(long)]
        tenant: String,
        /// The subject's id.
        #[arg(long)]
        subject: String,
        /// The membership's facts, as a JSON object.
        #[arg(long, value_parser = json_object)]
        facts: Option<Value>,
        /// Metadata for relying systems, as a JSON object, `@file` or `@-`.
        #[arg(long, value_name = "JSON")]
        metadata: Option<String>,
    },
    /// End a membership: its role assignments stop applying.
    End {
        /// The membership's id.
        membership: String,
    },
    /// Replace a membership's facts.
    SetFacts {
        /// The membership's id.
        membership: String,
        /// The new facts, as a JSON object; they replace all the old ones.
        #[arg(long, value_parser = json_object)]
        facts: Value,
    },
}

impl Memberships {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::End { .. })
    }
}

const MEMBERSHIP: [(&str, &str); 5] = [
    ("ID", "id"),
    ("SUBJECT", "subject_id"),
    ("STATE", "state"),
    ("MANAGED BY", "managed_by"),
    ("CREATED", "created_at"),
];

pub async fn memberships(
    session: &mut Session,
    opts: Opts,
    command: Memberships,
) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Memberships::List { tenant, active } => {
            let query = MembershipQuery {
                active,
                metadata: None,
            };
            let found = session.memberships(&tenant, &query).await?;
            show(json, &found, |v| rows(v, &MEMBERSHIP))?;
        }
        Memberships::Get { membership } => {
            let found = session.membership(&membership).await?;
            let keys =
                super::authz::role_keys(session, &found.membership.tenant_id.to_string()).await?;
            show(json, &found, |v| {
                let assignments = super::authz::with_role_keys(&v["assignments"], &keys);
                format!(
                    "{}\n\nAssignments:\n{}",
                    fields(
                        v,
                        &[
                            "id",
                            "subject_id",
                            "tenant_id",
                            "state",
                            "facts",
                            "managed_by",
                            "metadata",
                            "created_at",
                        ]
                    ),
                    table(&assignments, &super::authz::ASSIGNMENT)
                )
            })?;
        }
        Memberships::Create {
            tenant,
            subject,
            facts,
            metadata,
        } => {
            let created = session
                .create_membership(&CreateMembership {
                    subject: subject
                        .parse()
                        .map_err(|_| Error::usage(format!("--subject isn't an id: {subject:?}")))?,
                    tenant,
                    facts: facts.unwrap_or_else(|| json!({})),
                    metadata: object(metadata.as_deref(), "--metadata")?,
                })
                .await?;
            show(json, &created, |v| {
                format!("Created membership {}.", cell(&v["id"]))
            })?;
        }
        Memberships::End { membership } => {
            opts.confirm(&format!(
                "End membership {membership}? Its role assignments stop applying."
            ))?;
            let ended = session.end_membership(&membership).await?;
            show(json, &ended, |v| {
                format!("Ended membership {}.", cell(&v["id"]))
            })?;
        }
        Memberships::SetFacts { membership, facts } => {
            let changed = session.set_membership_facts(&membership, &facts).await?;
            show(json, &changed, |v| {
                format!("Set the facts of membership {}.", cell(&v["id"]))
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
