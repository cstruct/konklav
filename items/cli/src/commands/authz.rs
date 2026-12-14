//! `roles`, `assignments`, `templates`, `catalog`, `entitlements` and
//! `explain`.

use std::collections::BTreeMap;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use konklav_api::{AssignRole, CatalogDocument, EntitlementQuery, PutRole, PutTemplate};
use konklav_cli::control::Target;
use konklav_cli::{Error, Result, Session};
use serde_json::{Value, json};

use super::{Opts, cell, deprecated, fields, from_json, json_value, read_json, rows, show, table};

#[derive(Subcommand)]
pub enum Roles {
    /// List a tenant's roles.
    List {
        /// The tenant: an id, a key or `root` (for global roles).
        #[arg(long, required_unless_present = "legacy_tenant")]
        tenant: Option<String>,
        /// Deprecated: use --tenant.
        #[arg(hide = true, conflicts_with = "tenant")]
        legacy_tenant: Option<String>,
    },
    /// Show a role and its policies.
    Get(RoleRef),
    /// Create or replace a role from a JSON definition.
    Put {
        #[command(flatten)]
        role: RoleRef,
        /// The role's definition, such as `{"policies": [{"action":
        /// "docs:read", "effect": "allow"}]}`: inline, `@file`, or `@-` for
        /// standard input.
        #[arg(long, short, value_name = "JSON")]
        data: String,
    },
    /// Delete a role; its assignments end with it.
    Delete(RoleRef),
}

impl Roles {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Delete(_))
    }
}

/// A role: its key, in `--tenant`.
#[derive(Args)]
pub struct RoleRef {
    /// The role's key.
    key: String,
    /// The old form `TENANT KEY` puts the key second.
    #[arg(hide = true)]
    legacy_key: Option<String>,
    /// The role's tenant: an id, a key or `root` (for global roles).
    #[arg(long)]
    tenant: Option<String>,
}

impl RoleRef {
    /// The tenant and the key.
    fn resolve(self) -> Result<(String, String)> {
        match (self.tenant, self.legacy_key) {
            (Some(tenant), None) => Ok((tenant, self.key)),
            (None, Some(key)) => {
                deprecated("`roles … TENANT KEY`", "`roles … KEY --tenant TENANT`");
                Ok((self.key, key))
            }
            (None, None) => Err(Error::usage(
                "give the role's tenant with --tenant (`root` for a global role)",
            )),
            (Some(_), Some(_)) => Err(Error::usage("give one role key, with --tenant")),
        }
    }
}

const ROLE: [(&str, &str); 4] = [
    ("KEY", "key"),
    ("TEMPLATE", "template"),
    ("PRIORITY", "priority"),
    ("BUILTIN", "builtin"),
];

const POLICY: [(&str, &str); 3] = [
    ("ACTION", "action"),
    ("EFFECT", "effect"),
    ("AT SCOPE", "scope_bound"),
];

pub async fn roles(session: &mut Session, opts: Opts, command: Roles) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Roles::List {
            tenant,
            legacy_tenant,
        } => {
            if legacy_tenant.is_some() {
                deprecated("`roles list TENANT`", "`roles list --tenant TENANT`");
            }
            let tenant = tenant.or(legacy_tenant).unwrap_or_default();
            let found = session.roles(&tenant).await?;
            show(json, &found, |v| rows(v, &ROLE))?;
        }
        Roles::Get(role) => {
            let (tenant, key) = role.resolve()?;
            let found = session.role(&tenant, &key).await?;
            show(json, &found, |v| {
                format!(
                    "{}\n\nPolicies:\n{}",
                    fields(
                        v,
                        &[
                            "key",
                            "tenant_id",
                            "template",
                            "priority",
                            "builtin",
                            "metadata"
                        ]
                    ),
                    rows(&v["policies"], &POLICY)
                )
            })?;
        }
        Roles::Put { role, data } => {
            let (tenant, key) = role.resolve()?;
            let role: PutRole = from_json(read_json(&data)?, "role")?;
            let written = session.put_role(&tenant, &key, &role).await?;
            show(json, &written, |v| {
                format!("Saved role {}.", cell(&v["key"]))
            })?;
        }
        Roles::Delete(role) => {
            let (tenant, key) = role.resolve()?;
            opts.confirm(&format!(
                "Delete role {key} of tenant {tenant}? Its assignments end with it."
            ))?;
            let deleted = session.delete_role(&tenant, &key).await?;
            show(json, &deleted, |v| {
                if v["deleted"] == true {
                    format!("Deleted role {key}.")
                } else {
                    format!("There was no role {key}.")
                }
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand)]
pub enum Assignments {
    /// List a subject's global role assignments, or a membership's.
    List {
        /// A subject's global assignments.
        #[arg(long, conflicts_with_all = ["membership", "legacy_subject"])]
        subject: Option<String>,
        /// A membership's assignments, in its tenant.
        #[arg(long, conflicts_with = "legacy_subject")]
        membership: Option<String>,
        /// Deprecated: use --subject.
        #[arg(hide = true)]
        legacy_subject: Option<String>,
    },
    /// Assign a role.
    Add {
        /// Assign a global role to this subject.
        #[arg(
            long,
            required_unless_present = "membership",
            conflicts_with = "membership"
        )]
        subject: Option<String>,
        /// Assign a role of the membership's tenant within this membership.
        #[arg(long)]
        membership: Option<String>,
        /// The role's key.
        #[arg(long)]
        role: String,
        /// A scope that bounds it, as JSON such as `{"kind": "project",
        /// "id": "p-1"}`.
        #[arg(long, value_parser = json_value)]
        scope: Option<Value>,
    },
    /// Remove a role assignment.
    Remove {
        /// The assignment's id.
        assignment: String,
    },
}

impl Assignments {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Remove { .. })
    }
}

pub(super) const ASSIGNMENT: [(&str, &str); 5] = [
    ("ID", "id"),
    ("ROLE", "role_key"),
    ("ROLE ID", "role_id"),
    ("SCOPE", "scope"),
    ("MANAGED BY", "managed_by"),
];

/// The keys of a tenant's roles, by id, to show beside assignments.
pub(super) async fn role_keys(
    session: &mut Session,
    tenant: &str,
) -> Result<BTreeMap<String, String>> {
    Ok(session
        .roles(tenant)
        .await?
        .into_iter()
        .map(|role| (role.id.to_string(), role.key))
        .collect())
}

/// `assignments` with each one's role key as `role_key`.
pub(super) fn with_role_keys(assignments: &Value, keys: &BTreeMap<String, String>) -> Vec<Value> {
    assignments
        .as_array()
        .into_iter()
        .flatten()
        .map(|assignment| {
            let mut assignment = assignment.clone();
            if let Some(key) = assignment["role_id"].as_str().and_then(|id| keys.get(id)) {
                assignment["role_key"] = Value::String(key.clone());
            }
            assignment
        })
        .collect()
}

pub async fn assignments(
    session: &mut Session,
    opts: Opts,
    command: Assignments,
) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Assignments::List {
            subject,
            membership,
            legacy_subject,
        } => {
            if legacy_subject.is_some() {
                deprecated(
                    "`assignments list SUBJECT`",
                    "`assignments list --subject SUBJECT`",
                );
            }
            let (found, tenant) = match (subject.or(legacy_subject), membership) {
                (Some(subject), None) => (
                    serde_json::to_value(session.global_assignments(&subject).await?)
                        .map_err(|e| Error::local(e.to_string()))?,
                    "root".to_owned(),
                ),
                (None, Some(membership)) => {
                    let found = session.membership(&membership).await?;
                    (
                        serde_json::to_value(&found.assignments)
                            .map_err(|e| Error::local(e.to_string()))?,
                        found.membership.tenant_id.to_string(),
                    )
                }
                _ => return Err(Error::usage("give --subject or --membership")),
            };
            let keys = if json {
                BTreeMap::new()
            } else {
                role_keys(session, &tenant).await?
            };
            show(json, &found, |v| {
                table(&with_role_keys(v, &keys), &ASSIGNMENT)
            })?;
        }
        Assignments::Add {
            subject,
            membership,
            role,
            scope,
        } => {
            let target = match (subject, membership) {
                (Some(subject), None) => Target::Subject(subject),
                (None, Some(membership)) => Target::Membership(membership),
                _ => return Err(Error::usage("give --subject or --membership")),
            };
            let assign = AssignRole {
                id: None,
                role,
                scope: scope.map(|s| from_json(s, "scope")).transpose()?,
            };
            let assigned = session.assign(&target, &assign).await?;
            show(json, &assigned, |v| {
                format!("Assigned: {}.", cell(&v["id"]))
            })?;
        }
        Assignments::Remove { assignment } => {
            opts.confirm(&format!("Remove role assignment {assignment}?"))?;
            let deleted = session.unassign(&assignment).await?;
            show(json, &deleted, |v| {
                if v["deleted"] == true {
                    format!("Removed assignment {assignment}.")
                } else {
                    format!("There was no assignment {assignment}; nothing changed.")
                }
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand)]
pub enum Templates {
    /// List role templates.
    List,
    /// Show a role template and its policies.
    Get {
        /// The template's key.
        key: String,
    },
    /// Create or replace a role template from a JSON definition.
    Put {
        /// The template's key.
        key: String,
        /// Its definition, such as `{"description": "Readers", "policies":
        /// [...]}`: inline, `@file`, or `@-` for standard input.
        #[arg(long, short, value_name = "JSON")]
        data: String,
    },
}

pub async fn templates(session: &mut Session, opts: Opts, command: Templates) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Templates::List => {
            let found = session.templates().await?;
            show(json, &found, |v| {
                rows(v, &[("KEY", "key"), ("DESCRIPTION", "description")])
            })?;
        }
        Templates::Get { key } => {
            let found = session.template(&key).await?;
            show(json, &found, |v| {
                format!(
                    "{}\n\nPolicies:\n{}",
                    fields(v, &["key", "description", "metadata", "updated_at"]),
                    rows(&v["policies"], &POLICY)
                )
            })?;
        }
        Templates::Put { key, data } => {
            let template: PutTemplate = from_json(read_json(&data)?, "template")?;
            let written = session.put_template(&key, &template).await?;
            show(json, &written, |v| {
                format!("Saved template {}.", cell(&v["key"]))
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand)]
pub enum Catalog {
    /// Show the action catalog; with --json, the whole document.
    Get,
    /// Replace the action catalog with a JSON document.
    Put {
        /// The whole catalog, as `catalog get --json` prints it: inline,
        /// `@file`, or `@-` for standard input.
        #[arg(long, short, value_name = "JSON")]
        data: String,
    },
}

impl Catalog {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Put { .. })
    }
}

pub async fn catalog(session: &mut Session, opts: Opts, command: Catalog) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Catalog::Get => {
            let found = session.catalog().await?;
            show(json, &found, |v| {
                let count = |name: &str| v[name].as_array().map_or(0, Vec::len);
                format!(
                    "{}\n\n{} groups, {} scope kinds, {} facts, {} session flags. Use --json \
                     for the whole catalog.",
                    rows(
                        &v["actions"],
                        &[("ACTION", "name"), ("DESCRIPTION", "description")]
                    ),
                    count("groups"),
                    count("scope_kinds"),
                    count("facts"),
                    count("session_flags"),
                )
            })?;
        }
        Catalog::Put { data } => {
            let document: CatalogDocument = from_json(read_json(&data)?, "catalog")?;
            opts.confirm(&format!(
                "Replace the whole action catalog with {} actions?",
                document.actions.len()
            ))?;
            let written = session.put_catalog(&document).await?;
            show(json, &written, |v| {
                format!(
                    "Saved the catalog: {} actions.",
                    v["actions"].as_array().map_or(0, Vec::len)
                )
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Args)]
pub struct Entitlements {
    /// The subject's id.
    pub subject: String,
    /// In this tenant (an id, a key or `root`); global entitlements only
    /// without it.
    #[arg(long)]
    pub tenant: Option<String>,
    /// Explain why the subject may or may not do this action instead, as
    /// `explain` does.
    #[arg(long)]
    pub action: Option<String>,
}

pub async fn entitlements(
    session: &mut Session,
    opts: Opts,
    args: Entitlements,
) -> Result<ExitCode> {
    if let Some(action) = args.action {
        return explain(
            session,
            opts,
            Explain {
                subject: args.subject,
                action,
                tenant: args.tenant,
            },
        )
        .await;
    }
    let found = session
        .entitlements(
            &args.subject,
            &EntitlementQuery {
                tenant: args.tenant,
            },
        )
        .await?;
    show(opts.json, &found, |v| {
        let scoped: Vec<Value> = v["scoped"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|entry| {
                json!({
                    "scope": format!("{}:{}", cell(&entry["kind"]), cell(&entry["id"])),
                    "actions": entry["actions"],
                })
            })
            .collect();
        format!(
            "{}\n\nAt scopes:\n{}",
            fields(v, &["global", "tenant"]),
            table(&scoped, &[("SCOPE", "scope"), ("ACTIONS", "actions")])
        )
    })?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Args)]
pub struct Explain {
    /// The subject's id.
    pub subject: String,
    /// The action, such as `docs:read`.
    pub action: String,
    /// In this tenant (an id or a key).
    #[arg(long)]
    pub tenant: Option<String>,
}

pub async fn explain(session: &mut Session, opts: Opts, args: Explain) -> Result<ExitCode> {
    let explained = session
        .explain(&args.subject, &args.action, args.tenant.as_deref())
        .await?;
    show(opts.json, &explained, |v| {
        let granted = v["granted_at"].as_array().map_or(0, Vec::len);
        let contributions = v["contributions"].as_array().cloned().unwrap_or_default();
        format!(
            "{}: {}\n\n{}",
            args.action,
            if granted == 0 {
                "not granted".to_owned()
            } else {
                format!("granted at {}", cell(&v["granted_at"]))
            },
            table(
                &contributions,
                &[
                    ("ASSIGNMENT", "assignment"),
                    ("LEVEL", "level"),
                    ("POLICY", "policy"),
                    ("EFFECT", "effect"),
                ]
            )
        )
    })?;
    Ok(ExitCode::SUCCESS)
}
