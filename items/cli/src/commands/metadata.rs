//! `metadata`: merge patches of any object's metadata.

use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use konklav_cli::control::segment;
use konklav_cli::{Error, Result, Session};

use super::{Opts, cell, read_json, show};

/// The objects that carry metadata.
#[derive(Clone, Copy, ValueEnum)]
pub enum Object {
    Subject,
    Credential,
    Tenant,
    Membership,
    Role,
    Template,
    Share,
    Invite,
    Client,
}

#[derive(Subcommand)]
pub enum Metadata {
    /// Merge-patch an object's metadata: the patch's members replace the
    /// metadata's, and `null` removes one (RFC 7396).
    Patch {
        /// What kind of object.
        #[arg(value_enum)]
        object: Object,
        /// Its id; a key for a tenant, role or template.
        id: String,
        /// For a role: its tenant (an id, a key or `root`).
        #[arg(long, required_if_eq("object", "role"))]
        tenant: Option<String>,
        /// The patch, as a JSON object: inline, `@file`, or `@-` for
        /// standard input.
        #[arg(long, short, value_name = "JSON")]
        data: String,
        /// Only if the metadata's entity tag (`metadata_etag`) is still
        /// this, so that no one else's change is lost.
        #[arg(long, value_name = "ETAG")]
        if_match: Option<String>,
    },
}

/// The object's path on the control plane.
fn path(object: Object, id: &str, tenant: Option<&str>) -> String {
    let id = segment(id);
    match object {
        Object::Subject => format!("/v1/subjects/{id}"),
        Object::Credential => format!("/v1/credentials/{id}"),
        Object::Tenant => format!("/v1/tenants/{id}"),
        Object::Membership => format!("/v1/memberships/{id}"),
        Object::Role => format!(
            "/v1/tenants/{}/roles/{id}",
            segment(tenant.unwrap_or("root"))
        ),
        Object::Template => format!("/v1/templates/{id}"),
        Object::Share => format!("/v1/shares/{id}"),
        Object::Invite => format!("/v1/invites/{id}"),
        Object::Client => format!("/v1/oidc/clients/{id}"),
    }
}

pub async fn metadata(session: &mut Session, opts: Opts, command: Metadata) -> Result<ExitCode> {
    let Metadata::Patch {
        object,
        id,
        tenant,
        data,
        if_match,
    } = command;
    let patch = read_json(&data)?;
    if !patch.is_object() {
        return Err(Error::usage("--data must be a JSON object"));
    }
    let patched = session
        .patch_metadata(
            &path(object, &id, tenant.as_deref()),
            &patch,
            if_match.as_deref(),
        )
        .await?;
    show(opts.json, &patched, |v| {
        format!(
            "Patched the metadata of {id}; its entity tag is now {}.",
            cell(&v["metadata_etag"])
        )
    })?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_object_has_its_path() {
        assert_eq!(
            path(Object::Client, "grafana", None),
            "/v1/oidc/clients/grafana"
        );
        assert_eq!(
            path(Object::Role, "reader", Some("acme-north")),
            "/v1/tenants/acme-north/roles/reader"
        );
        assert_eq!(path(Object::Subject, "../x", None), "/v1/subjects/..%2Fx");
    }
}
