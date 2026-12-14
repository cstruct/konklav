//! `sessions`, `invites`, `access-requests` and `audit`.

use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use konklav_api::{
    AccessRequestQuery, AccessRequestState, ApproveAccessRequest, AuditQuery, CreateInvite,
    InviteQuery, InviteState, RevokeSessions, SessionFilter, SessionQuery,
};
use konklav_cli::{Error, Result, Session};
use serde_json::{Value, json};

use super::{
    Opts, Page, cell, deprecated, duration, fields, json_object, list, object, parse, plural, show,
    time,
};

#[derive(Subcommand)]
pub enum Sessions {
    /// List sessions, newest first.
    List {
        /// Only this subject's sessions (its id).
        #[arg(long)]
        subject: Option<String>,
        /// Only sessions started with this credential (its id).
        #[arg(long)]
        credential: Option<String>,
        /// Only sessions that haven't ended.
        #[arg(long)]
        active: bool,
        #[command(flatten)]
        page: Page,
    },
    /// Show a session.
    Get {
        /// The session's id.
        session: String,
    },
    /// Revoke sessions: one, or all of a subject's, a credential's, a
    /// tenant's or a membership's. Given several, only sessions matching
    /// all of them. The CLI's own session is kept.
    Revoke {
        /// One session, by id.
        #[arg(long)]
        session: Option<String>,
        /// Every session of this subject (its id).
        #[arg(long)]
        subject: Option<String>,
        /// Every session started with this credential (its id).
        #[arg(long)]
        credential: Option<String>,
        /// Every session in this tenant (an id or a key).
        #[arg(long)]
        tenant: Option<String>,
        /// Every session in this membership (its id).
        #[arg(long)]
        membership: Option<String>,
        /// Recorded with the revocation.
        #[arg(long)]
        reason: Option<String>,
    },
}

impl Sessions {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Revoke { .. })
    }
}

const SESSION: [(&str, &str); 6] = [
    ("ID", "id"),
    ("SUBJECT", "subject_id"),
    ("STAGE", "stage"),
    ("CLIENT", "client_kind"),
    ("EXPIRES", "expires_at"),
    ("REVOKED", "revoked_at"),
];

const SESSION_FIELDS: [&str; 11] = [
    "id",
    "subject_id",
    "stage",
    "client_kind",
    "tenant_id",
    "amr",
    "auth_time",
    "dpop_jkt",
    "expires_at",
    "revoked_at",
    "revoked_reason",
];

/// What a revocation will end, in words, counting the sessions when the
/// filter is one the session list can count.
async fn describe_revocation(
    session: &mut Session,
    filter: &SessionFilter,
    names: &[(&str, Option<String>)],
) -> Result<String> {
    if let Some(one) = filter.session {
        return Ok(format!("Revoke session {one}?"));
    }
    let named = names
        .iter()
        .filter_map(|(what, name)| name.as_ref().map(|name| format!("{what} {name}")))
        .collect::<Vec<_>>()
        .join(" and ");
    if filter.tenant.is_none() && filter.membership.is_none() {
        let query = SessionQuery {
            subject: filter.subject,
            credential: filter.credential,
            active: true,
            ..SessionQuery::default()
        };
        let own = session.id().to_owned();
        let count = session
            .all_pages("/v1/sessions", &query, "sessions")
            .await?
            .iter()
            .filter(|row| row["id"].as_str() != Some(own.as_str()))
            .count();
        return Ok(format!(
            "Revoke {} of {named}?",
            plural(count, "active session")
        ));
    }
    Ok(format!("Revoke every session of {named}?"))
}

pub async fn sessions(session: &mut Session, opts: Opts, command: Sessions) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Sessions::List {
            subject,
            credential,
            active,
            page,
        } => {
            let query = SessionQuery {
                subject: parse(subject.as_deref(), "--subject")?,
                credential: parse(credential.as_deref(), "--credential")?,
                active,
                before: page.after()?,
                limit: page.limit,
            };
            list(
                session,
                opts,
                &page,
                "/v1/sessions",
                &query,
                "sessions",
                &SESSION,
            )
            .await?;
        }
        Sessions::Get { session: id } => {
            let found = session.konklav_session(&id).await?;
            show(json, &found, |v| fields(v, &SESSION_FIELDS))?;
        }
        Sessions::Revoke {
            session: one,
            subject,
            credential,
            tenant,
            membership,
            reason,
        } => {
            let filter = SessionFilter {
                session: parse(one.as_deref(), "--session")?,
                subject: parse(subject.as_deref(), "--subject")?,
                credential: parse(credential.as_deref(), "--credential")?,
                tenant: match &tenant {
                    Some(tenant) => Some(session.tenant_id(tenant).await?),
                    None => None,
                },
                membership: parse(membership.as_deref(), "--membership")?,
            };
            if filter == SessionFilter::default() {
                return Err(Error::usage(
                    "name what to revoke: --session, --subject, --credential, --tenant or \
                     --membership",
                ));
            }
            if !opts.yes {
                let question = describe_revocation(
                    session,
                    &filter,
                    &[
                        ("subject", subject),
                        ("credential", credential),
                        ("tenant", tenant),
                        ("membership", membership),
                    ],
                )
                .await?;
                opts.confirm(&question)?;
            }
            // This command's own session survives a revocation that
            // includes it, so the operator isn't signed out mid-command.
            let keep = session.id().parse().ok();
            let revoked = session
                .revoke_sessions(&RevokeSessions {
                    filter,
                    keep,
                    reason,
                })
                .await?;
            show(json, &revoked, |v| {
                let count = v["revoked"].as_array().map_or(0, Vec::len);
                format!("Revoked {}.", plural(count, "session"))
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Copy, ValueEnum)]
pub enum InviteStateArg {
    Pending,
    Redeemed,
    Revoked,
    Expired,
}

impl From<InviteStateArg> for InviteState {
    fn from(state: InviteStateArg) -> Self {
        match state {
            InviteStateArg::Pending => Self::Pending,
            InviteStateArg::Redeemed => Self::Redeemed,
            InviteStateArg::Revoked => Self::Revoked,
            InviteStateArg::Expired => Self::Expired,
        }
    }
}

#[derive(Subcommand)]
pub enum Invites {
    /// List invites, newest first.
    List {
        /// Only invites to this tenant (an id, a key or `root`).
        #[arg(long)]
        tenant: Option<String>,
        /// Only invites in this state.
        #[arg(long, value_enum)]
        state: Option<InviteStateArg>,
        /// Only invites to this email address.
        #[arg(long)]
        email: Option<String>,
        #[command(flatten)]
        page: Page,
    },
    /// Show an invite.
    Get {
        /// The invite's id.
        invite: String,
    },
    /// Invite someone, by email or as a link.
    Create(CreateInviteArgs),
    /// Revoke a pending invite, so it can no longer be redeemed.
    Revoke {
        /// The invite's id.
        invite: String,
    },
}

#[derive(clap::Args)]
pub struct CreateInviteArgs {
    /// Send the invite to this address; without it, the invite is a
    /// link, whose token is printed once.
    #[arg(long, conflicts_with = "link")]
    email: Option<String>,
    /// Make a link-only invite (the default without `--email`): nothing
    /// is sent, and its link, or its token when the server serves no
    /// login page, is printed once for you to share.
    #[arg(long)]
    link: bool,
    /// Let someone without an account sign up when redeeming the link.
    #[arg(long, conflicts_with = "email")]
    sign_up: bool,
    /// How many MFA factors the account a newcomer signs up with
    /// requires: they set up an authenticator app while signing up.
    #[arg(long, requires = "sign_up", value_name = "N", default_value_t = 0)]
    mfa_factors: i16,
    /// What the invite's preview shows to whoever holds the link, as a
    /// JSON object, `@file` or `@-`.
    #[arg(long, value_name = "JSON")]
    public_metadata: Option<String>,
    /// Metadata for the relying system, as a JSON object, `@file` or
    /// `@-`.
    #[arg(long, value_name = "JSON")]
    metadata: Option<String>,
    /// The tenant it gives a membership in (an id, a key or `root`).
    #[arg(long)]
    tenant: Option<String>,
    /// Roles it gives in `--tenant`; repeat for more.
    #[arg(long = "role", value_name = "KEY")]
    roles: Vec<String>,
    /// Global roles (roles of `root`) it gives whoever redeems it;
    /// repeat for more. Needs no tenant.
    #[arg(long = "global-role", value_name = "KEY")]
    global_roles: Vec<String>,
    /// How long it can be redeemed, in whole hours or days, such as
    /// `48h` or `7d`.
    #[arg(long, value_name = "DURATION", value_parser = duration, default_value = "72h")]
    expires_in: chrono::Duration,
    /// Deprecated: use --expires-in.
    #[arg(long, hide = true, value_name = "N", conflicts_with = "expires_in")]
    expires_in_hours: Option<i64>,
}

impl Invites {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Revoke { .. })
    }
}

const INVITE: [(&str, &str); 6] = [
    ("ID", "id"),
    ("STATE", "state"),
    ("EMAIL", "email"),
    ("TENANT", "tenant"),
    ("ROLES", "roles"),
    ("EXPIRES", "expires_at"),
];

/// Whole hours of `expires_in`, or of the old `--expires-in-hours`.
fn hours(expires_in: chrono::Duration, old: Option<i64>) -> Result<i64> {
    if let Some(hours) = old {
        deprecated("--expires-in-hours", "--expires-in");
        return Ok(hours);
    }
    let hours = expires_in.num_hours();
    if hours < 1 || chrono::Duration::hours(hours) != expires_in {
        return Err(Error::usage(
            "--expires-in is a whole number of hours or days, such as 48h or 7d",
        ));
    }
    Ok(hours)
}

/// Makes an invite, printing a link-only invite's link or token once.
async fn create_invite(session: &mut Session, json: bool, args: CreateInviteArgs) -> Result<()> {
    let CreateInviteArgs {
        email,
        link: _,
        sign_up,
        mfa_factors,
        public_metadata,
        metadata,
        tenant,
        roles,
        global_roles,
        expires_in,
        expires_in_hours,
    } = args;
    let created = session
        .create_invite(&CreateInvite {
            id: None,
            email,
            tenant,
            roles,
            facts: json!({}),
            membership: None,
            expires_in_hours: hours(expires_in, expires_in_hours)?,
            metadata: object(metadata.as_deref(), "--metadata")?,
            public_metadata: object(public_metadata.as_deref(), "--public-metadata")?,
            sign_up,
            mfa_factors_required: mfa_factors,
            global_roles,
        })
        .await?;
    let mut result = serde_json::to_value(&created).map_err(|e| Error::local(e.to_string()))?;
    if let Some(token) = &created.token
        && let Some(link) = session.invite_link(token).await?
    {
        result["link"] = Value::String(link);
    }
    // The link (or token) is the invite: shown once, as the one
    // thing the operator must pass on.
    show(json, &result, |v| {
        let created = format!(
            "{} invite {}, until {}.",
            if v["token"].is_string() {
                "Created"
            } else {
                "Sent"
            },
            cell(&v["invite_id"]),
            cell(&v["expires_at"])
        );
        match (v["link"].as_str(), v["token"].as_str()) {
            (Some(link), _) => format!("{created}\nIts link, shown only now: {link}"),
            (None, Some(token)) => format!("{created}\nIts token, shown only now: {token}"),
            (None, None) => created,
        }
    })?;
    Ok(())
}

pub async fn invites(session: &mut Session, opts: Opts, command: Invites) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Invites::List {
            tenant,
            state,
            email,
            page,
        } => {
            let query = InviteQuery {
                tenant,
                state: state.map(Into::into),
                email,
                metadata: None,
                before: page.after()?,
                limit: page.limit,
            };
            list(
                session,
                opts,
                &page,
                "/v1/invites",
                &query,
                "invites",
                &INVITE,
            )
            .await?;
        }
        Invites::Get { invite } => {
            let found = session.invite(&invite).await?;
            show(json, &found, |v| {
                fields(
                    v,
                    &[
                        "id",
                        "state",
                        "email",
                        "tenant",
                        "roles",
                        "global_roles",
                        "mfa_factors_required",
                        "expires_at",
                    ],
                )
            })?;
        }
        Invites::Create(args) => create_invite(session, json, args).await?,
        Invites::Revoke { invite } => {
            opts.confirm(&format!(
                "Revoke invite {invite}? It can no longer be redeemed."
            ))?;
            let revoked = session.revoke_invite(&invite).await?;
            show(json, &revoked, |v| {
                format!("Revoked invite {}.", cell(&v["id"]))
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Copy, ValueEnum)]
pub enum AccessRequestStateArg {
    Pending,
    Approved,
    Denied,
    Withdrawn,
}

impl From<AccessRequestStateArg> for AccessRequestState {
    fn from(state: AccessRequestStateArg) -> Self {
        match state {
            AccessRequestStateArg::Pending => Self::Pending,
            AccessRequestStateArg::Approved => Self::Approved,
            AccessRequestStateArg::Denied => Self::Denied,
            AccessRequestStateArg::Withdrawn => Self::Withdrawn,
        }
    }
}

#[derive(Subcommand)]
pub enum AccessRequests {
    /// List access requests, newest first.
    List {
        /// Only requests for this tenant (an id, a key or `root`).
        #[arg(long)]
        tenant: Option<String>,
        /// Only this subject's requests (its id).
        #[arg(long)]
        subject: Option<String>,
        /// Only requests in this state.
        #[arg(long, value_enum)]
        state: Option<AccessRequestStateArg>,
        #[command(flatten)]
        page: Page,
    },
    /// Show an access request.
    Get {
        /// The request's id.
        request: String,
    },
    /// Approve a request: its subject becomes a member of the tenant.
    Approve {
        /// The request's id.
        request: String,
        /// A role of the tenant to give the new membership; repeat for more.
        #[arg(long = "role", value_name = "KEY")]
        roles: Vec<String>,
        /// The membership's facts, as a JSON object.
        #[arg(long, value_parser = json_object)]
        facts: Option<Value>,
        /// The membership's metadata, as a JSON object, `@file` or `@-`.
        #[arg(long, value_name = "JSON")]
        metadata: Option<String>,
    },
    /// Deny a request.
    Deny {
        /// The request's id.
        request: String,
    },
}

impl AccessRequests {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }
}

const ACCESS_REQUEST: [(&str, &str); 5] = [
    ("ID", "id"),
    ("STATE", "state"),
    ("SUBJECT", "subject_id"),
    ("TENANT", "tenant_id"),
    ("CREATED", "created_at"),
];

pub async fn access_requests(
    session: &mut Session,
    opts: Opts,
    command: AccessRequests,
) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        AccessRequests::List {
            tenant,
            subject,
            state,
            page,
        } => {
            let query = AccessRequestQuery {
                tenant,
                subject: parse(subject.as_deref(), "--subject")?,
                state: state.map(Into::into),
                before: page.after()?,
                limit: page.limit,
            };
            list(
                session,
                opts,
                &page,
                "/v1/access-requests",
                &query,
                "access_requests",
                &ACCESS_REQUEST,
            )
            .await?;
        }
        AccessRequests::Get { request } => {
            let found = session.access_request(&request).await?;
            show(json, &found, |v| {
                fields(
                    v,
                    &[
                        "id",
                        "state",
                        "subject_id",
                        "tenant_id",
                        "membership_id",
                        "created_at",
                        "decided_at",
                        "decided_by",
                    ],
                )
            })?;
        }
        AccessRequests::Approve {
            request,
            roles,
            facts,
            metadata,
        } => {
            let approved = session
                .approve_access_request(
                    &request,
                    &ApproveAccessRequest {
                        membership: None,
                        roles,
                        facts: facts.unwrap_or_else(|| json!({})),
                        metadata: object(metadata.as_deref(), "--metadata")?,
                    },
                )
                .await?;
            show(json, &approved, |v| {
                format!(
                    "Approved: subject {} is a member, with membership {}.",
                    cell(&v["subject_id"]),
                    cell(&v["membership_id"])
                )
            })?;
        }
        AccessRequests::Deny { request } => {
            opts.confirm(&format!("Deny access request {request}?"))?;
            let denied = session.deny_access_request(&request).await?;
            show(json, &denied, |v| {
                format!("Denied access request {}.", cell(&v["id"]))
            })?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand)]
pub enum Audit {
    /// List audit records, newest first.
    List {
        /// Only changes by this operator's subject (its id).
        #[arg(long)]
        actor: Option<String>,
        /// Only records naming this id, in their path or as created.
        #[arg(long)]
        target: Option<String>,
        /// Only this operation, such as `PUT /v1/subjects/{id}`.
        #[arg(long)]
        operation: Option<String>,
        /// Only records written at or after this time (RFC 3339).
        #[arg(long)]
        since: Option<String>,
        /// Only records written before this time (RFC 3339).
        #[arg(long)]
        until: Option<String>,
        #[command(flatten)]
        page: Page,
    },
}

const AUDIT: [(&str, &str); 5] = [
    ("WHEN", "recorded_at"),
    ("ACTOR", "actor"),
    ("OPERATION", "operation"),
    ("PATH", "path"),
    ("CREATED", "created"),
];

pub async fn audit(session: &mut Session, opts: Opts, command: Audit) -> Result<ExitCode> {
    match command {
        Audit::List {
            actor,
            target,
            operation,
            since,
            until,
            page,
        } => {
            let query = AuditQuery {
                actor: parse(actor.as_deref(), "--actor")?,
                target,
                operation,
                since: time(since.as_deref(), "--since")?,
                until: time(until.as_deref(), "--until")?,
                before: page.after()?,
                limit: page.limit,
            };
            list(session, opts, &page, "/v1/audit", &query, "records", &AUDIT).await?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
