//! `subjects` and `credentials`.

use std::fmt::Write as _;
use std::process::ExitCode;

use base64::Engine as _;
use clap::{Subcommand, ValueEnum};
use konklav_api::{
    CreateCredential, CreateSubject, MfaRequirement, ReplacePassword, RevokeCredential, RotateSlot,
    SecretSlot, SlotExpiry, SubjectKind, SubjectQuery,
};
use konklav_cli::{Error, Result, Session};
use serde_json::Value;

use super::{
    Opts, Page, cell, deprecated, fields, list, object, plural, read_line, rows, show, table, time,
};

#[derive(Clone, Copy, ValueEnum)]
pub enum Kind {
    /// A person.
    Human,
    /// A service principal: a program that signs in with a secret key or as
    /// an OIDC client.
    Service,
}

impl From<Kind> for SubjectKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Human => Self::Human,
            Kind::Service => Self::Service,
        }
    }
}

#[derive(Subcommand)]
pub enum Subjects {
    /// List subjects, newest first.
    List {
        /// Only people (`human`) or only service principals (`service`).
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Only the subject with this login identifier.
        #[arg(long)]
        identifier: Option<String>,
        #[command(flatten)]
        page: Page,
    },
    /// Show a subject with its credentials and MFA factors.
    Get {
        /// The subject's id.
        subject: String,
    },
    /// Create a subject, without credentials; add them with `credentials
    /// add`.
    Create {
        /// A person (`human`) or a service principal (`service`).
        #[arg(long, value_enum)]
        kind: Kind,
        /// Metadata for relying systems, as a JSON object, `@file` or `@-`.
        #[arg(long, value_name = "JSON")]
        metadata: Option<String>,
    },
    /// Disable a subject: its sessions end and it can't sign in.
    Disable {
        /// The subject's id.
        subject: String,
    },
    /// Enable a disabled subject.
    Enable {
        /// The subject's id.
        subject: String,
    },
    /// Erase a subject: its personal data is deleted and its sessions end.
    /// It can't be undone, so it asks for the subject's id to be typed back.
    Erase {
        /// The subject's id.
        subject: String,
    },
    /// Show everything Konklav holds about a subject; with --json, the whole
    /// report.
    PersonalData {
        /// The subject's id.
        subject: String,
    },
    /// Deprecated: use `credentials set-mfa`.
    #[command(hide = true)]
    SetMfa(SetMfa),
}

impl Subjects {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Disable { .. } | Self::Erase { .. })
    }
}

#[derive(clap::Args)]
pub struct SetMfa {
    /// The password credential's id.
    credential: String,
    /// How many factors it requires; 0 for none.
    #[arg(long, value_name = "N")]
    mfa_factors: i16,
    /// Let its person set up an authenticator app when next signing in,
    /// with the password alone, until a sign-in completes MFA.
    #[arg(long)]
    mfa_setup: bool,
}

const SUBJECT: [(&str, &str); 5] = [
    ("ID", "id"),
    ("KIND", "kind"),
    ("STATE", "state"),
    ("SIGNS IN AS", "identifiers"),
    ("CREATED", "created_at"),
];

const CREDENTIAL: [(&str, &str); 6] = [
    ("ID", "id"),
    ("KIND", "kind"),
    ("IDENTIFIER", "identifier"),
    ("MFA", "mfa_factors_required"),
    ("CREATED", "created_at"),
    ("REVOKED", "revoked_at"),
];

pub async fn subjects(session: &mut Session, opts: Opts, command: Subjects) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Subjects::List {
            kind,
            identifier,
            page,
        } => {
            let query = SubjectQuery {
                kind: kind.map(Into::into),
                identifier,
                metadata: None,
                before: page.after()?,
                limit: page.limit,
            };
            list(
                session,
                opts,
                &page,
                "/v1/subjects",
                &query,
                "subjects",
                &SUBJECT,
            )
            .await?;
        }
        Subjects::Get { subject } => {
            let found = session.subject(&subject).await?;
            show(json, &found, |v| {
                let credentials = v["credentials"].as_array().cloned().unwrap_or_default();
                let factors = v["mfa_factors"].as_array().cloned().unwrap_or_default();
                format!(
                    "{}\n\nCredentials:\n{}\n\nMFA factors:\n{}",
                    fields(v, &["id", "kind", "state", "metadata", "created_at"]),
                    table(&credentials, &CREDENTIAL),
                    table(
                        &factors,
                        &[
                            ("ID", "id"),
                            ("KIND", "kind"),
                            ("ACTIVE", "active"),
                            ("EMAIL", "email")
                        ]
                    )
                )
            })?;
        }
        Subjects::Create { kind, metadata } => {
            let created = session
                .create_subject(&CreateSubject {
                    kind: kind.into(),
                    metadata: object(metadata.as_deref(), "--metadata")?,
                })
                .await?;
            show(json, &created, |v| {
                format!("Created subject {}.", cell(&v["id"]))
            })?;
        }
        Subjects::Disable { subject } => {
            opts.confirm(&format!(
                "Disable subject {subject}? Its sessions end and it can't sign in."
            ))?;
            let changed = session.set_subject_enabled(&subject, false).await?;
            show(json, &changed, |v| format!("Disabled {}.", cell(&v["id"])))?;
        }
        Subjects::Enable { subject } => {
            let changed = session.set_subject_enabled(&subject, true).await?;
            show(json, &changed, |v| format!("Enabled {}.", cell(&v["id"])))?;
        }
        Subjects::Erase { subject } => erase(session, opts, &subject).await?,
        Subjects::PersonalData { subject } => {
            let report = session.personal_data(&subject).await?;
            show(json, &report, |v| {
                let count = |name: &str| v[name].as_array().map_or(0, Vec::len);
                format!(
                    "{}\n\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n\nUse --json for the whole report.",
                    fields(&v["subject"], &["id", "kind", "state", "created_at"]),
                    plural(count("credentials"), "credential"),
                    plural(count("mfa_factors"), "MFA factor"),
                    plural(count("memberships"), "membership"),
                    plural(count("role_assignments"), "role assignment"),
                    plural(count("sessions"), "session"),
                    plural(count("challenges"), "challenge"),
                    plural(count("login_attempts"), "login attempt"),
                )
            })?;
        }
        Subjects::SetMfa(args) => {
            deprecated("`subjects set-mfa`", "`credentials set-mfa`");
            set_mfa(session, json, args).await?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Erases a subject, after the operator typed its id back.
async fn erase(session: &mut Session, opts: Opts, subject: &str) -> Result<()> {
    if !opts.yes {
        let found = session.subject(subject).await?;
        let identifiers: Vec<&str> = found
            .credentials
            .iter()
            .filter(|c| c.revoked_at.is_none())
            .map(|c| c.identifier.as_str())
            .collect();
        let found =
            serde_json::to_value(&found.subject).map_err(|e| Error::local(e.to_string()))?;
        opts.confirm_typed(
            &format!(
                "Erase {} subject {}{}? Its personal data is deleted and its sessions \
                 end. This can't be undone.",
                cell(&found["kind"]),
                cell(&found["id"]),
                if identifiers.is_empty() {
                    String::new()
                } else {
                    format!(", who signs in as {}", identifiers.join(", "))
                }
            ),
            subject,
        )?;
    }
    let erased = session.erase_subject(subject).await?;
    show(opts.json, &erased, |v| {
        format!("Erased {}.", cell(&v["id"]))
    })?;
    Ok(())
}

async fn set_mfa(session: &mut Session, json: bool, args: SetMfa) -> Result<()> {
    let changed = session
        .set_mfa_requirement(
            &args.credential,
            &MfaRequirement {
                mfa_factors_required: args.mfa_factors,
                mfa_setup_pending: args.mfa_setup,
            },
        )
        .await?;
    show(json, &changed, |v| {
        format!(
            "Credential {} requires {} MFA factor(s){}.",
            cell(&v["id"]),
            cell(&v["mfa_factors_required"]),
            if v["mfa_setup_pending"] == true {
                ", set up when next signing in"
            } else {
                ""
            }
        )
    })
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CredentialKindArg {
    /// A login identifier and password.
    Password,
    /// A service principal's secret key, with two slots to rotate.
    SecretKey,
    /// A link sent to an email address.
    EmailLink,
    /// A code sent to a phone number.
    PhoneOtp,
    /// A workload identity at an identity provider.
    Federated,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Slot {
    A,
    B,
}

impl From<Slot> for SecretSlot {
    fn from(slot: Slot) -> Self {
        match slot {
            Slot::A => Self::A,
            Slot::B => Self::B,
        }
    }
}

#[derive(Subcommand)]
pub enum Credentials {
    /// List a subject's credentials, revoked ones included.
    List {
        /// The subject's id.
        #[arg(long)]
        subject: String,
    },
    /// Add a credential to a subject. A secret key's secrets, or a
    /// generated password, are printed only now.
    Add(AddCredential),
    /// Revoke a credential: it can't sign in any more.
    Revoke {
        /// The credential's id.
        credential: String,
        /// Recorded with the revocation.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Replace a password credential with a new one, with a new password.
    /// Sessions started with the old one end.
    Replace {
        /// The password credential's id.
        credential: String,
        /// Read the password from the first line of standard input instead
        /// of asking for it.
        #[arg(long, conflicts_with = "generate_password")]
        password_stdin: bool,
        /// Make a random password and print it once.
        #[arg(long)]
        generate_password: bool,
    },
    /// Rotate one slot of a secret key: its old secret stops working and
    /// the new one is printed only now.
    Rotate {
        /// The secret key's credential id.
        credential: String,
        /// The slot to rotate.
        #[arg(long, value_enum)]
        slot: Slot,
        /// When the new secret stops working (RFC 3339); never by default.
        #[arg(long, value_name = "TIME")]
        expires_at: Option<String>,
    },
    /// Set when one slot of a secret key stops working, keeping its secret.
    SetExpiry {
        /// The secret key's credential id.
        credential: String,
        /// The slot.
        #[arg(long, value_enum)]
        slot: Slot,
        /// An RFC 3339 time, or `never`.
        #[arg(long, value_name = "TIME")]
        at: String,
    },
    /// Set how many MFA factors a password credential requires.
    SetMfa(SetMfa),
}

impl Credentials {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Revoke { .. } | Self::Rotate { .. })
    }
}

#[derive(clap::Args)]
pub struct AddCredential {
    /// The subject's id.
    subject: String,
    /// What kind of credential.
    #[arg(long, value_enum)]
    kind: CredentialKindArg,
    /// The login identifier: an email address for `password` and
    /// `email-link`, an E.164 phone number for `phone-otp`.
    #[arg(long, required_if_eq_any = [("kind", "password"), ("kind", "email-link"), ("kind", "phone-otp")])]
    identifier: Option<String>,
    /// For `password`: read the password from the first line of
    /// standard input instead of asking for it.
    #[arg(long, conflicts_with = "generate_password")]
    password_stdin: bool,
    /// For `password`: make a random password and print it once.
    #[arg(long)]
    generate_password: bool,
    /// For `password`: how many MFA factors it requires.
    #[arg(long, value_name = "N", default_value_t = 0)]
    mfa_factors: i16,
    /// For `secret-key`: when both slots' secrets stop working (RFC
    /// 3339); never by default.
    #[arg(long, value_name = "TIME")]
    expires_at: Option<String>,
    /// For `federated`: the configured identity provider's id.
    #[arg(long, required_if_eq("kind", "federated"))]
    provider: Option<String>,
    /// For `federated`: the workload's `sub` at the provider.
    #[arg(long, value_name = "SUB", required_if_eq("kind", "federated"))]
    provider_subject: Option<String>,
    /// Metadata for relying systems, as a JSON object, `@file` or `@-`.
    #[arg(long, value_name = "JSON")]
    metadata: Option<String>,
}

/// A random password, or one read from standard input or the terminal.
fn password(stdin: bool, generate: bool) -> Result<(String, bool)> {
    if generate {
        let mut bytes = [0; 18];
        getrandom::fill(&mut bytes).map_err(|e| Error::local(e.to_string()))?;
        return Ok((
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
            true,
        ));
    }
    if stdin {
        return Ok((super::first_line(&mut std::io::stdin().lock())?, false));
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(Error::usage(
            "give the password with --password-stdin, or --generate-password",
        ));
    }
    let first = read_line("New password: ", true)?;
    if read_line("Again: ", true)? != first {
        return Err(Error::usage("the passwords differ"));
    }
    Ok((first, false))
}

/// Adds a credential, printing a secret key's secrets or a generated
/// password once.
async fn add_credential(session: &mut Session, json: bool, args: AddCredential) -> Result<()> {
    let AddCredential {
        subject,
        kind,
        identifier,
        password_stdin,
        generate_password,
        mfa_factors,
        expires_at,
        provider,
        provider_subject,
        metadata,
    } = args;
    let metadata = object(metadata.as_deref(), "--metadata")?;
    let identifier = identifier.unwrap_or_default();
    let mut generated = None;
    let credential = match kind {
        CredentialKindArg::Password => {
            let (password, made) = password(password_stdin, generate_password)?;
            if made {
                generated = Some(password.clone());
            }
            CreateCredential::Password {
                id: None,
                identifier,
                password: Some(password),
                password_hash: None,
                mfa_factors_required: mfa_factors,
                metadata,
            }
        }
        CredentialKindArg::SecretKey => CreateCredential::SecretKey {
            id: None,
            expires_at: time(expires_at.as_deref(), "--expires-at")?,
            metadata,
        },
        CredentialKindArg::EmailLink => CreateCredential::EmailLink {
            id: None,
            identifier,
            metadata,
        },
        CredentialKindArg::PhoneOtp => CreateCredential::PhoneOtp {
            id: None,
            identifier,
            metadata,
        },
        CredentialKindArg::Federated => CreateCredential::Federated {
            id: None,
            provider: provider.unwrap_or_default(),
            subject: provider_subject.unwrap_or_default(),
            metadata,
        },
    };
    let created = session.create_credential(&subject, &credential).await?;
    let mut result = serde_json::to_value(&created).map_err(|e| Error::local(e.to_string()))?;
    if let Some(password) = &generated {
        result["password"] = Value::String(password.clone());
    }
    show(json, &result, |v| {
        let mut text = format!("Added credential {}.", cell(&v["credential"]["id"]));
        if let Some(password) = v["password"].as_str() {
            let _ = write!(text, "\nIts password, shown only now: {password}");
        }
        if v["secret_keys"].is_object() {
            let _ = write!(
                text,
                "\nIts secret keys, shown only now:\n  slot a: {}\n  slot b: {}",
                cell(&v["secret_keys"]["a"]),
                cell(&v["secret_keys"]["b"])
            );
        }
        text
    })
}

/// Sets when a secret key slot stops working.
async fn set_expiry(
    session: &mut Session,
    json: bool,
    credential: &str,
    slot: Slot,
    at: &str,
) -> Result<()> {
    let expires_at = if at == "never" {
        None
    } else {
        time(Some(at), "--at")?
    };
    let changed = session
        .set_slot_expiry(credential, slot.into(), &SlotExpiry { expires_at })
        .await?;
    show(json, &changed, |v| {
        let slot = match slot {
            Slot::A => &v["slots"]["a"],
            Slot::B => &v["slots"]["b"],
        };
        match slot["expires_at"].as_str() {
            Some(at) => format!("The slot stops working at {at}."),
            None => "The slot never expires.".to_owned(),
        }
    })
}

pub async fn credentials(
    session: &mut Session,
    opts: Opts,
    command: Credentials,
) -> Result<ExitCode> {
    let json = opts.json;
    match command {
        Credentials::List { subject } => {
            let found = session.subject(&subject).await?;
            show(json, &found.credentials, |v| rows(v, &CREDENTIAL))?;
        }
        Credentials::Add(args) => add_credential(session, json, args).await?,
        Credentials::Revoke { credential, reason } => {
            opts.confirm(&format!(
                "Revoke credential {credential}? It can't sign in any more."
            ))?;
            let revoked = session
                .revoke_credential(&credential, &RevokeCredential { reason })
                .await?;
            show(json, &revoked, |v| {
                format!("Revoked credential {}.", cell(&v["id"]))
            })?;
        }
        Credentials::Replace {
            credential,
            password_stdin,
            generate_password,
        } => {
            let (password, made) = password(password_stdin, generate_password)?;
            let replaced = session
                .replace_password(
                    &credential,
                    &ReplacePassword {
                        password: password.clone(),
                        id: None,
                    },
                )
                .await?;
            let mut result =
                serde_json::to_value(&replaced).map_err(|e| Error::local(e.to_string()))?;
            if made {
                result["password"] = Value::String(password);
            }
            show(json, &result, |v| {
                let mut text = format!("Replaced {credential} with credential {}.", cell(&v["id"]));
                if let Some(password) = v["password"].as_str() {
                    let _ = write!(text, "\nIts password, shown only now: {password}");
                }
                text
            })?;
        }
        Credentials::Rotate {
            credential,
            slot,
            expires_at,
        } => {
            let name = match slot {
                Slot::A => "a",
                Slot::B => "b",
            };
            opts.confirm(&format!(
                "Rotate slot {name} of secret key {credential}? Its current secret stops working."
            ))?;
            let rotated = session
                .rotate_slot(
                    &credential,
                    slot.into(),
                    &RotateSlot {
                        expires_at: time(expires_at.as_deref(), "--expires-at")?,
                    },
                )
                .await?;
            show(json, &rotated, |v| {
                format!(
                    "Rotated slot {}.\nIts secret key, shown only now: {}",
                    cell(&v["slot"]),
                    cell(&v["secret_key"])
                )
            })?;
        }
        Credentials::SetExpiry {
            credential,
            slot,
            at,
        } => set_expiry(session, json, &credential, slot, &at).await?,
        Credentials::SetMfa(args) => set_mfa(session, json, args).await?,
    }
    Ok(ExitCode::SUCCESS)
}
