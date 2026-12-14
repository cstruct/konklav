//! `profiles`: the deployments this computer knows, in `config.styx`.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use konklav_cli::profile::{self, Config};
use konklav_cli::{Context, Error, Result, Session, store};
use serde_json::{Value, json};

use super::{Opts, cell, fields, rows, show};

#[derive(Subcommand)]
pub enum Profiles {
    /// List profiles, marking the default one.
    List,
    /// Make a profile the default one.
    Use {
        /// The profile's name.
        name: String,
    },
    /// Show a profile: the default one, or the one named.
    Show {
        /// The profile's name.
        name: Option<String>,
    },
    /// Sign out of a profile and forget it.
    Delete {
        /// The profile's name.
        name: String,
    },
}

impl Profiles {
    /// Whether the command asks before it acts.
    pub fn confirms(&self) -> bool {
        matches!(self, Self::Delete { .. })
    }
}

/// A profile as shown: its settings, and whether it is the default and
/// has a session on this computer.
fn describe(config: &Config, dir: &Path, name: &str) -> Result<Value> {
    let profile = config
        .profiles
        .get(name)
        .ok_or_else(|| Error::usage(format!("no profile {name:?}")))?;
    let signed_in = store::open(profile.credential_store, dir)
        .get(name)
        .is_ok_and(|stored| stored.is_some());
    Ok(json!({
        "name": name,
        "default": config.default.as_deref() == Some(name),
        "url": profile.url,
        "control_url": profile.control_base(),
        "credential_store": match profile.credential_store {
            profile::CredentialStore::Keyring => "keyring",
            profile::CredentialStore::File => "file",
        },
        "signed_in": signed_in,
    }))
}

pub async fn profiles(
    dir: &Path,
    current: Option<&str>,
    opts: Opts,
    command: Profiles,
) -> Result<ExitCode> {
    let mut config = Config::load(dir)?;
    match command {
        Profiles::List => {
            let all = config
                .profiles
                .keys()
                .map(|name| describe(&config, dir, name))
                .collect::<Result<Vec<_>>>()?;
            show(opts.json, &all, |v| {
                rows(
                    v,
                    &[
                        ("NAME", "name"),
                        ("DEFAULT", "default"),
                        ("URL", "url"),
                        ("SIGNED IN", "signed_in"),
                    ],
                )
            })?;
        }
        Profiles::Use { name } => {
            profile::check_name(&name)?;
            if !config.profiles.contains_key(&name) {
                return Err(Error::usage(format!(
                    "no profile {name:?}; make it with `konklav login --profile {name} --url <issuer>`"
                )));
            }
            config.default = Some(name.clone());
            config.save(dir)?;
            show(opts.json, &json!({"default": name}), |v| {
                format!("Profile {} is now the default.", cell(&v["default"]))
            })?;
        }
        Profiles::Show { name } => {
            let name = match name.as_deref().or(current) {
                Some(name) => name.to_owned(),
                None => config.profile(None)?.0,
            };
            let shown = describe(&config, dir, &name)?;
            show(opts.json, &shown, |v| {
                fields(
                    v,
                    &[
                        "name",
                        "default",
                        "url",
                        "control_url",
                        "credential_store",
                        "signed_in",
                    ],
                )
            })?;
        }
        Profiles::Delete { name } => {
            let profile = config
                .profiles
                .get(&name)
                .cloned()
                .ok_or_else(|| Error::usage(format!("no profile {name:?}")))?;
            opts.confirm(&format!(
                "Sign out of profile {name} ({}) and forget it?",
                profile.url
            ))?;
            let store = store::open(profile.credential_store, dir);
            if let Ok(session) = Session::load(Context::new(
                &name,
                profile,
                store.clone(),
                Some(dir.to_owned()),
            )?) && let Some(error) = session.logout().await?
            {
                eprintln!(
                    "konklav: Konklav didn't confirm the sign-out ({error}); the local key and \
                     tokens are deleted anyway"
                );
            }
            store.delete(&name)?;
            config.profiles.remove(&name);
            if config.default.as_deref() == Some(name.as_str()) {
                config.default = None;
            }
            config.save(dir)?;
            show(
                opts.json,
                &json!({"profile": name, "deleted": true}),
                |_| format!("Deleted profile {name}."),
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
