//! The `konklav` binary itself: its command tree against the README, what
//! it does without a terminal, and the forms it still accepts.

use std::collections::BTreeSet;
use std::process::{Command, Output, Stdio};

/// Runs `konklav` with `args`, no terminal and an empty configuration.
fn konklav(args: &[&str], env: &[(&str, &str)]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_konklav"));
    command
        .args(args)
        .env("KONKLAV_CONFIG_DIR", dir.path())
        .env_remove("KONKLAV_PROFILE")
        .env_remove("KONKLAV_OUTPUT")
        .env_remove("KONKLAV_URL")
        .env_remove("KONKLAV_CONTROL_URL")
        .stdin(Stdio::null());
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The subcommands a `--help` lists, without `help`.
fn subcommands(args: &[&str]) -> Vec<String> {
    let help = stdout(&konklav(&[args, &["--help"]].concat(), &[]));
    help.lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .map(str::to_owned)
        .collect()
}

/// The commands of the README's command reference table, as `group sub`
/// or a lone `name`.
fn documented() -> BTreeSet<String> {
    let readme = include_str!("../README.md");
    let mut found = BTreeSet::new();
    for line in readme
        .lines()
        .skip_while(|line| *line != "| Command | Arguments and flags |")
        .skip(2)
        .take_while(|line| line.starts_with('|'))
    {
        let cell = line.split('`').nth(1).unwrap();
        let mut words = cell.split(' ');
        let group = words.next().unwrap();
        match words.next() {
            Some(subs) => {
                for sub in subs.split("\\|") {
                    found.insert(format!("{group} {sub}"));
                }
            }
            None => {
                found.insert(group.to_owned());
            }
        }
    }
    found
}

/// Commands documented in sections of their own rather than the table.
const OWN_SECTIONS: [&str; 4] = ["login", "logout", "whoami", "api"];

#[test]
fn the_readme_lists_every_command() {
    let mut commands = BTreeSet::new();
    for group in subcommands(&[]) {
        if OWN_SECTIONS.contains(&group.as_str()) {
            continue;
        }
        let subs = subcommands(&[&group]);
        if subs.is_empty() {
            commands.insert(group);
        } else {
            commands.extend(subs.into_iter().map(|sub| format!("{group} {sub}")));
        }
    }
    let documented = documented();
    let missing: Vec<_> = commands.difference(&documented).collect();
    let extra: Vec<_> = documented.difference(&commands).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "README command reference out of date: missing {missing:?}, not commands {extra:?}"
    );
    assert!(commands.len() > 60, "{commands:?}");
}

// r[verify item.cli.confirm]
#[test]
fn a_destructive_command_needs_yes_without_a_terminal() {
    for args in [
        &["roles", "delete", "reader", "--tenant", "root"][..],
        &["subjects", "erase", "0193a2f1-7c1e-7000-8000-000000000000"],
        &["sessions", "revoke", "--tenant", "acme"],
        &["profiles", "delete", "prod"],
    ] {
        let refused = konklav(args, &[]);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&refused)
        );
        assert!(stderr(&refused).contains("--yes"), "{}", stderr(&refused));
    }
    // With --yes it goes ahead, and here finds no profile.
    let confirmed = konklav(
        &["roles", "delete", "reader", "--tenant", "root", "--yes"],
        &[],
    );
    assert_eq!(confirmed.status.code(), Some(3), "{}", stderr(&confirmed));
    // A command that changes nothing never asks.
    let read = konklav(&["roles", "get", "reader", "--tenant", "root"], &[]);
    assert_eq!(read.status.code(), Some(3), "{}", stderr(&read));
}

// r[verify item.cli.deprecated-forms]
#[test]
fn deprecated_forms_still_parse() {
    for args in [
        &["roles", "list", "root"][..],
        &["roles", "get", "root", "reader"],
        &[
            "assignments",
            "list",
            "0193a2f1-7c1e-7000-8000-000000000000",
        ],
        &[
            "tenants",
            "list",
            "--before",
            "0193a2f1-7c1e-7000-8000-000000000000",
        ],
        &["invites", "create", "--expires-in-hours", "5"],
        &[
            "subjects",
            "set-mfa",
            "0193a2f1-7c1e-7000-8000-000000000000",
            "--mfa-factors",
            "1",
        ],
    ] {
        // Parsed, then stopped for want of a profile.
        let output = konklav(args, &[]);
        assert_eq!(
            output.status.code(),
            Some(3),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn arguments_are_checked_before_anything_is_sent() {
    let unit = konklav(&["invites", "create", "--expires-in", "3y"], &[]);
    assert_eq!(unit.status.code(), Some(2));
    let output = konklav(&["tenants", "list"], &[("KONKLAV_OUTPUT", "xml")]);
    assert_eq!(output.status.code(), Some(2));
    let json = konklav(&["tenants", "list"], &[("KONKLAV_OUTPUT", "json")]);
    assert_eq!(json.status.code(), Some(3));
    let role = konklav(&["roles", "get", "reader"], &[]);
    assert_eq!(role.status.code(), Some(3), "{}", stderr(&role));
}

#[test]
fn completions_are_printed_for_each_shell() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let output = konklav(&["completions", shell], &[]);
        assert!(output.status.success(), "{shell}");
        assert!(stdout(&output).contains("konklav"), "{shell}");
    }
}

#[test]
fn profiles_are_listed_chosen_and_shown_without_a_session() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.styx"),
        // File stores, so that the test never touches the keyring.
        "default dev\nprofiles {\n  dev {url http://localhost:8080, credential_store file}\n  \
         prod {url https://id.example, credential_store file}\n}\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_konklav"))
            .args(args)
            .env("KONKLAV_CONFIG_DIR", dir.path())
            .env_remove("KONKLAV_PROFILE")
            .env_remove("KONKLAV_OUTPUT")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let listed: serde_json::Value =
        serde_json::from_slice(&run(&["profiles", "list", "--json"]).stdout).unwrap();
    assert_eq!(listed[0]["name"], "dev");
    assert_eq!(listed[0]["default"], true);
    assert_eq!(listed[1]["signed_in"], false);
    assert!(run(&["profiles", "use", "prod"]).status.success());
    let shown: serde_json::Value =
        serde_json::from_slice(&run(&["profiles", "show", "--json"]).stdout).unwrap();
    assert_eq!(shown["name"], "prod");
    assert_eq!(shown["url"], "https://id.example");
    assert_eq!(run(&["profiles", "use", "nope"]).status.code(), Some(2));
    let deleted = run(&["profiles", "delete", "dev", "--yes", "--json"]);
    assert!(deleted.status.success(), "{}", stderr(&deleted));
    let listed: serde_json::Value =
        serde_json::from_slice(&run(&["profiles", "list", "--json"]).stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
}
