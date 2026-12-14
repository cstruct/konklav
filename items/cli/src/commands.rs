//! The typed control-plane commands, one submodule per family, and what
//! they share: confirmations, paging, argument parsing and output.
//!
//! Each prints a table or a short summary, or with `--json` the value
//! Konklav answered with.

use std::io::{IsTerminal as _, Write as _};

use clap::Args;
use konklav_cli::control::with_query;
use konklav_cli::{Error, Result, Session};
use reqwest::Method;
use serde::Serialize;
use serde_json::Value;

mod authz;
mod batch;
mod clients;
mod metadata;
mod profiles;
mod sessions;
mod subjects;
mod tenants;

pub use authz::{
    Assignments, Catalog, Entitlements, Explain, Roles, Templates, assignments, catalog,
    entitlements, explain, roles, templates,
};
pub use batch::{Batches, batch};
pub use clients::{Clients, SigningKeys, clients, signing_keys};
pub use metadata::{Metadata, metadata};
pub use profiles::{Profiles, profiles};
pub use sessions::{
    AccessRequests, Audit, Invites, Sessions, access_requests, audit, invites, sessions,
};
pub use subjects::{Credentials, Subjects, credentials, subjects};
pub use tenants::{Memberships, Tenants, memberships, tenants};

/// The options every command shares.
#[derive(Clone, Copy, Debug)]
pub struct Opts {
    /// Print results as JSON.
    pub json: bool,
    /// Answer yes to every confirmation.
    pub yes: bool,
    /// Whether standard input is a terminal that can answer one.
    pub terminal: bool,
}

impl Opts {
    pub fn new(json: bool, yes: bool) -> Self {
        Self {
            json,
            yes,
            terminal: std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        }
    }

    /// Whether a confirmation can be answered at all: with `--yes`, or at
    /// a terminal. Checked before a destructive command does anything, so
    /// that a script without `--yes` fails at once instead of hanging.
    // r[impl item.cli.confirm]
    pub fn can_confirm(self) -> Result<()> {
        if self.yes || self.terminal {
            Ok(())
        } else {
            Err(Error::usage(
                "this command changes or removes something and asks first; without a \
                 terminal, pass --yes to confirm",
            ))
        }
    }

    /// Asks `question` at the terminal unless `--yes` was given; anything
    /// but yes declines.
    pub fn confirm(self, question: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        self.can_confirm()?;
        let answer = read_line(&format!("{question} [y/N] "), false).unwrap_or_default();
        if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            Ok(())
        } else {
            Err(Error::Declined(question.trim_end_matches('?').to_owned()))
        }
    }

    /// Asks for `expected` to be typed back, for what can't be undone,
    /// unless `--yes` was given.
    pub fn confirm_typed(self, question: &str, expected: &str) -> Result<()> {
        if self.yes {
            return Ok(());
        }
        self.can_confirm()?;
        eprintln!("{question}");
        let answer = read_line(&format!("Type {expected} to confirm: "), false).unwrap_or_default();
        if answer.trim() == expected {
            Ok(())
        } else {
            Err(Error::Declined(question.trim_end_matches('?').to_owned()))
        }
    }
}

/// Says on standard error that `old` is deprecated in favour of `new`.
// r[impl item.cli.deprecated-forms]
fn deprecated(old: &str, new: &str) {
    eprintln!("konklav: {old} is deprecated and will be removed; use {new}");
}

/// The paging flags of every list that pages.
#[derive(Args)]
pub struct Page {
    /// Continue after this id: the `next` of the previous page.
    #[arg(long, value_name = "ID")]
    after: Option<String>,
    /// Deprecated: use --after.
    #[arg(long, hide = true, value_name = "ID", conflicts_with = "after")]
    before: Option<String>,
    /// At most this many; with --all, this many per request.
    #[arg(long, value_name = "N")]
    limit: Option<i64>,
    /// Follow every page to the end. With --json, print one array.
    #[arg(long, conflicts_with_all = ["after", "before"])]
    all: bool,
    /// Print each row as one line of JSON instead of a table.
    #[arg(long)]
    jsonl: bool,
}

impl Page {
    /// The id to continue after, from `--after` (or the old `--before`).
    fn after<T: std::str::FromStr>(&self) -> Result<Option<T>> {
        if self.before.is_some() {
            deprecated("--before", "--after");
        }
        let given = self.after.as_deref().or(self.before.as_deref());
        parse(given, "--after")
    }
}

/// Prints a paged list: one page, or with `--all` every row. `rows` names
/// the page's field holding them.
async fn list(
    session: &mut Session,
    opts: Opts,
    page: &Page,
    path: &str,
    query: &impl Serialize,
    rows: &str,
    columns: &[(&str, &str)],
) -> Result<()> {
    if page.all {
        let all = session.all_pages(path, query, rows).await?;
        if page.jsonl {
            print_jsonl(&all);
        } else {
            show(opts.json, &all, |v| {
                table(v.as_array().map_or(&[][..], Vec::as_slice), columns)
            })?;
        }
        return Ok(());
    }
    let found: Value = session
        .call(Method::GET, &with_query(path, query)?, None::<&()>)
        .await?;
    if page.jsonl {
        print_jsonl(found[rows].as_array().map_or(&[][..], Vec::as_slice));
    } else {
        show(opts.json, &found, |v| paged(v, rows, columns))?;
    }
    Ok(())
}

fn print_jsonl(rows: &[Value]) {
    for row in rows {
        println!("{row}");
    }
}

fn json_value(text: &str) -> std::result::Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))
}

fn json_object(text: &str) -> std::result::Result<Value, String> {
    json_value(text).and_then(|value| {
        if value.is_object() {
            Ok(value)
        } else {
            Err("not a JSON object".into())
        }
    })
}

/// A JSON object from inline text, `@file` or `@-`; `{}` when not given.
fn object(data: Option<&str>, what: &str) -> Result<Value> {
    let value = data.map_or_else(|| Ok(serde_json::json!({})), read_json)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(Error::usage(format!("{what} must be a JSON object")))
    }
}

fn parse<T: std::str::FromStr>(value: Option<&str>, what: &str) -> Result<Option<T>> {
    value
        .map(|value| {
            value
                .parse()
                .map_err(|_| Error::usage(format!("{what} isn't an id: {value:?}")))
        })
        .transpose()
}

/// An RFC 3339 time from a flag.
fn time(value: Option<&str>, what: &str) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
    value
        .map(|value| {
            value.parse().map_err(|_| {
                Error::usage(format!(
                    "{what} isn't an RFC 3339 time, such as 2026-12-01T00:00:00Z: {value:?}"
                ))
            })
        })
        .transpose()
}

/// A duration such as `90m`, `48h`, `7d` or `2w`.
fn duration(text: &str) -> std::result::Result<chrono::Duration, String> {
    let unit_at = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("give a unit, such as {text}h or {text}d"))?;
    let (number, unit) = text.split_at(unit_at);
    let number: i64 = number
        .parse()
        .map_err(|_| format!("not a duration such as 48h or 7d: {text:?}"))?;
    match unit {
        "s" => Ok(chrono::Duration::seconds(number)),
        "m" => Ok(chrono::Duration::minutes(number)),
        "h" => Ok(chrono::Duration::hours(number)),
        "d" => Ok(chrono::Duration::days(number)),
        "w" => Ok(chrono::Duration::weeks(number)),
        _ => Err(format!(
            "unknown unit {unit:?} in {text:?}; use s, m, h, d or w"
        )),
    }
}

/// Reads a JSON value from inline text, `@file` or `@-`.
pub fn read_json(data: &str) -> Result<Value> {
    let text = match data.strip_prefix('@') {
        Some("-") => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .map_err(|e| Error::local(e.to_string()))?;
            text
        }
        Some(path) => {
            std::fs::read_to_string(path).map_err(|e| Error::usage(format!("{path}: {e}")))?
        }
        None => data.to_owned(),
    };
    serde_json::from_str(&text).map_err(|e| Error::usage(format!("not JSON: {e}")))
}

fn from_json<T: serde::de::DeserializeOwned>(value: Value, what: &str) -> Result<T> {
    serde_json::from_value(value).map_err(|e| Error::usage(format!("not a valid {what}: {e}")))
}

/// Asks for one line on the terminal, without echo for secrets. Without a
/// terminal, it reads the first line of standard input.
pub fn read_line(prompt: &str, secret: bool) -> Result<String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return first_line(&mut stdin.lock());
    }
    if secret {
        return rpassword::prompt_password(prompt).map_err(|e| Error::local(e.to_string()));
    }
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    first_line(&mut stdin.lock())
}

/// The first line of `input`, which must not be empty.
pub fn first_line(input: &mut impl std::io::BufRead) -> Result<String> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| Error::local(e.to_string()))?;
    let line = line.trim_end_matches(['\r', '\n']).to_owned();
    if line.is_empty() {
        return Err(Error::usage("nothing was entered"));
    }
    Ok(line)
}

/// Prints the result: JSON, or the human rendering.
fn show<T: Serialize>(json: bool, value: &T, human: impl FnOnce(&Value) -> String) -> Result<()> {
    let value = serde_json::to_value(value).map_err(|e| Error::local(e.to_string()))?;
    if json {
        println!("{value:#}");
    } else {
        println!("{}", human(&value));
    }
    Ok(())
}

/// The value at `path`, with `.` between the names of nested fields.
fn lookup<'a>(value: &'a Value, path: &str) -> &'a Value {
    path.split('.').fold(value, |value, name| &value[name])
}

/// A text cell for a JSON value.
fn cell(value: &Value) -> String {
    match value {
        Value::Null => "-".into(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items.iter().map(cell).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    }
}

/// `rows` as a table of `columns`, each a header and a field (`a.b` for a
/// nested one).
fn table(rows: &[Value], columns: &[(&str, &str)]) -> String {
    if rows.is_empty() {
        return "(none)".into();
    }
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .map(|(_, field)| cell(lookup(row, field)))
                .collect()
        })
        .collect();
    let widths: Vec<usize> = columns
        .iter()
        .enumerate()
        .map(|(i, (header, _))| {
            cells
                .iter()
                .map(|row| row[i].chars().count())
                .chain([header.len()])
                .max()
                .unwrap_or_default()
        })
        .collect();
    let line = |row: Vec<String>| {
        row.iter()
            .zip(&widths)
            .map(|(text, width)| format!("{text:width$}"))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_owned()
    };
    std::iter::once(line(columns.iter().map(|(h, _)| (*h).to_owned()).collect()))
        .chain(cells.into_iter().map(line))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A table of a JSON array.
fn rows(value: &Value, columns: &[(&str, &str)]) -> String {
    table(value.as_array().map_or(&[][..], Vec::as_slice), columns)
}

/// A page's rows, with a hint for the next page.
fn paged(value: &Value, rows: &str, columns: &[(&str, &str)]) -> String {
    let empty = Vec::new();
    let text = table(value[rows].as_array().unwrap_or(&empty), columns);
    match value["next"].as_str() {
        Some(next) => format!("{text}\n\nMore: --after {next}, or --all"),
        None => text,
    }
}

/// `field: value` lines.
fn fields(value: &Value, names: &[&str]) -> String {
    let width = names.iter().map(|n| n.len()).max().unwrap_or_default() + 1;
    names
        .iter()
        .map(|name| {
            format!(
                "{:width$} {}",
                format!("{name}:"),
                cell(lookup(value, name))
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// "1 session" or "2 sessions".
fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tables_align_their_columns() {
        let rows = vec![
            json!({"id": "a", "state": "active", "definition": {"kind": "public"}}),
            json!({"id": "bbbb", "state": null, "definition": {"kind": "confidential"}}),
        ];
        assert_eq!(
            table(&rows, &[("ID", "id"), ("STATE", "state")]),
            "ID    STATE\na     active\nbbbb  -"
        );
        assert_eq!(
            table(&rows, &[("ID", "id"), ("KIND", "definition.kind")]),
            "ID    KIND\na     public\nbbbb  confidential"
        );
        assert_eq!(table(&[], &[("ID", "id")]), "(none)");
    }

    #[test]
    fn durations_need_a_unit() {
        assert_eq!(duration("48h"), Ok(chrono::Duration::hours(48)));
        assert_eq!(duration("7d"), Ok(chrono::Duration::days(7)));
        assert_eq!(duration("90m"), Ok(chrono::Duration::minutes(90)));
        assert!(duration("48").is_err());
        assert!(duration("3y").is_err());
        assert!(duration("h").is_err());
    }

    // r[verify item.cli.confirm]
    #[test]
    fn without_a_terminal_only_yes_confirms() {
        let script = Opts {
            json: false,
            yes: false,
            terminal: false,
        };
        assert!(matches!(script.confirm("Delete it?"), Err(Error::Usage(_))));
        assert!(matches!(
            script.confirm_typed("Erase it?", "x"),
            Err(Error::Usage(_))
        ));
        let yes = Opts {
            yes: true,
            ..script
        };
        yes.confirm("Delete it?").unwrap();
        yes.confirm_typed("Erase it?", "x").unwrap();
    }
}
