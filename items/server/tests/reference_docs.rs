//! Keeps the user-facing reference in `docs/reference/` in step with the
//! code: every configuration setting, route, error code, event kind and
//! metric the code has must be documented there, and every route documented must
//! exist. The checks read the source as text, so they need no running
//! server.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: impl AsRef<Path>) -> String {
    let path = repo().join(path);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

/// The part of a Rust file before its tests.
fn without_tests(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap_or(source)
}

/// Whether `word` appears in `text` with no identifier character on either
/// side.
fn mentions(text: &str, word: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// The string literal starting at or after `from` in `text`.
fn next_literal(text: &str, from: usize) -> Option<&str> {
    let start = from + text[from..].find('"')? + 1;
    let end = start + text[start..].find('"')?;
    Some(&text[start..end])
}

/// The text inside the parentheses that open at `open`.
fn parenthesized(text: &str, open: usize) -> &str {
    let mut depth = 0;
    for (i, c) in text[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    &text[open + 1..]
}

fn fail_on(problems: &[String], what: &str) {
    assert!(
        problems.is_empty(),
        "{what} is out of step with the code:\n  {}",
        problems.join("\n  ")
    );
}

#[test]
fn every_configuration_setting_is_documented() {
    let source = read("items/server/src/config.rs");
    let doc = read("docs/reference/configuration.md");
    let mut fields = BTreeSet::new();
    for (at, _) in source.match_indices("config_tree! {") {
        let block = &source[at..];
        let block = &block[..block.find("\n}\n").unwrap_or(block.len())];
        for line in block.lines() {
            let line = line.trim_start();
            if let Some(rest) = line.strip_prefix("pub ")
                && let Some((name, _)) = rest.split_once(':')
                && !name.contains(' ')
            {
                fields.insert(name.to_owned());
            }
        }
    }
    assert!(fields.len() > 50, "found only {} settings", fields.len());
    let problems: Vec<_> = fields
        .into_iter()
        .filter(|field| !mentions(&doc, field))
        .map(|field| format!("`{field}` is not in docs/reference/configuration.md"))
        .collect();
    fail_on(&problems, "The configuration reference");
}

/// Every method and path the server routes, with the control plane's and
/// the relying surface's taken from their API documents, which are built
/// from the same routers.
fn routes() -> BTreeSet<(String, String)> {
    // Modules whose routes sit at the root; the rest are nested under /v1.
    const ROOT: [&str; 2] = ["surface.rs", "login_page.rs"];
    let mut routes = BTreeSet::new();
    let dir = repo().join("items/server/src");
    for entry in fs::read_dir(&dir).expect("reading the server's source") {
        let path = entry.expect("reading the server's source").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let full = fs::read_to_string(&path).unwrap();
        let source = without_tests(&full);
        for (at, _) in source.match_indices(".route(") {
            let Some(route) = next_literal(source, at) else {
                continue;
            };
            let path = if ROOT.contains(&name.as_str()) {
                route.to_owned()
            } else {
                format!("/v1{route}")
            };
            let handlers = parenthesized(source, at + ".route".len());
            for verb in ["get", "post", "put", "patch", "delete"] {
                let called = handlers.match_indices(&format!("{verb}(")).any(|(i, _)| {
                    !handlers[..i]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
                });
                if called {
                    routes.insert((verb.to_uppercase(), path.clone()));
                }
            }
        }
    }
    for document in ["control-plane.json", "relying.json"] {
        let api: serde_json::Value =
            serde_json::from_str(&read(format!("items/server/openapi/{document}"))).unwrap();
        for (path, operations) in api["paths"].as_object().unwrap() {
            for verb in operations.as_object().unwrap().keys() {
                if ["get", "post", "put", "patch", "delete"].contains(&verb.as_str()) {
                    routes.insert((verb.to_uppercase(), path.clone()));
                }
            }
        }
    }
    routes
}

#[test]
fn every_route_is_documented_and_every_documented_route_exists() {
    let doc = read("docs/reference/http-endpoints.md");
    let documented: BTreeSet<(String, String)> = doc
        .lines()
        .filter_map(|line| {
            let mut cells = line.strip_prefix("| `")?.splitn(3, "` | `");
            let verb = cells.next()?;
            let path = cells.next()?.split('`').next()?;
            ["GET", "POST", "PUT", "PATCH", "DELETE"]
                .contains(&verb)
                .then(|| (verb.to_owned(), path.to_owned()))
        })
        .collect();
    let routed = routes();
    assert!(routed.len() > 100, "found only {} routes", routed.len());
    let mut problems: Vec<_> = routed
        .difference(&documented)
        .map(|(verb, path)| format!("{verb} {path} is served but not documented"))
        .collect();
    problems.extend(
        documented
            .difference(&routed)
            .map(|(verb, path)| format!("{verb} {path} is documented but not served")),
    );
    fail_on(&problems, "docs/reference/http-endpoints.md");
}

#[test]
fn every_error_code_is_documented() {
    let source = read("items/api/src/error.rs");
    let doc = read("docs/reference/errors.md");
    let start = source.find("pub enum ErrorCode {").unwrap();
    let body = &source[start..start + source[start..].find('}').unwrap()];
    let codes: Vec<String> = body
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_suffix(','))
        .filter(|variant| variant.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(|variant| {
            let mut code = String::new();
            for (i, c) in variant.chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    code.push('_');
                }
                code.push(c.to_ascii_uppercase());
            }
            code
        })
        .collect();
    assert!(codes.len() > 10, "found only {} codes", codes.len());
    let problems: Vec<_> = codes
        .iter()
        .filter(|code| !doc.contains(&format!("`{code}`")))
        .map(|code| format!("`{code}` is not in docs/reference/errors.md"))
        .collect();
    fail_on(&problems, "The errors reference");
}

/// The event kinds the code emits: from SQL triggers and from Rust.
fn emitted_kinds() -> BTreeSet<String> {
    let mut kinds = BTreeSet::new();
    let migrations = repo().join("items/store/migrations");
    for entry in fs::read_dir(&migrations).unwrap() {
        let up = entry.unwrap().path().join("up.sql");
        let Ok(sql) = fs::read_to_string(up) else {
            continue;
        };
        for (at, _) in sql.match_indices("konklav_emit('") {
            let rest = &sql[at + "konklav_emit('".len()..];
            kinds.insert(rest[..rest.find('\'').unwrap()].to_owned());
        }
    }
    for item in fs::read_dir(repo().join("items")).unwrap() {
        let src = item.unwrap().path().join("src");
        let Ok(files) = fs::read_dir(&src) else {
            continue;
        };
        for file in files {
            let path = file.unwrap().path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let full = fs::read_to_string(&path).unwrap();
            let source = without_tests(&full);
            for (at, _) in source.match_indices("events::append(") {
                let arguments = parenthesized(source, at + "events::append".len());
                let kind = arguments.split(',').nth(1).unwrap_or_default().trim();
                let kind = match kind.strip_prefix('"') {
                    Some(literal) => literal.trim_end_matches('"').to_owned(),
                    // A constant of the same file, as in `const EVENT: &str = "...";`.
                    None => {
                        let constant = format!("const {kind}: &str = ");
                        let defined = source
                            .find(&constant)
                            .unwrap_or_else(|| panic!("{}: no {constant}", path.display()));
                        next_literal(source, defined).unwrap().to_owned()
                    }
                };
                kinds.insert(kind);
            }
        }
    }
    kinds
}

#[test]
fn every_event_kind_is_in_the_spec_and_the_reference() {
    let spec = read("docs/spec/change-feed.md");
    let rule = &spec[spec.find("r[feed.kinds]").unwrap()..];
    let rule = &rule[..rule.find("\n\n").unwrap()];
    let required: BTreeSet<String> = rule
        .lines()
        .filter_map(|line| line.strip_prefix("- `")?.strip_suffix('`'))
        .map(str::to_owned)
        .collect();
    let emitted = emitted_kinds();
    let doc = read("docs/reference/events.md");
    let mut problems: Vec<_> = emitted
        .difference(&required)
        .map(|kind| format!("`{kind}` is emitted but not in r[feed.kinds]"))
        .collect();
    problems.extend(
        required
            .union(&emitted)
            .filter(|kind| !doc.contains(&format!("### `{kind}`")))
            .map(|kind| format!("`{kind}` has no section in docs/reference/events.md")),
    );
    fail_on(&problems, "The change-feed kinds");
}

/// The modules whose routers `Surface::Subject` merges, read from
/// `surface.rs`.
fn subject_modules() -> Vec<String> {
    let surface = read("items/server/src/surface.rs");
    let arm = &surface[surface
        .find("Self::Subject => subject_api::routes")
        .unwrap()..];
    let arm = &arm[..arm.find("Self::Relying").unwrap()];
    arm.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .filter_map(|token| token.split_once("::"))
        .filter(|(_, function)| function.ends_with("routes"))
        .map(|(module, _)| module.to_owned())
        .collect()
}

#[test]
fn the_subject_document_names_the_served_subject_routes() {
    let mut served = BTreeSet::new();
    let modules = subject_modules();
    assert!(modules.len() > 5, "found only {modules:?}");
    for module in &modules {
        let full = read(format!("items/server/src/{module}.rs"));
        let source = without_tests(&full);
        for (at, _) in source.match_indices(".route(") {
            let Some(route) = next_literal(source, at) else {
                continue;
            };
            let handlers = parenthesized(source, at + ".route".len());
            for verb in ["get", "post", "put", "patch", "delete"] {
                let called = handlers.match_indices(&format!("{verb}(")).any(|(i, _)| {
                    !handlers[..i]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
                });
                if called {
                    served.insert((verb.to_uppercase(), format!("/v1{route}")));
                }
            }
        }
    }
    let api: serde_json::Value =
        serde_json::from_str(&read("items/server/openapi/subject.json")).unwrap();
    let mut documented = BTreeSet::new();
    for (path, operations) in api["paths"].as_object().unwrap() {
        for verb in operations.as_object().unwrap().keys() {
            if ["get", "post", "put", "patch", "delete"].contains(&verb.as_str()) {
                documented.insert((verb.to_uppercase(), path.clone()));
            }
        }
    }
    let mut problems: Vec<_> = served
        .difference(&documented)
        .map(|(verb, path)| format!("{verb} {path} is served but not in subject.json"))
        .collect();
    problems.extend(
        documented
            .difference(&served)
            .map(|(verb, path)| format!("{verb} {path} is in subject.json but not served")),
    );
    fail_on(&problems, "items/server/openapi/subject.json");
}

#[test]
fn every_metric_is_documented() {
    let source = read("items/server/src/telemetry/metrics.rs");
    let doc = read("docs/reference/metrics.md");
    let source = without_tests(&source);
    let mut metrics = BTreeSet::new();
    for kind in ["_histogram(", "_counter(", "_gauge("] {
        for (at, _) in source.match_indices(kind) {
            if let Some(name) = next_literal(source, at) {
                metrics.insert(name.to_owned());
            }
        }
    }
    assert!(metrics.len() > 8, "found only {metrics:?}");
    let missing: Vec<_> = metrics
        .iter()
        .filter(|name| !doc.contains(&format!("| `{name}` |")))
        .collect();
    assert!(
        missing.is_empty(),
        "not in docs/reference/metrics.md: {missing:?}"
    );
}
