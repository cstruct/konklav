//! Checks responses against the committed API documents of the three
//! surfaces.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};

use axum::http::{Method, StatusCode};
use jsonschema::{Draft, Validator};
use serde_json::Value;

/// The committed API documents. No method and path is in both, so a
/// request's operation is found in whichever has it.
static DOCUMENTS: LazyLock<[Value; 3]> = LazyLock::new(|| {
    [
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/openapi/control-plane.json"
        )),
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi/relying.json")),
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi/subject.json")),
    ]
    .map(|text| serde_json::from_str(text).expect("the API document is JSON"))
});

/// One validator per response schema, by document and JSON pointer into it.
static VALIDATORS: LazyLock<Mutex<HashMap<(usize, String), &'static Validator>>> =
    LazyLock::new(Default::default);

/// [`check`] for each result of a committed batch, against the operation
/// that produced it.
pub fn check_batch(sent: Option<&Value>, answer: &Value) {
    let operations = sent
        .and_then(|sent| sent["operations"].as_array())
        .expect("a batch sends operations");
    let results = answer["results"]
        .as_array()
        .expect("a batch answers results");
    assert_eq!(operations.len(), results.len(), "one result per operation");
    for (operation, result) in operations.iter().zip(results) {
        let method: Method = operation["method"].as_str().unwrap().parse().unwrap();
        let uri = format!("/v1{}", operation["path"].as_str().unwrap());
        let status =
            StatusCode::from_u16(u16::try_from(result["status"].as_u64().unwrap()).unwrap())
                .unwrap();
        check(&method, &uri, status, &result["body"]);
    }
}

/// Panics unless `body` matches what the API documents say the operation
/// answering `method` and `uri` returns with `status`. Requests that match
/// no documented operation pass, and so do bodies that aren't JSON, such as
/// the change feed's stream.
// r[impl item.api.responses]
pub fn check(method: &Method, uri: &str, status: StatusCode, body: &Value) {
    let path = uri.split('?').next().unwrap_or(uri);
    let Some((document, template)) = operation(method, path) else {
        return;
    };
    let method = method.as_str().to_ascii_lowercase();
    let responses = &DOCUMENTS[document]["paths"][template][&method]["responses"];
    let key = if responses.get(status.as_str()).is_some() {
        status.as_str()
    } else if responses.get("default").is_some() && !status.is_success() {
        "default"
    } else {
        panic!("{method} {template} answered {status}, which the API document doesn't list");
    };
    let pointer = format!(
        "/paths/{}/{method}/responses/{key}/content/application~1json/schema",
        escape(template)
    );
    let content = format!(
        "/paths/{}/{method}/responses/{key}/content",
        escape(template)
    );
    let other_content = DOCUMENTS[document]
        .pointer(&content)
        .and_then(Value::as_object)
        .is_some_and(|types| !types.contains_key("application/json"));
    if other_content {
        return;
    }
    if DOCUMENTS[document].pointer(&pointer).is_none() {
        assert!(
            body.is_null(),
            "{method} {template} answered {status} with a body the API document doesn't list: {body}"
        );
        return;
    }
    let validator = validator(document, &pointer);
    let errors: Vec<String> = validator
        .iter_errors(body)
        .map(|error| format!("{} at {}", error, error.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "{method} {template} answered {status} with a body that doesn't match the API document:\n{}\n{body:#}",
        errors.join("\n")
    );
}

/// The document and path template for `path`, preferring literal segments,
/// so `/v1/sessions/revoke` matches itself rather than `/v1/sessions/{id}`.
fn operation(method: &Method, path: &str) -> Option<(usize, &'static str)> {
    let method = method.as_str().to_ascii_lowercase();
    let segments: Vec<&str> = path.split('/').collect();
    DOCUMENTS
        .iter()
        .enumerate()
        .flat_map(|(document, value)| {
            value["paths"]
                .as_object()
                .into_iter()
                .flatten()
                .map(move |(template, item)| (document, template, item))
        })
        .filter(|(_, _, item)| item.get(&method).is_some())
        .map(|(document, template, _)| (document, template.as_str()))
        .filter(|(_, template)| {
            let parts: Vec<&str> = template.split('/').collect();
            parts.len() == segments.len()
                && parts
                    .iter()
                    .zip(&segments)
                    .all(|(part, segment)| part.starts_with('{') || part == segment)
        })
        .min_by_key(|(_, template)| template.matches('{').count())
}

fn validator(document: usize, pointer: &str) -> &'static Validator {
    let mut validators = VALIDATORS.lock().unwrap_or_else(PoisonError::into_inner);
    validators
        .entry((document, pointer.to_owned()))
        .or_insert_with(|| {
            // The whole document is the root, so its `#/components/...`
            // references resolve; the `$ref` picks out one response schema.
            let mut root = DOCUMENTS[document].clone();
            // A URI fragment can't hold the template's braces as they are.
            let fragment = pointer.replace('{', "%7B").replace('}', "%7D");
            root["$ref"] = Value::String(format!("#{fragment}"));
            let validator = jsonschema::options()
                .with_draft(Draft::Draft202012)
                .should_validate_formats(true)
                .build(&root)
                .unwrap_or_else(|error| panic!("{pointer} isn't a valid schema: {error}"));
            Box::leak(Box::new(validator))
        })
}

/// Escapes a path template as a JSON pointer segment.
fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}
