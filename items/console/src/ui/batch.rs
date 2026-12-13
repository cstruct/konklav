//! Batches: control-plane operations applied in order, all or nothing.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::Value;
use wasm_bindgen::JsCast;

use super::common::{Ask, JsonField, Problem, Saved, invalid_input, parse_json, pretty};
use super::console::use_console;
use crate::api::endpoints;
use crate::api::types::BatchResults;

const BATCH_EXAMPLE: &str = r#"{
  "operations": [
    {"method": "PUT", "path": "/tenants/0193a2f1-0000-7fff-bfff-000000000001", "body": {"parent": "root", "key": "acme"}},
    {"method": "POST", "path": "/invites", "body": {"tenant": "acme", "email": "ada@example.com"}}
  ]
}"#;

/// One operation as the preview lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    method: String,
    path: String,
    with_body: bool,
}

/// The operations of a batch document, or what is wrong with it.
fn steps(document: &Value) -> Result<Vec<Step>, String> {
    let operations = document
        .get("operations")
        .and_then(Value::as_array)
        .ok_or("A batch is an object with an \"operations\" array.")?;
    operations
        .iter()
        .enumerate()
        .map(|(index, operation)| {
            let field = |name: &str| {
                operation
                    .get(name)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            };
            match (field("method"), field("path")) {
                (Some(method), Some(path)) => Ok(Step {
                    method,
                    path,
                    with_body: operation.get("body").is_some_and(|body| !body.is_null()),
                }),
                _ => Err(format!(
                    "Operation {} needs a method and a path.",
                    index + 1
                )),
            }
        })
        .collect()
}

#[component]
pub fn Batch() -> impl IntoView {
    let console = use_console();
    let text = RwSignal::new(BATCH_EXAMPLE.to_owned());
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let results = RwSignal::new(None::<BatchResults>);
    let preview = move || {
        let document = serde_json::from_str::<Value>(&text.get()).map_err(|e| e.to_string())?;
        steps(&document)
    };
    let upload = move |event: leptos::ev::Event| {
        let Some(file) = event
            .target()
            .and_then(|target| target.dyn_into::<web_sys::HtmlInputElement>().ok())
            .and_then(|input| input.files())
            .and_then(|files| files.get(0))
        else {
            return;
        };
        spawn_local(async move {
            match wasm_bindgen_futures::JsFuture::from(file.text()).await {
                Ok(read) => text.set(read.as_string().unwrap_or_default()),
                Err(_) => error.set(Some(invalid_input("The browser couldn't read that file."))),
            }
        });
    };
    let apply = move |event: SubmitEvent| {
        event.prevent_default();
        let document = match parse_json(&text.get_untracked(), "batch") {
            Ok(document) => document,
            Err(failure) => return error.set(Some(failure)),
        };
        let count = match steps(&document) {
            Ok(steps) => steps.len(),
            Err(problem) => return error.set(Some(invalid_input(problem))),
        };
        Ask::new(
            format!("Apply {count} operations?"),
            "They are applied in order, all or nothing: if one fails, none of them is.",
            "Apply batch",
        )
        .then(move |_| {
            results.set(None);
            console.save(
                endpoints::batch(document),
                error,
                saved,
                move |answer: BatchResults| {
                    results.set(Some(answer));
                },
            );
        });
    };
    view! {
        <h1>"Batch"</h1>
        <p class="muted">
            "Operations as each would be sent alone, paths under " <code>"/v1"</code>
            ", applied in order, all or nothing; each needs its own capability. An "
            <code>"idempotency_key"</code> " makes repeating the batch safe."
        </p>
        <form class="card" on:submit=apply>
            <label class="field">
                <span>"Load from a file"</span>
                <input type="file" accept="application/json,.json" on:change=upload/>
            </label>
            <JsonField label="Batch document" value=text rows=14/>
            <h2>"Preview"</h2>
            {move || match preview() {
                Err(problem) => view! { <p class="notice error">{problem}</p> }.into_any(),
                Ok(steps) if steps.is_empty() => view! { <p class="muted">"No operations."</p> }.into_any(),
                Ok(steps) => view! {
                    <table>
                        <thead><tr><th>"#"</th><th>"Method"</th><th>"Path"</th><th>"Body"</th></tr></thead>
                        <tbody>
                            {steps.into_iter().enumerate().map(|(index, step)| view! {
                                <tr>
                                    <td>{index + 1}</td>
                                    <td>{step.method}</td>
                                    <td><code>{step.path}</code></td>
                                    <td>{if step.with_body { "yes" } else { "no" }}</td>
                                </tr>
                            }).collect_view()}
                        </tbody>
                    </table>
                }
                .into_any(),
            }}
            <Problem error/>
            <div class="row">
                <button type="submit" disabled=move || preview().is_err()>"Apply…"</button>
                <Saved saved/>
            </div>
        </form>
        {move || results.get().map(|answer| view! { <Results answer/> })}
    }
}

/// What each operation of an applied batch answered.
#[component]
fn Results(answer: BatchResults) -> impl IntoView {
    view! {
        <h2>"Results"</h2>
        <table>
            <thead><tr><th>"#"</th><th>"Status"</th><th>"Answer"</th></tr></thead>
            <tbody>
                {answer.results.into_iter().enumerate().map(|(index, result)| view! {
                    <tr>
                        <td>{index + 1}</td>
                        <td>{result.status}</td>
                        <td><pre class="result">{pretty(&result.body)}</pre></td>
                    </tr>
                }).collect_view()}
            </tbody>
        </table>
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_example_previews() {
        let document: Value = serde_json::from_str(BATCH_EXAMPLE).unwrap();
        let steps = steps(&document).unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[1].method, "POST");
        assert!(steps[1].with_body);
    }

    #[test]
    fn malformed_batches_say_what_is_missing() {
        assert!(steps(&json!({})).is_err());
        assert_eq!(
            steps(&json!({"operations": [{"method": "GET"}]})).unwrap_err(),
            "Operation 1 needs a method and a path."
        );
    }
}
