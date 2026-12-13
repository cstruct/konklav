//! The metadata panel of every object that carries metadata.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use serde_json::Value;

use super::common::{JsonField, Problem, Saved, invalid_input, merge_patch, parse_json, pretty};
use super::console::use_console;
use crate::api::endpoints::{self, Owner};

/// Shows `owner`'s metadata as JSON to edit. Saving sends only what
/// changed, as a merge patch, and only if no one else changed the metadata
/// since: Konklav refuses the patch when `etag` is stale.
#[component]
pub fn MetadataPanel(owner: Owner, metadata: Value, etag: String) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let text = RwSignal::new(pretty(&metadata));
    let current = StoredValue::new((metadata, etag));
    let owner = StoredValue::new(owner);
    let save = move |event: SubmitEvent| {
        event.prevent_default();
        let edited = match parse_json(&text.get_untracked(), "metadata") {
            Ok(edited) if edited.is_object() => edited,
            Ok(_) => return error.set(Some(invalid_input("Metadata must be a JSON object"))),
            Err(failure) => return error.set(Some(failure)),
        };
        let (was, etag) = current.get_value();
        let patch = merge_patch(&was, &edited);
        if patch.as_object().is_some_and(serde_json::Map::is_empty) {
            error.set(None);
            return saved.set(true);
        }
        let request = endpoints::patch_metadata(&owner.get_value(), patch, &etag);
        console.save(request, error, saved, move |written: Value| {
            // The answer is the whole object, with its new tag.
            let metadata = written.get("metadata").cloned().unwrap_or(edited);
            let etag = written["metadata_etag"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            text.set(pretty(&metadata));
            current.set_value((metadata, etag));
        });
    };
    view! {
        <h3>"Metadata"</h3>
        <form class="card" on:submit=save>
            <p class="muted">
                "An object Konklav keeps for relying systems and never reads. Saving sends only "
                "what changed, and fails if someone else changed it since this page loaded: "
                "reload to see theirs."
            </p>
            <JsonField label="Metadata" value=text rows=4/>
            <Problem error/>
            <div class="row">
                <button type="submit">"Save metadata"</button>
                <Saved saved/>
            </div>
        </form>
    }
}
