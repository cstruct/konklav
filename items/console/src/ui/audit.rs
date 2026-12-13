//! The audit log: who changed what on the control plane, and when.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use super::common::{
    Field, Gated, Id, Time, loaded, mirror_url, query_param, utc_field, utc_input, with_query,
};
use super::console::use_console;
use crate::api::endpoints::{self, AuditFilter};
use crate::api::types::{AuditPage, AuditRecord};
use crate::grants::Capability;

#[component]
pub fn Audit() -> impl IntoView {
    view! {
        <h1>"Audit log"</h1>
        <Gated capability=Capability::Audit>
            <p class="muted">
                "Every control-plane change that succeeded, newest first: who made it, through which session, "
                "and the ids it touched. Records never hold what was sent, so no secrets."
            </p>
            <AuditSearch/>
        </Gated>
    }
}

/// The filters as they stand in the form; times as `datetime-local` shows
/// them, in UTC.
#[derive(Clone, Copy)]
struct Form {
    actor: RwSignal<String>,
    target: RwSignal<String>,
    operation: RwSignal<String>,
    since: RwSignal<String>,
    until: RwSignal<String>,
}

impl Form {
    fn from_url() -> Self {
        Self {
            actor: RwSignal::new(query_param("actor")),
            target: RwSignal::new(query_param("target")),
            operation: RwSignal::new(query_param("operation")),
            since: RwSignal::new(utc_field(&query_param("since"))),
            until: RwSignal::new(utc_field(&query_param("until"))),
        }
    }

    fn filter(self) -> AuditFilter {
        AuditFilter {
            actor: self.actor.get_untracked().trim().to_owned(),
            target: self.target.get_untracked().trim().to_owned(),
            operation: self.operation.get_untracked().trim().to_owned(),
            since: utc_input(&self.since.get_untracked()),
            until: utc_input(&self.until.get_untracked()),
        }
    }
}

/// The search form; what it searches for, and the page shown, are kept in
/// the URL, so `/audit?target=<id>` shows the changes to one object.
#[component]
fn AuditSearch() -> impl IntoView {
    let console = use_console();
    let form = Form::from_url();
    let filter = RwSignal::new(form.filter());
    let before = RwSignal::new(Some(query_param("before")).filter(|b| !b.is_empty()));
    mirror_url(move || {
        let filter = filter.get();
        with_query(
            "/audit",
            &[
                ("actor", &filter.actor),
                ("target", &filter.target),
                ("operation", &filter.operation),
                ("since", &filter.since),
                ("until", &filter.until),
                ("before", &before.get().unwrap_or_default()),
            ],
        )
    });
    let search = move |event: SubmitEvent| {
        event.prevent_default();
        before.set(None);
        filter.set(form.filter());
    };
    let page = LocalResource::new(move || {
        console.call::<AuditPage>(endpoints::audit(&filter.get(), before.get().as_deref()))
    });
    view! {
        <form class="filters" on:submit=search>
            <Field label="Actor" value=form.actor placeholder="any operator's subject id"/>
            <Field label="Naming id" value=form.target placeholder="any id, in the path or created"/>
            <Field label="Operation" value=form.operation placeholder="PUT /v1/subjects/{id}"/>
            <Field label="From (UTC)" value=form.since kind="datetime-local"/>
            <Field label="Until (UTC)" value=form.until kind="datetime-local"/>
            <button type="submit">"Search"</button>
        </form>
        {loaded(page, move |page: AuditPage| {
            let next = page.next.clone();
            if page.records.is_empty() {
                return view! { <p class="muted">"No records match."</p> }.into_any();
            }
            view! {
                <table>
                    <thead>
                        <tr>
                            <th>"When"</th><th>"Actor"</th><th>"Operation"</th><th>"Path"</th>
                            <th>"Created"</th><th>"Status"</th><th>"Batch"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {page.records.into_iter().map(|record| view! { <RecordRow record/> }).collect_view()}
                    </tbody>
                </table>
                {next.map(|next| view! {
                    <button class="secondary" on:click=move |_| before.set(Some(next.clone()))>"Older"</button>
                })}
            }
            .into_any()
        })}
        {move || before.get().is_some().then(|| view! {
            <button class="link" on:click=move |_| before.set(None)>"Back to newest"</button>
        })}
    }
}

#[component]
fn RecordRow(record: AuditRecord) -> impl IntoView {
    let actor = match record.actor.clone() {
        Some(actor) => view! {
            <Id id=actor.clone() href=format!("/subjects/{actor}")/>
            {record.session.clone().map(|session| view! {
                <div class="muted">"session " <Id id=session.clone() href=format!("/sessions/{session}")/></div>
            })}
        }
        .into_any(),
        None => view! { <span class="warning">"bootstrap token"</span> }.into_any(),
    };
    view! {
        <tr>
            <td><Time at=record.recorded_at.clone()/></td>
            <td>{actor}</td>
            <td><code>{record.operation.clone()}</code></td>
            <td><code class="compact" title=record.path.clone()>{record.path.clone()}</code></td>
            <td>{record.created.clone().map(|created| view! { <Id id=created/> })}</td>
            <td>{record.status}</td>
            <td>{record.batch.clone().map(|batch| view! { <Id id=batch/> })}</td>
        </tr>
    }
}
