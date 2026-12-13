//! Tenants and memberships.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos_router::NavigateOptions;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map};
use serde_json::Value;

use super::authz::MembershipAssignments;
use super::common::{
    Ask, Field, Gated, Id, JsonField, Problem, Saved, Time, filled, loaded, mirror_url, parse_json,
    pretty, query_param, with_query,
};
use super::console::use_console;
use super::metadata::MetadataPanel;
use super::shares::TenantShares;
use crate::api::endpoints::{self, Owner, list};
use crate::api::types::{Membership, MembershipDetail, Tenant, TenantPage};
use crate::grants::Capability;
use crate::ids::new_id;

#[component]
pub fn Tenants() -> impl IntoView {
    view! {
        <h1>"Tenants"</h1>
        <Gated capability=Capability::Tenants>
            <TenantSearch/>
            <CreateTenant parent=Signal::stored("root".to_owned())/>
        </Gated>
    }
}

/// The search form; its filters and the page shown are kept in the URL.
#[component]
fn TenantSearch() -> impl IntoView {
    let parent = RwSignal::new(query_param("parent"));
    let metadata = RwSignal::new(query_param("metadata"));
    let query = RwSignal::new((parent.get_untracked(), metadata.get_untracked()));
    let before = RwSignal::new(Some(query_param("before")).filter(|b| !b.is_empty()));
    mirror_url(move || {
        let (parent, metadata) = query.get();
        with_query(
            "/tenants",
            &[
                ("parent", &parent),
                ("metadata", &metadata),
                ("before", &before.get().unwrap_or_default()),
            ],
        )
    });
    let search = move |event: SubmitEvent| {
        event.prevent_default();
        before.set(None);
        query.set((parent.get_untracked(), metadata.get_untracked()));
    };
    view! {
        <p>"The " <A href="/tenants/root">"root tenant"</A> " holds global roles."</p>
        <form class="filters" on:submit=search>
            <Field label="Parent" value=parent placeholder="any; a UUID, a key or root"/>
            <Field label="Metadata" value=metadata placeholder=r#"any; such as {"region": "eu"}"#/>
            <button type="submit">"Search"</button>
        </form>
        <TenantList
            parent=Signal::derive(move || query.get().0)
            metadata=Signal::derive(move || query.get().1)
            before
        />
    }
}

#[component]
fn TenantList(
    #[prop(into)] parent: Signal<String>,
    #[prop(optional, into)] metadata: Signal<String>,
    #[prop(optional)] before: Option<RwSignal<Option<String>>>,
) -> impl IntoView {
    let console = use_console();
    let before = before.unwrap_or_else(|| RwSignal::new(None));
    let page = LocalResource::new(move || {
        console.call::<TenantPage>(endpoints::tenants(
            &parent.get(),
            &metadata.get(),
            before.get().as_deref(),
        ))
    });
    view! {
        {loaded(page, move |page: TenantPage| {
            let next = page.next.clone();
            if page.tenants.is_empty() {
                return view! { <p class="muted">"No tenants."</p> }.into_any();
            }
            view! {
                <table>
                    <thead><tr><th>"Tenant"</th><th>"Key"</th><th>"Parent"</th><th>"State"</th><th>"Facts"</th><th>"Created"</th></tr></thead>
                    <tbody>
                        {page.tenants.into_iter().map(|tenant| view! {
                            <tr class:revoked=tenant.state != "active">
                                <td><Id id=tenant.id.clone() href=format!("/tenants/{}", tenant.id)/></td>
                                <td>{tenant.key.clone().map(|key| view! { <code>{key}</code> })}</td>
                                <td>{tenant.parent_id.clone().map(|p| view! { <Id id=p.clone() href=format!("/tenants/{p}")/> })}</td>
                                <td>{tenant.state.clone()}</td>
                                <td><code class="compact">{tenant.facts.to_string()}</code></td>
                                <td><Time at=tenant.created_at.clone()/></td>
                            </tr>
                        }).collect_view()}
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
fn CreateTenant(parent: Signal<String>) -> impl IntoView {
    let console = use_console();
    let key = RwSignal::new(String::new());
    let facts = RwSignal::new("{}".to_owned());
    let templates = RwSignal::new(String::new());
    let error = RwSignal::new(None);
    let navigate = use_navigate();
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let facts = match parse_json(&facts.get_untracked(), "facts") {
            Ok(facts) => facts,
            Err(failure) => return error.set(Some(failure)),
        };
        let id = new_id();
        let navigate = navigate.clone();
        console.act(
            endpoints::create_tenant(
                &id,
                &parent.get_untracked(),
                &key.get_untracked(),
                &facts,
                &list(&templates.get_untracked()),
            ),
            error,
            move |_: Value| navigate(&format!("/tenants/{id}"), NavigateOptions::default()),
        );
    };
    view! {
        <h2>"New tenant"</h2>
        <form class="card" on:submit=submit>
            <p class="muted">"Under " <code>{parent}</code> "."</p>
            <Field label="Key" value=key placeholder="none; such as acme-north, and it never changes"/>
            <JsonField label="Facts" value=facts rows=3/>
            <Field label="Templates to instantiate roles from" value=templates placeholder="comma-separated keys"/>
            <Problem error/>
            <button type="submit">"Create"</button>
        </form>
    }
}

#[component]
pub fn TenantPage() -> impl IntoView {
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    view! {
        <p><A href="/tenants">"← Tenants"</A></p>
        <h1>"Tenant " <code>{id}</code></h1>
        <Gated capability=Capability::Tenants>
            <TenantDetails id/>
            <h2>"Memberships"</h2>
            <Memberships tenant=id/>
            <h2>"Child tenants"</h2>
            <TenantList parent=id/>
            <CreateTenant parent=id/>
        </Gated>
        <h2>"Shares"</h2>
        <Gated capability=Capability::Authz>
            <TenantShares tenant=id/>
        </Gated>
        <p><A href=move || format!("/authz?tenant={}", id.get())>"Roles of this tenant →"</A></p>
        <p><A href=move || format!("/audit?target={}", id.get())>"Changes to this tenant in the audit log →"</A></p>
    }
}

/// The states a tenant can be moved to, with what each button says.
fn state_changes(current: &str) -> Vec<(&'static str, &'static str)> {
    [
        ("active", "Activate"),
        ("suspended", "Suspend…"),
        ("deleted", "Delete…"),
    ]
    .into_iter()
    .filter(|(state, _)| *state != current)
    .collect()
}

#[component]
fn TenantDetails(id: Signal<String>) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let resource = LocalResource::new(move || console.call::<Tenant>(endpoints::tenant(&id.get())));
    let set_state = move |state: &'static str| {
        let change = move || {
            console.act(
                endpoints::set_tenant_state(&id.get_untracked(), state),
                error,
                move |_: Value| resource.refetch(),
            );
        };
        match state {
            "suspended" => Ask::new(
                "Suspend this tenant?",
                "Every session targeting it ends, and no one can sign in to it until it is active again.",
                "Suspend tenant",
            )
            .then(move |_| change()),
            "deleted" => Ask::new(
                "Delete this tenant?",
                "Every session targeting it ends, and its memberships no longer grant anything. It stays listed as deleted.",
                "Delete tenant",
            )
            .then(move |_| change()),
            _ => change(),
        }
    };
    view! {
        <Problem error/>
        {loaded(resource, move |tenant: Tenant| {
            let facts = RwSignal::new(pretty(&tenant.facts));
            let save = move |event: SubmitEvent| {
                event.prevent_default();
                match parse_json(&facts.get_untracked(), "facts") {
                    Ok(value) => console.save(endpoints::set_tenant_facts(&id.get_untracked(), value), error, saved, move |_: Value| resource.refetch()),
                    Err(failure) => error.set(Some(failure)),
                }
            };
            let states = state_changes(&tenant.state)
                .into_iter()
                .map(|(state, label)| view! {
                    <button class=if state == "active" { "small" } else { "small danger" } on:click=move |_| set_state(state)>
                        {label}
                    </button>
                })
                .collect_view();
            let new_key = RwSignal::new(String::new());
            let set_key = move |event: SubmitEvent| {
                event.prevent_default();
                let key = new_key.get_untracked().trim().to_owned();
                Ask::new(
                    format!("Give this tenant the key {key}?"),
                    "A tenant's key never changes once set, and can be used wherever the tenant's id can.",
                    "Set key",
                )
                .then(move |_| {
                    console.act(endpoints::set_tenant_key(&id.get_untracked(), &key), error, move |_: Value| resource.refetch());
                });
            };
            let key = match tenant.key.clone() {
                Some(key) => view! { <code>{key}</code> }.into_any(),
                None => view! {
                    <form class="inline" on:submit=set_key>
                        <label>
                            <span class="visually-hidden">"New tenant key"</span>
                            <input placeholder="such as acme-north" bind:value=new_key/>
                        </label>
                        <button type="submit" class="small" disabled=move || !filled(&[new_key])>"Set key…"</button>
                    </form>
                }
                .into_any(),
            };
            view! {
                <dl class="facts">
                    <dt>"Key"</dt><dd>{key}</dd>
                    <dt>"Parent"</dt>
                    <dd>{tenant.parent_id.clone().map(|p| view! { <A href=format!("/tenants/{p}")><code>{p.clone()}</code></A> })}</dd>
                    <dt>"State"</dt><dd>{tenant.state.clone()} " " {states}</dd>
                    <dt>"Created"</dt><dd><Time at=tenant.created_at.clone()/></dd>
                </dl>
                <form class="card" on:submit=save>
                    <JsonField label="Facts" value=facts/>
                    <div class="row">
                        <button type="submit">"Save facts"</button>
                        <Saved saved/>
                    </div>
                </form>
                <MetadataPanel owner=Owner::Tenant(tenant.id.clone()) metadata=tenant.metadata.clone() etag=tenant.metadata_etag.clone()/>
            }
        })}
    }
}

#[component]
fn Memberships(tenant: Signal<String>) -> impl IntoView {
    let console = use_console();
    let active = RwSignal::new(true);
    let metadata = RwSignal::new(String::new());
    let filtered = RwSignal::new(String::new());
    let subject = RwSignal::new(String::new());
    let facts = RwSignal::new("{}".to_owned());
    let error = RwSignal::new(None);
    let added = RwSignal::new(false);
    let memberships = LocalResource::new(move || {
        console.call::<Vec<Membership>>(endpoints::memberships(
            &tenant.get(),
            active.get(),
            &filtered.get(),
        ))
    });
    let add = move |event: SubmitEvent| {
        event.prevent_default();
        let facts = match parse_json(&facts.get_untracked(), "facts") {
            Ok(facts) => facts,
            Err(failure) => return error.set(Some(failure)),
        };
        let request = endpoints::create_membership(
            &new_id(),
            &subject.get_untracked(),
            &tenant.get_untracked(),
            &facts,
        );
        console.save(request, error, added, move |_: Value| {
            subject.set(String::new());
            memberships.refetch();
        });
    };
    view! {
        <form class="filters" on:submit=move |event: SubmitEvent| {
            event.prevent_default();
            filtered.set(metadata.get_untracked());
        }>
            <Field label="Metadata" value=metadata placeholder=r#"any; such as {"team": "ops"}"#/>
            <button type="submit" class="secondary">"Filter"</button>
        </form>
        <label class="check"><input type="checkbox" bind:checked=active/>" Only active memberships"</label>
        {loaded(memberships, |memberships: Vec<Membership>| {
            if memberships.is_empty() {
                return view! { <p class="muted">"No memberships."</p> }.into_any();
            }
            view! {
                <table>
                    <thead><tr><th>"Membership"</th><th>"Subject"</th><th>"State"</th><th>"Facts"</th><th>"Managed by"</th></tr></thead>
                    <tbody>
                        {memberships.into_iter().map(|m| view! {
                            <tr class:revoked=m.state != "active">
                                <td><Id id=m.id.clone() href=format!("/memberships/{}", m.id)/></td>
                                <td><Id id=m.subject_id.clone() href=format!("/subjects/{}", m.subject_id)/></td>
                                <td>{m.state.clone()}</td>
                                <td><code class="compact">{m.facts.to_string()}</code></td>
                                <td>{m.managed_by.clone()}</td>
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
            }
            .into_any()
        })}
        <h3>"Add a membership"</h3>
        <form class="card" on:submit=add>
            <Field label="Subject" value=subject placeholder="subject id" required=true/>
            <JsonField label="Membership facts" value=facts rows=3/>
            <Problem error/>
            <div class="row">
                <button type="submit" disabled=move || !filled(&[subject])>"Add"</button>
                <Saved saved=added/>
            </div>
        </form>
    }
}

#[component]
pub fn MembershipPage() -> impl IntoView {
    let console = use_console();
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let resource = LocalResource::new(move || {
        console.call::<MembershipDetail>(endpoints::membership(&id.get()))
    });
    let end = move |_| {
        Ask::new(
            "End this membership?",
            "Sessions targeting it end, and its role assignments no longer grant anything. It stays listed as ended.",
            "End membership",
        )
        .then(move |_| {
            console.act(
                endpoints::end_membership(&id.get_untracked()),
                error,
                move |_: Value| resource.refetch(),
            );
        });
    };
    let back = move || match resource.get() {
        Some(Ok(detail)) => {
            let tenant = detail.membership.tenant_id;
            view! { <A href=format!("/tenants/{tenant}")>"← Tenant " <code>{super::common::short(&tenant)}</code></A> }.into_any()
        }
        _ => view! { <A href="/tenants">"← Tenants"</A> }.into_any(),
    };
    view! {
        <p>{back}</p>
        <h1>"Membership " <code>{id}</code></h1>
        <Gated capability=Capability::Tenants>
            <Problem error/>
            {loaded(resource, move |detail: MembershipDetail| {
                let membership = detail.membership.clone();
                let facts = RwSignal::new(pretty(&membership.facts));
                let save = move |event: SubmitEvent| {
                    event.prevent_default();
                    match parse_json(&facts.get_untracked(), "facts") {
                        Ok(value) => console.save(endpoints::set_membership_facts(&id.get_untracked(), value), error, saved, move |_: Value| resource.refetch()),
                        Err(failure) => error.set(Some(failure)),
                    }
                };
                let tenant = membership.tenant_id.clone();
                let active = membership.state == "active";
                view! {
                    <dl class="facts">
                        <dt>"Subject"</dt><dd><A href=format!("/subjects/{}", membership.subject_id)><code>{membership.subject_id.clone()}</code></A></dd>
                        <dt>"Tenant"</dt><dd><A href=format!("/tenants/{}", membership.tenant_id)><code>{membership.tenant_id.clone()}</code></A></dd>
                        <dt>"State"</dt><dd>{membership.state.clone()}</dd>
                        <dt>"Managed by"</dt><dd>{membership.managed_by.clone().unwrap_or_else(|| "operators".to_owned())}</dd>
                        <dt>"Created"</dt><dd><Time at=membership.created_at.clone()/></dd>
                    </dl>
                    {active.then(|| view! { <button class="danger" on:click=end>"End membership…"</button> })}
                    <form class="card" on:submit=save>
                        <JsonField label="Facts" value=facts/>
                        <div class="row">
                            <button type="submit">"Save facts"</button>
                            <Saved saved/>
                        </div>
                    </form>
                    <MetadataPanel owner=Owner::Membership(membership.id.clone()) metadata=membership.metadata.clone() etag=membership.metadata_etag.clone()/>
                    <h2>"Role assignments"</h2>
                    <Gated capability=Capability::Authz>
                        <MembershipAssignments
                            membership=id
                            tenant=tenant.clone()
                            assignments=detail.assignments.clone()
                            reload=move || resource.refetch()
                        />
                    </Gated>
                }
            })}
        </Gated>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenant_moves_to_any_other_state() {
        let labels: Vec<_> = state_changes("active")
            .into_iter()
            .map(|(_, l)| l)
            .collect();
        assert_eq!(labels, ["Suspend…", "Delete…"]);
        assert_eq!(state_changes("deleted")[0], ("active", "Activate"));
    }
}
