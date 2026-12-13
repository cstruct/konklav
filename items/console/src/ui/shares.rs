//! Shares: one tenant offering a scope of its own to another tenant.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::use_params_map;
use serde_json::{Value, json};

use super::common::{Ask, Field, Gated, Id, Problem, Saved, Time, filled, loaded, utc_input};
use super::console::use_console;
use super::metadata::MetadataPanel;
use crate::api::endpoints::{self, Owner, list};
use crate::api::types::{Share, ShareList};
use crate::grants::Capability;
use crate::ids::new_id;

/// `kind/id` of a scope.
fn scope(kind: &str, id: &str) -> String {
    format!("{kind}/{id}")
}

/// The body that offers a share of `owner`'s scope to `recipient`.
fn offer(owner: &str, recipient: &str, kind: &str, id: &str, actions: &str, until: &str) -> Value {
    let mut body = json!({
        "owner": owner.trim(),
        "recipient": recipient.trim(),
        "scope": {"kind": kind.trim(), "id": id.trim()},
        "actions": list(actions),
    });
    let until = utc_input(until);
    if !until.is_empty() {
        body["valid_until"] = json!(until);
    }
    body
}

/// A tenant's shares, both those it offers and those offered to it, and a
/// form to offer one.
#[component]
pub fn TenantShares(tenant: Signal<String>) -> impl IntoView {
    let console = use_console();
    let side = RwSignal::new(String::new());
    let shares = LocalResource::new(move || {
        console.call::<ShareList>(endpoints::tenant_shares(&tenant.get(), &side.get()))
    });
    view! {
        <p class="muted">
            "A share lets members of another tenant act on one of this tenant's scopes, once that tenant accepts it."
        </p>
        <label class="field">
            <span>"Shown"</span>
            <select prop:value=move || side.get() on:change=move |ev| side.set(event_target_value(&ev))>
                <option value="">"offered by or to this tenant"</option>
                <option value="owner">"offered by this tenant"</option>
                <option value="recipient">"offered to this tenant"</option>
            </select>
        </label>
        {loaded(shares, |list: ShareList| {
            if list.shares.is_empty() {
                return view! { <p class="muted">"No shares."</p> }.into_any();
            }
            view! {
                <table>
                    <thead><tr><th>"Share"</th><th>"Owner"</th><th>"Scope"</th><th>"Recipient"</th><th>"Actions"</th><th>"State"</th></tr></thead>
                    <tbody>
                        {list.shares.into_iter().map(|share| view! {
                            <tr class:revoked=share.state == "revoked">
                                <td><Id id=share.id.clone() href=format!("/shares/{}", share.id)/></td>
                                <td><Id id=share.owner.clone() href=format!("/tenants/{}", share.owner)/></td>
                                <td><code>{scope(&share.scope.kind, &share.scope.id)}</code></td>
                                <td><Id id=share.recipient.clone() href=format!("/tenants/{}", share.recipient)/></td>
                                <td>{share.actions.join(", ")}</td>
                                <td>{share.state.clone()}</td>
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
            }
            .into_any()
        })}
        <OfferShare owner=tenant reload=move || shares.refetch()/>
    }
}

#[component]
fn OfferShare(owner: Signal<String>, reload: impl Fn() + Copy + 'static) -> impl IntoView {
    let console = use_console();
    let recipient = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let id = RwSignal::new(String::new());
    let actions = RwSignal::new(String::new());
    let until = RwSignal::new(String::new());
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let body = offer(
            &owner.get_untracked(),
            &recipient.get_untracked(),
            &kind.get_untracked(),
            &id.get_untracked(),
            &actions.get_untracked(),
            &until.get_untracked(),
        );
        console.save(
            endpoints::offer_share(&new_id(), body),
            error,
            saved,
            move |_: Value| {
                reload();
            },
        );
    };
    view! {
        <h3>"Offer a share"</h3>
        <form class="card" on:submit=submit>
            <div class="row">
                <Field label="Scope kind" value=kind placeholder="project" required=true/>
                <Field label="Scope id" value=id placeholder="p-17" required=true/>
                <Field label="To tenant" value=recipient placeholder="a UUID or key" required=true/>
            </div>
            <div class="row">
                <Field label="Actions or groups" value=actions placeholder="document:read, document:write" required=true/>
                <Field label="Valid until (UTC; no end if blank)" value=until kind="datetime-local"/>
            </div>
            <Problem error/>
            <div class="row">
                <button type="submit" disabled=move || !filled(&[kind, id, recipient, actions])>"Offer"</button>
                <Saved saved/>
            </div>
        </form>
    }
}

#[component]
pub fn SharePage() -> impl IntoView {
    let console = use_console();
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    let error = RwSignal::new(None);
    let resource = LocalResource::new(move || console.call::<Share>(endpoints::share(&id.get())));
    let accept = move |_| {
        console.act(
            endpoints::accept_share(&id.get_untracked()),
            error,
            move |_: Value| {
                resource.refetch();
            },
        );
    };
    let revoke = move |by: &'static str| {
        Ask::new(
            format!("Revoke this share as its {by}?"),
            "Members of the recipient tenant lose what it granted at once. A revoked share can't be accepted again; offer a new one instead.",
            "Revoke share",
        )
        .then(move |_| {
            console.act(endpoints::revoke_share(&id.get_untracked(), by), error, move |_: Value| {
                resource.refetch();
            });
        });
    };
    let back = move || match resource.get() {
        Some(Ok(share)) => view! {
            <A href=format!("/tenants/{}", share.owner)>"← Owner tenant"</A>
        }
        .into_any(),
        _ => view! { <A href="/tenants">"← Tenants"</A> }.into_any(),
    };
    view! {
        <p>{back}</p>
        <h1>"Share " <code>{id}</code></h1>
        <Gated capability=Capability::Authz>
            <Problem error/>
            {loaded(resource, move |share: Share| {
                let state = share.state.clone();
                view! {
                    <dl class="facts">
                        <dt>"Owner"</dt><dd><Id id=share.owner.clone() href=format!("/tenants/{}", share.owner)/></dd>
                        <dt>"Scope"</dt><dd><code>{scope(&share.scope.kind, &share.scope.id)}</code></dd>
                        <dt>"Recipient"</dt><dd><Id id=share.recipient.clone() href=format!("/tenants/{}", share.recipient)/></dd>
                        <dt>"For the recipient's scope"</dt>
                        <dd>{share.recipient_scope.clone().map_or_else(
                            || "tenant-wide".to_owned(),
                            |s| scope(&s.kind, &s.id),
                        )}</dd>
                        <dt>"Actions"</dt><dd>{share.actions.join(", ")}</dd>
                        <dt>"State"</dt><dd>{state.clone()}</dd>
                        <dt>"Valid from"</dt><dd>{share.valid_from.clone().map(|at| view! { <Time at/> })}</dd>
                        <dt>"Valid until"</dt><dd>{share.valid_until.clone().map(|at| view! { <Time at/> })}</dd>
                        <dt>"Accepted"</dt><dd>{share.accepted_at.clone().map(|at| view! { <Time at/> })}</dd>
                        <dt>"Revoked"</dt>
                        <dd>
                            {share.revoked_at.clone().map(|at| view! { <Time at/> })}
                            {share.revoked_by.clone().map(|by| format!(" by the {by}"))}
                        </dd>
                        <dt>"Offered"</dt><dd><Time at=share.created_at.clone()/></dd>
                    </dl>
                    <div class="row">
                        {(state == "offered").then(|| view! {
                            <button on:click=accept>"Accept for the recipient"</button>
                        })}
                        {(state != "revoked").then(|| view! {
                            <button class="danger" on:click=move |_| revoke("owner")>"Revoke as owner…"</button>
                            <button class="danger" on:click=move |_| revoke("recipient")>"Revoke as recipient…"</button>
                        })}
                    </div>
                    <MetadataPanel owner=Owner::Share(share.id.clone()) metadata=share.metadata.clone() etag=share.metadata_etag.clone()/>
                }
            })}
        </Gated>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_name_the_scope_and_end_only_when_asked() {
        assert_eq!(
            offer(
                " t1 ",
                "t2",
                "project",
                "p1",
                "document:read, document:write",
                ""
            ),
            json!({
                "owner": "t1", "recipient": "t2",
                "scope": {"kind": "project", "id": "p1"},
                "actions": ["document:read", "document:write"],
            })
        );
        assert_eq!(
            offer("t1", "t2", "project", "p1", "x:y", "2027-01-01T00:00")["valid_until"],
            "2027-01-01T00:00:00Z"
        );
    }
}
