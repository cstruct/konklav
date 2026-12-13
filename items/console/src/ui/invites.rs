//! Inviting people by email, or with a link-only invite to share; finding
//! and revoking invites.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos_router::NavigateOptions;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map, use_query_map};

use super::common::{
    Ask, Field, Gated, Id, Problem, Secret, Time, invalid_input, loaded, pretty, with_query,
};
use super::console::use_console;
use super::metadata::MetadataPanel;
use crate::api::endpoints::{self, Owner, list};
use crate::api::types::{CreatedInvite, Invite, InvitePage};
use crate::grants::Capability;

#[component]
pub fn Invites() -> impl IntoView {
    // Bumped to list invites again with the same filters.
    let fresh = RwSignal::new(0_u32);
    view! {
        <h1>"Invites"</h1>
        <Gated capability=Capability::Invites>
            <p class="muted">
                "Invite people by email or with a link. Konklav doesn't send email: an emailed invite's token "
                "goes out as a delivery request on the change feed, for a relying system to deliver. Without an "
                "address the invite is link-only: its token is shown here once, and whoever holds it can redeem it."
            </p>
            <InviteSearch fresh/>
            <CreateInvite fresh/>
        </Gated>
    }
}

/// Invites by tenant and metadata, newest first; the filters and the page
/// are in the URL.
#[component]
fn InviteSearch(fresh: RwSignal<u32>) -> impl IntoView {
    let console = use_console();
    let query = use_query_map();
    let param = move |key: &str| query.with(|query| query.get(key).unwrap_or_default());
    let tenant = RwSignal::new(param("tenant"));
    let state = RwSignal::new(param("state"));
    let email = RwSignal::new(param("email"));
    let metadata = RwSignal::new(param("metadata"));
    let navigate = use_navigate();
    let go = move |before: &str| {
        let url = with_query(
            "/invites",
            &[
                ("tenant", &tenant.get_untracked()),
                ("state", &state.get_untracked()),
                ("email", &email.get_untracked()),
                ("metadata", &metadata.get_untracked()),
                ("before", before),
            ],
        );
        navigate(&url, NavigateOptions::default());
    };
    let search = {
        let go = go.clone();
        move |event: SubmitEvent| {
            event.prevent_default();
            go("");
            fresh.update(|n| *n += 1);
        }
    };
    let page = LocalResource::new(move || {
        fresh.track();
        let filter = endpoints::InviteFilter {
            tenant: param("tenant"),
            state: param("state"),
            email: param("email"),
            metadata: param("metadata"),
        };
        let request = endpoints::invites(
            &filter,
            Some(param("before")).filter(|b| !b.is_empty()).as_deref(),
        );
        console.call::<InvitePage>(request)
    });
    let paged = move || !param("before").is_empty();
    let go = StoredValue::new_local(go);
    view! {
        <form class="filters" on:submit=search>
            <Field label="Tenant" value=tenant placeholder="any; a UUID, a key or root"/>
            <label class="field">
                <span>"State"</span>
                <select prop:value=move || state.get() on:change=move |ev| state.set(event_target_value(&ev))>
                    <option value="">"any"</option>
                    <option value="pending">"pending"</option>
                    <option value="redeemed">"redeemed"</option>
                    <option value="revoked">"revoked"</option>
                    <option value="expired">"expired"</option>
                </select>
            </label>
            <Field label="Email address" value=email placeholder="any"/>
            <Field label="Metadata" value=metadata placeholder=r#"any; such as {"team": "billing"}"#/>
            <button type="submit">"Search"</button>
        </form>
        {loaded(page, move |page: InvitePage| {
            let next = page.next.clone();
            if page.invites.is_empty() {
                return view! { <p class="muted">"No invites."</p> }.into_any();
            }
            view! {
                <table>
                    <thead>
                        <tr>
                            <th>"Invite"</th><th>"For"</th><th>"Tenant"</th><th>"Roles"</th>
                            <th>"State"</th><th>"Expires"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {page.invites.into_iter().map(|invite| view! { <InviteRow invite/> }).collect_view()}
                    </tbody>
                </table>
                {next.map(|next| view! {
                    <button class="secondary" on:click=move |_| go.with_value(|go| go(&next))>"Older"</button>
                })}
            }
            .into_any()
        })}
        {move || paged().then(|| view! {
            <button class="link" on:click=move |_| go.with_value(|go| go(""))>"Back to newest"</button>
        })}
    }
}

#[component]
fn InviteRow(invite: Invite) -> impl IntoView {
    let done = invite.state != "pending";
    let roles = invite
        .roles
        .iter()
        .chain(&invite.global_roles)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    view! {
        <tr class:revoked=done>
            <td><Id id=invite.id.clone() href=format!("/invites/{}", invite.id)/></td>
            <td>{invite.addressee()}</td>
            <td>{invite.tenant.clone().map(|tenant| view! { <A href=format!("/tenants/{tenant}")><code>{tenant.clone()}</code></A> })}</td>
            <td>{roles}</td>
            <td>{invite.state.clone()}</td>
            <td><Time at=invite.expires_at.clone()/></td>
        </tr>
    }
}

#[component]
fn CreateInvite(fresh: RwSignal<u32>) -> impl IntoView {
    let console = use_console();
    let email = RwSignal::new(String::new());
    let tenant = RwSignal::new(String::new());
    let roles = RwSignal::new(String::new());
    let hours = RwSignal::new("72".to_owned());
    let error = RwSignal::new(None);
    let created = RwSignal::new(None::<CreatedInvite>);
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let Ok(hours) = hours.get_untracked().trim().parse::<i64>() else {
            return error.set(Some(invalid_input("Hours must be a whole number")));
        };
        let request = endpoints::create_invite(
            &email.get_untracked(),
            &tenant.get_untracked(),
            &list(&roles.get_untracked()),
            hours,
        );
        console.act(request, error, move |invite: CreatedInvite| {
            email.set(String::new());
            created.set(Some(invite));
            fresh.update(|n| *n += 1);
        });
    };
    view! {
        <h2>"New invite"</h2>
        <form class="card" on:submit=submit>
            <Field label="Email address" value=email kind="email" placeholder="none, for a link-only invite"/>
            <div class="row">
                <Field label="Tenant to join" value=tenant placeholder="none; a UUID or root"/>
                <Field label="Roles in that tenant" value=roles placeholder="comma-separated keys"/>
                <Field label="Valid for (hours)" value=hours required=true/>
            </div>
            <Problem error/>
            {move || created.get().map(|invite| view! {
                <p class="notice" role="status">
                    "Invite " <Id id=invite.invite_id.clone() href=format!("/invites/{}", invite.invite_id)/>
                    " made; it expires " <Time at=invite.expires_at.clone()/> "."
                </p>
                {invite.token.map(|token| view! { <Secret label="The invite's token" value=token/> })}
            })}
            <button type="submit" disabled=move || hours.with(|h| h.trim().is_empty())>"Invite"</button>
        </form>
    }
}

#[component]
pub fn InvitePage() -> impl IntoView {
    let console = use_console();
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    let error = RwSignal::new(None);
    let resource = LocalResource::new(move || console.call::<Invite>(endpoints::invite(&id.get())));
    let revoke = move |email: Option<String>| {
        Ask::new(
            email.map_or_else(
                || "Revoke this link-only invite?".to_owned(),
                |email| format!("Revoke the invite for {email}?"),
            ),
            "Its token stops working, and whoever holds it can no longer redeem it. This can't be undone; invite them again if needed.",
            "Revoke invite",
        )
        .then(move |_| {
            console.act(endpoints::revoke_invite(&id.get_untracked()), error, move |_: Invite| {
                resource.refetch();
            });
        });
    };
    view! {
        <p><A href="/invites">"← Invites"</A></p>
        <h1>"Invite " <code>{id}</code></h1>
        <Gated capability=Capability::Invites>
            <Problem error/>
            {loaded(resource, move |invite: Invite| {
                let addressee = invite.addressee();
                let pending = invite.state == "pending";
                let email = invite.email.clone();
                view! {
                    <dl class="facts">
                        <dt>"For"</dt><dd>{addressee}</dd>
                        <dt>"State"</dt><dd>{invite.state.clone()}</dd>
                        <dt>"Tenant"</dt>
                        <dd>{invite.tenant.clone().map_or_else(
                            || view! { <span class="muted">"none"</span> }.into_any(),
                            |tenant| view! { <A href=format!("/tenants/{tenant}")><code>{tenant.clone()}</code></A> }.into_any(),
                        )}</dd>
                        <dt>"Roles"</dt><dd>{invite.roles.join(", ")}</dd>
                        <dt>"Global roles"</dt><dd>{invite.global_roles.join(", ")}</dd>
                        <dt>"Sign-up"</dt><dd>{if invite.sign_up { "allowed" } else { "existing accounts only" }}</dd>
                        <dt>"Expires"</dt><dd><Time at=invite.expires_at.clone()/></dd>
                        <dt>"Redeemed or revoked"</dt><dd>{invite.consumed_at.clone().map(|at| view! { <Time at/> })}</dd>
                        <dt>"Membership"</dt><dd>{invite.membership.clone().map(|m| view! { <Id id=m.clone() href=format!("/memberships/{m}")/> })}</dd>
                        <dt>"Invited by"</dt><dd>{invite.invited_by.clone().map_or_else(
                            || view! { <span class="muted">"the bootstrap token, or not recorded"</span> }.into_any(),
                            |by| view! { <Id id=by.clone() href=format!("/subjects/{by}")/> }.into_any(),
                        )}</dd>
                        <dt>"Public metadata"</dt><dd><code class="compact">{pretty(&invite.public_metadata)}</code></dd>
                    </dl>
                    {pending.then(|| view! {
                        <button class="danger" on:click=move |_| revoke(email.clone())>"Revoke…"</button>
                    })}
                    <MetadataPanel owner=Owner::Invite(invite.id.clone()) metadata=invite.metadata.clone() etag=invite.metadata_etag.clone()/>
                }
            })}
        </Gated>
    }
}
