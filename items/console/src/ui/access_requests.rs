//! Access requests: people who signed in for a client asking for a tenant
//! they aren't a member of, waiting for an operator to let them in.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::use_params_map;

use super::common::{
    Ask, Field, Gated, Id, Problem, Time, loaded, mirror_url, query_param, with_query,
};
use super::console::use_console;
use crate::api::endpoints::{self, list};
use crate::api::types::{AccessRequest, AccessRequestPage};
use crate::grants::Capability;

#[component]
pub fn AccessRequests() -> impl IntoView {
    let tenant = RwSignal::new(query_param("tenant"));
    // Pending unless the URL says otherwise; `any` lists every state.
    let state = RwSignal::new(match query_param("state").as_str() {
        "" => "pending".to_owned(),
        "any" => String::new(),
        other => other.to_owned(),
    });
    let filter = RwSignal::new((tenant.get_untracked(), state.get_untracked()));
    let before = RwSignal::new(Some(query_param("before")).filter(|b| !b.is_empty()));
    mirror_url(move || {
        let (tenant, state) = filter.get();
        let state = match state.as_str() {
            "pending" => "",
            "" => "any",
            other => other,
        };
        with_query(
            "/access-requests",
            &[
                ("tenant", &tenant),
                ("state", state),
                ("before", &before.get().unwrap_or_default()),
            ],
        )
    });
    let search = move |event: SubmitEvent| {
        event.prevent_default();
        filter.set((tenant.get_untracked(), state.get_untracked()));
    };
    view! {
        <h1>"Access requests"</h1>
        <Gated capability=Capability::Tenants>
            <p class="muted">
                "People ask for access from the login page when a client asks for a tenant they aren't a member of, "
                "and only for the tenants the server's " <code>"access_requests"</code> " configuration names. "
                "Approving one makes the person a member, with the roles you give; giving a role that names a "
                <code>"konklav:"</code> " action needs " <code>"konklav:control:all"</code> ". Members holding "
                <code>"konklav:tenant:admit"</code> " in a tenant decide its requests too, in your relying system. "
                "Each change is an "
                <code>"access_request.changed"</code> " event on the change feed."
            </p>
            <form class="filters" on:submit=search>
                <Field label="Tenant" value=tenant placeholder="any; a UUID or root"/>
                <label class="field">
                    <span>"State"</span>
                    <select prop:value=move || state.get() on:change=move |ev| state.set(event_target_value(&ev))>
                        <option value="pending">"pending"</option>
                        <option value="approved">"approved"</option>
                        <option value="denied">"denied"</option>
                        <option value="withdrawn">"withdrawn"</option>
                        <option value="">"any"</option>
                    </select>
                </label>
                <button type="submit">"Search"</button>
            </form>
            <RequestList filter before/>
        </Gated>
    }
}

/// One page of requests matching `(tenant, state)`, newest first.
#[component]
fn RequestList(
    filter: RwSignal<(String, String)>,
    before: RwSignal<Option<String>>,
) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    Effect::new(move |ran: Option<()>| {
        filter.track();
        if ran.is_some() {
            before.set(None);
        }
    });
    let page = LocalResource::new(move || {
        let (tenant, state) = filter.get();
        let request = endpoints::access_requests(&tenant, &state, before.get().as_deref());
        console.call::<AccessRequestPage>(request)
    });
    let decided = move || page.refetch();
    view! {
        <Problem error/>
        {loaded(page, move |page: AccessRequestPage| {
            let next = page.next.clone();
            if page.access_requests.is_empty() {
                return view! { <p class="muted">"No access requests."</p> }.into_any();
            }
            view! {
                <table>
                    <thead>
                        <tr>
                            <th>"Request"</th><th>"Subject"</th><th>"Tenant"</th><th>"Asked"</th>
                            <th>"State"</th><th>"Decision"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {page.access_requests.into_iter().map(|request| view! {
                            <RequestRow request error decided/>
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
fn RequestRow(
    request: AccessRequest,
    error: RwSignal<Option<crate::api::ApiError>>,
    decided: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let console = use_console();
    let roles = RwSignal::new(String::new());
    let approve = {
        let id = request.id.clone();
        move |event: SubmitEvent| {
            event.prevent_default();
            let request = endpoints::approve_access_request(&id, &list(&roles.get_untracked()));
            console.act(request, error, move |_: AccessRequest| decided());
        }
    };
    let deny = {
        let id = request.id.clone();
        move |_| deny(console, id.clone(), error, decided)
    };
    let decision = if request.is_pending() {
        view! {
            <form class="inline" on:submit=approve>
                <label>
                    <span class="visually-hidden">"Roles to give, comma-separated"</span>
                    <input placeholder="roles, comma-separated" bind:value=roles/>
                </label>
                <button type="submit" class="small">"Approve"</button>
                <button type="button" class="danger small" on:click=deny>"Deny…"</button>
            </form>
        }
        .into_any()
    } else {
        decided_view(&request).into_any()
    };
    view! {
        <tr class:revoked=matches!(request.state.as_str(), "denied" | "withdrawn")>
            <td><Id id=request.id.clone() href=format!("/access-requests/{}", request.id)/></td>
            <td><Id id=request.subject_id.clone() href=format!("/subjects/{}", request.subject_id)/></td>
            <td><Id id=request.tenant_id.clone() href=format!("/tenants/{}", request.tenant_id)/></td>
            <td><Time at=request.created_at.clone()/></td>
            <td>{request.state.clone()}</td>
            <td class="actions">{decision}</td>
        </tr>
    }
}

/// Asks before denying a request, then denies it.
fn deny(
    console: super::console::Console,
    id: String,
    error: RwSignal<Option<crate::api::ApiError>>,
    decided: impl Fn() + Copy + 'static,
) {
    Ask::new(
        "Deny this access request?",
        "The person isn't let in, and can ask again only after a while.",
        "Deny request",
    )
    .then(move |_| {
        let request = endpoints::deny_access_request(&id);
        console.act(request, error, move |_: AccessRequest| decided());
    });
}

/// When and by whom a request was decided, and what it made.
fn decided_view(request: &AccessRequest) -> impl IntoView + use<> {
    view! {
        {request.decided_at.clone().map(|at| view! { <Time at/> })}
        {request.decided_by.clone().map(|by| view! {
            " by " <Id id=by.clone() href=format!("/subjects/{by}")/>
        })}
        {request.membership_id.clone().map(|membership| view! {
            " " <A href=format!("/memberships/{membership}")>"membership"</A>
        })}
    }
}

#[component]
pub fn AccessRequestPage() -> impl IntoView {
    let console = use_console();
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    let error = RwSignal::new(None);
    let roles = RwSignal::new(String::new());
    let resource = LocalResource::new(move || {
        console.call::<AccessRequest>(endpoints::access_request(&id.get()))
    });
    let decided = move || resource.refetch();
    let approve = move |event: SubmitEvent| {
        event.prevent_default();
        let request =
            endpoints::approve_access_request(&id.get_untracked(), &list(&roles.get_untracked()));
        console.act(request, error, move |_: AccessRequest| decided());
    };
    view! {
        <p><A href="/access-requests">"← Access requests"</A></p>
        <h1>"Access request " <code>{id}</code></h1>
        <Gated capability=Capability::Tenants>
            <Problem error/>
            {loaded(resource, move |request: AccessRequest| {
                let pending = request.is_pending();
                view! {
                    <dl class="facts">
                        <dt>"Subject"</dt><dd><Id id=request.subject_id.clone() href=format!("/subjects/{}", request.subject_id)/></dd>
                        <dt>"Tenant"</dt><dd><Id id=request.tenant_id.clone() href=format!("/tenants/{}", request.tenant_id)/></dd>
                        <dt>"Asked"</dt><dd><Time at=request.created_at.clone()/></dd>
                        <dt>"State"</dt><dd>{request.state.clone()}</dd>
                        <dt>"Decided"</dt><dd>{decided_view(&request)}</dd>
                    </dl>
                    {pending.then(|| view! {
                        <form class="card" on:submit=approve>
                            <Field label="Roles to give in the tenant" value=roles placeholder="comma-separated keys; none for a plain membership"/>
                            <div class="row">
                                <button type="submit">"Approve"</button>
                                <button type="button" class="danger" on:click=move |_| deny(console, id.get_untracked(), error, decided)>"Deny…"</button>
                            </div>
                        </form>
                    })}
                }
            })}
        </Gated>
    }
}
