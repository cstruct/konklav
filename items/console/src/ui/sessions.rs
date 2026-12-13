//! Sessions: listing, details and revocation.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::use_params_map;

use super::common::{
    Ask, Field, Gated, Id, Problem, Time, invalid_input, loaded, mirror_url, query_param,
    with_query,
};
use super::console::use_console;
use crate::api::endpoints::{self, SessionFilter};
use crate::api::types::{RevokedSessions, Session, SessionPage};
use crate::grants::Capability;

#[component]
pub fn Sessions() -> impl IntoView {
    view! {
        <h1>"Sessions"</h1>
        <Gated capability=Capability::Sessions>
            <SessionSearch/>
            <BulkRevoke/>
        </Gated>
    }
}

/// The search form; what it searches for, and the page shown, are kept in
/// the URL.
#[component]
fn SessionSearch() -> impl IntoView {
    let subject = RwSignal::new(query_param("subject"));
    let credential = RwSignal::new(query_param("credential"));
    let filter = RwSignal::new(SessionFilter {
        subject: subject.get_untracked(),
        credential: credential.get_untracked(),
        ..SessionFilter::default()
    });
    let active = RwSignal::new(query_param("active") != "false");
    let before = RwSignal::new(Some(query_param("before")).filter(|b| !b.is_empty()));
    mirror_url(move || {
        let filter = filter.get();
        with_query(
            "/sessions",
            &[
                ("subject", &filter.subject),
                ("credential", &filter.credential),
                ("active", if active.get() { "" } else { "false" }),
                ("before", &before.get().unwrap_or_default()),
            ],
        )
    });
    let search = move |event: SubmitEvent| {
        event.prevent_default();
        before.set(None);
        filter.set(SessionFilter {
            subject: subject.get_untracked(),
            credential: credential.get_untracked(),
            ..SessionFilter::default()
        });
    };
    view! {
        <form class="filters" on:submit=search>
            <Field label="Subject" value=subject placeholder="any"/>
            <Field label="Credential" value=credential placeholder="any"/>
            <button type="submit">"Search"</button>
        </form>
        <SessionList filter=filter active before/>
    }
}

/// One page of sessions matching `filter`, newest first, each revocable.
/// `before` is the page's cursor, and starts over when the filter changes.
#[component]
pub fn SessionList(
    #[prop(into)] filter: Signal<SessionFilter>,
    #[prop(optional)] active: Option<RwSignal<bool>>,
    #[prop(optional)] before: Option<RwSignal<Option<String>>>,
) -> impl IntoView {
    let console = use_console();
    let active = active.unwrap_or_else(|| RwSignal::new(true));
    let before = before.unwrap_or_else(|| RwSignal::new(None));
    let error = RwSignal::new(None);
    // The cursor of an older page means nothing under another filter.
    Effect::new(move |ran: Option<()>| {
        filter.track();
        active.track();
        if ran.is_some() {
            before.set(None);
        }
    });
    let page = LocalResource::new(move || {
        let request = endpoints::sessions(&filter.get(), active.get(), before.get().as_deref());
        console.call::<SessionPage>(request)
    });
    let revoke = move |id: String| {
        Ask::new(
            "Revoke this session?",
            "Its access and refresh tokens stop working, and so do sessions started from it.",
            "Revoke session",
        )
        .with_reason("revoked_by_operator")
        .then(move |reason| {
            let request = endpoints::revoke_sessions(&SessionFilter::session(&id), &reason);
            console.act(request, error, move |_: RevokedSessions| page.refetch());
        });
    };
    view! {
        <label class="check">
            <input type="checkbox" bind:checked=active/>
            " Only active sessions"
        </label>
        <Problem error/>
        {loaded(page, move |page: SessionPage| {
            let next = page.next.clone();
            if page.sessions.is_empty() {
                return view! { <p class="muted">"No sessions."</p> }.into_any();
            }
            view! {
                <table>
                    <thead>
                        <tr>
                            <th>"Session"</th><th>"Subject"</th><th>"Stage"</th><th>"Client"</th>
                            <th>"Methods"</th><th>"Tenant"</th><th>"Started"</th><th>"Expires"</th>
                            <th>"State"</th><th></th>
                        </tr>
                    </thead>
                    <tbody>
                        {page.sessions.into_iter().map(|session| view! { <SessionRow session revoke/> }).collect_view()}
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

/// `revoked <when> (<why>)`, or `active`.
fn session_state(session: &Session) -> String {
    match (&session.revoked_at, &session.revoked_reason) {
        (Some(at), reason) => format!(
            "revoked {} ({})",
            super::common::timestamp(at),
            reason.as_deref().unwrap_or("no reason")
        ),
        (None, _) => "active".to_owned(),
    }
}

/// The client kind, and the OIDC client it was for if any.
fn session_client(session: &Session) -> String {
    match &session.oidc_client_id {
        Some(client) => format!("{} via {client}", session.client_kind),
        None => session.client_kind.clone(),
    }
}

#[component]
fn SessionRow(
    session: Session,
    revoke: impl Fn(String) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let id = session.id.clone();
    let state = session_state(&session);
    let client = session_client(&session);
    let impersonated = session.impersonator_subject_id.clone();
    let revoked = session.is_revoked();
    view! {
        <tr class:revoked=revoked>
            <td><Id id=session.id.clone() href=format!("/sessions/{}", session.id)/></td>
            <td><Id id=session.subject_id.clone() href=format!("/subjects/{}", session.subject_id)/></td>
            <td>{session.stage.clone()}</td>
            <td>{client}</td>
            <td>{session.amr.join(", ")}</td>
            <td>{session.tenant_id.clone().map(|t| view! { <Id id=t.clone() href=format!("/tenants/{t}")/> })}</td>
            <td><Time at=session.created_at.clone()/></td>
            <td><Time at=session.expires_at.clone()/></td>
            <td>
                {state}
                {impersonated.map(|by| view! { <span class="chip">"impersonated by " <Id id=by/></span> })}
            </td>
            <td>
                {(!revoked).then(|| view! {
                    <button class="danger small" on:click=move |_| revoke(id.clone())>"Revoke"</button>
                })}
            </td>
        </tr>
    }
}

#[component]
pub fn SessionPage() -> impl IntoView {
    let console = use_console();
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    let error = RwSignal::new(None);
    let resource =
        LocalResource::new(move || console.call::<Session>(endpoints::session(&id.get())));
    let revoke = move |_| {
        Ask::new(
            "Revoke this session?",
            "Its access and refresh tokens stop working, and so do sessions started from it.",
            "Revoke session",
        )
        .with_reason("revoked_by_operator")
        .then(move |reason| {
            let request =
                endpoints::revoke_sessions(&SessionFilter::session(&id.get_untracked()), &reason);
            console.act(request, error, move |_: RevokedSessions| resource.refetch());
        });
    };
    let link = |path: &str, id: Option<String>| {
        id.map_or_else(
            || view! { <span class="muted">"none"</span> }.into_any(),
            |id| view! { <Id id=id.clone() href=format!("{path}/{id}")/> }.into_any(),
        )
    };
    view! {
        <p><A href="/sessions">"← Sessions"</A></p>
        <h1>"Session " <code>{id}</code></h1>
        <Gated capability=Capability::Sessions>
            <Problem error/>
            {loaded(resource, move |session: Session| {
                let revoked = session.is_revoked();
                view! {
                    <dl class="facts">
                        <dt>"State"</dt><dd>{session_state(&session)}</dd>
                        <dt>"Subject"</dt><dd>{link("/subjects", Some(session.subject_id.clone()))}</dd>
                        <dt>"Credential"</dt><dd>{session.credential_id.clone().map(|c| view! { <Id id=c/> })}</dd>
                        <dt>"Stage"</dt><dd>{session.stage.clone()}</dd>
                        <dt>"Client"</dt>
                        <dd>
                            {session.client_kind.clone()}
                            {session.oidc_client_id.clone().map(|client| view! {
                                " via " <A href=format!("/clients/{client}")><code>{client.clone()}</code></A>
                            })}
                        </dd>
                        <dt>"OIDC scopes"</dt><dd>{session.oidc_scopes.join(" ")}</dd>
                        <dt>"Methods"</dt><dd>{session.amr.join(", ")}</dd>
                        <dt>"MFA factors verified"</dt><dd>{session.mfa_factors.len()}</dd>
                        <dt>"Flags"</dt><dd>{session.flags.join(", ")}</dd>
                        <dt>"Tenant"</dt><dd>{link("/tenants", session.tenant_id.clone())}</dd>
                        <dt>"Membership"</dt><dd>{link("/memberships", session.membership_id.clone())}</dd>
                        <dt>"Started from"</dt><dd>{link("/sessions", session.parent_session_id.clone())}</dd>
                        <dt>"Impersonated by"</dt><dd>{link("/subjects", session.impersonator_subject_id.clone())}</dd>
                        <dt>"Bound to a DPoP key"</dt><dd>{if session.dpop_jkt.is_some() { "yes" } else { "no" }}</dd>
                        <dt>"Authenticated"</dt><dd>{session.auth_time.clone().map(|at| view! { <Time at/> })}</dd>
                        <dt>"Started"</dt><dd><Time at=session.created_at.clone()/></dd>
                        <dt>"Expires"</dt><dd><Time at=session.expires_at.clone()/></dd>
                    </dl>
                    {(!revoked).then(|| view! { <button class="danger" on:click=revoke>"Revoke…"</button> })}
                }
            })}
        </Gated>
    }
}

/// The filter in words, for the confirmation.
fn describe(filter: &SessionFilter) -> String {
    [
        ("subject", &filter.subject),
        ("credential", &filter.credential),
        ("tenant", &filter.tenant),
        ("membership", &filter.membership),
    ]
    .iter()
    .filter(|(_, value)| !value.trim().is_empty())
    .map(|(name, value)| format!("{name} {}", value.trim()))
    .collect::<Vec<_>>()
    .join(" and ")
}

/// How many active sessions match, said for the confirmation. Konklav lists
/// sessions by subject and credential only, so a filter on a tenant or a
/// membership can't be counted ahead.
async fn count(console: super::console::Console, filter: &SessionFilter) -> String {
    if !filter.tenant.trim().is_empty() || !filter.membership.trim().is_empty() {
        return "Konklav can't count sessions by tenant or membership ahead of revoking them."
            .to_owned();
    }
    match console
        .call::<SessionPage>(endpoints::sessions(filter, true, None))
        .await
    {
        Ok(page) if page.next.is_some() => {
            format!("At least {} active sessions match.", page.sessions.len())
        }
        Ok(page) => match page.sessions.len() {
            1 => "1 active session matches.".to_owned(),
            n => format!("{n} active sessions match."),
        },
        Err(_) => "Konklav couldn't count the matching sessions.".to_owned(),
    }
}

#[component]
fn BulkRevoke() -> impl IntoView {
    let console = use_console();
    let subject = RwSignal::new(String::new());
    let credential = RwSignal::new(String::new());
    let tenant = RwSignal::new(String::new());
    let membership = RwSignal::new(String::new());
    let error = RwSignal::new(None);
    let result = RwSignal::new(None::<usize>);
    let filter = move || SessionFilter {
        session: String::new(),
        subject: subject.get(),
        credential: credential.get(),
        tenant: tenant.get(),
        membership: membership.get(),
    };
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let filter = filter();
        if filter.is_empty() {
            return error.set(Some(invalid_input(
                "Name at least one of subject, credential, tenant or membership.",
            )));
        }
        result.set(None);
        spawn_local(async move {
            let counted = count(console, &filter).await;
            Ask::new(
                format!("Revoke every session with {}?", describe(&filter)),
                format!("{counted} Their access and refresh tokens stop working."),
                "Revoke sessions",
            )
            .with_reason("revoked_by_operator")
            .then(move |reason| {
                let request = endpoints::revoke_sessions(&filter, &reason);
                console.act(request, error, move |revoked: RevokedSessions| {
                    result.set(Some(revoked.revoked.len()));
                });
            });
        });
    };
    view! {
        <h2>"Revoke by filter"</h2>
        <form class="card" on:submit=submit>
            <p class="muted">"Sessions must match every field you fill in."</p>
            <div class="row">
                <Field label="Subject" value=subject/>
                <Field label="Credential" value=credential/>
                <Field label="Tenant" value=tenant placeholder="UUID or root"/>
                <Field label="Membership" value=membership/>
            </div>
            <Problem error/>
            {move || result.get().map(|count| view! { <p class="notice" role="status">{format!("Revoked {count} sessions.")}</p> })}
            <button type="submit" class="danger" disabled=move || filter().is_empty()>"Revoke…"</button>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_are_described_by_what_they_name() {
        let filter = SessionFilter {
            subject: " s1 ".into(),
            tenant: "acme".into(),
            ..SessionFilter::default()
        };
        assert_eq!(describe(&filter), "subject s1 and tenant acme");
    }
}
