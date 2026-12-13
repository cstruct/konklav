//! The console's frame: signing in, navigation and routes.

use leptos::prelude::*;
use leptos_router::components::{A, Route, Router, Routes};
use leptos_router::hooks::use_location;
use leptos_router::path;

use super::common::{ConfirmDialog, Id, Loading, Mark};
use super::console::{Console, Phase, use_console};
use super::{
    access_requests, audit, authz, batch, clients, home, invites, keys, passkeys, sessions, shares,
    sign_in, subjects, tenants,
};
use crate::grants::Capability;

/// Where the operator's colour scheme choice is kept: `light`, `dark`, or
/// absent to follow the system.
const THEME_KEY: &str = "konklav-console:theme";

fn storage() -> Option<web_sys::Storage> {
    window().local_storage().ok().flatten()
}

/// Applies a colour scheme choice to the page, as `data-theme` on `<html>`.
fn apply_theme(theme: &str) {
    if let Some(root) = document().document_element() {
        let _ = match theme {
            "light" | "dark" => root.set_attribute("data-theme", theme),
            _ => root.remove_attribute("data-theme"),
        };
    }
}

#[component]
pub fn App() -> impl IntoView {
    let console = Console::new();
    provide_context(console);
    console.restore();
    if let Some(theme) = storage().and_then(|storage| storage.get_item(THEME_KEY).ok().flatten()) {
        apply_theme(&theme);
    }
    view! {
        <ConfirmDialog/>
        <Router>
            {move || match (console.phase.get(), console.signed_in()) {
                (Phase::Restoring, _) => view! { <main class="center"><Loading/></main> }.into_any(),
                (Phase::Ready, false) => view! { <sign_in::SignIn/> }.into_any(),
                (Phase::Ready, true) => view! { <Shell/> }.into_any(),
            }}
        </Router>
    }
}

#[component]
fn Shell() -> impl IntoView {
    let console = use_console();
    let who = move || match console.subject() {
        Some(subject) => {
            view! { "Signed in as " <Id id=subject.clone() href=format!("/subjects/{subject}")/> }
                .into_any()
        }
        None => view! { <span class="warning">"Bootstrap token"</span> }.into_any(),
    };
    // On a narrow screen the navigation is a menu, closed after each move.
    let menu = RwSignal::new(false);
    let location = use_location();
    Effect::new(move |_| {
        location.pathname.track();
        menu.set(false);
    });
    view! {
        <header class="top">
            <A href="/" attr:class="brand"><Mark size=26/> "konklav" <span>"console"</span></A>
            <button
                class="menu secondary small"
                aria-expanded=move || menu.get().to_string()
                aria-controls="navigation"
                on:click=move |_| menu.update(|open| *open = !*open)
            >"Menu"</button>
            <span class="who">{who}</span>
            <ThemeChoice/>
            <A href="/passkeys" attr:class="link">"Passkeys"</A>
            <button class="link" on:click=move |_| console.sign_out()>"Sign out"</button>
        </header>
        <div class="layout">
            <nav id="navigation" class="side" class:open=menu aria-label="Areas">
                <NavLink href="/subjects" label="Subjects" capability=Capability::Subjects/>
                <NavLink href="/tenants" label="Tenants" capability=Capability::Tenants/>
                <NavLink href="/access-requests" label="Access requests" capability=Capability::Tenants/>
                <NavLink href="/authz" label="Authorization" capability=Capability::Authz/>
                <NavLink href="/sessions" label="Sessions" capability=Capability::Sessions/>
                <NavLink href="/invites" label="Invites" capability=Capability::Invites/>
                <NavLink href="/clients" label="OIDC clients" capability=Capability::Clients/>
                <NavLink href="/keys" label="Signing keys" capability=Capability::Keys/>
                <NavLink href="/audit" label="Audit log" capability=Capability::Audit/>
                <A href="/batch">"Batch"</A>
            </nav>
            <main class="page">
                <Routes fallback=|| view! { <p>"There's no such page."</p> }>
                    <Route path=path!("/") view=home::Home/>
                    <Route path=path!("/subjects") view=subjects::Subjects/>
                    <Route path=path!("/subjects/:id") view=subjects::SubjectPage/>
                    <Route path=path!("/tenants") view=tenants::Tenants/>
                    <Route path=path!("/tenants/:id") view=tenants::TenantPage/>
                    <Route path=path!("/memberships/:id") view=tenants::MembershipPage/>
                    <Route path=path!("/shares/:id") view=shares::SharePage/>
                    <Route path=path!("/access-requests") view=access_requests::AccessRequests/>
                    <Route path=path!("/access-requests/:id") view=access_requests::AccessRequestPage/>
                    <Route path=path!("/authz") view=authz::Authorization/>
                    <Route path=path!("/sessions") view=sessions::Sessions/>
                    <Route path=path!("/sessions/:id") view=sessions::SessionPage/>
                    <Route path=path!("/invites") view=invites::Invites/>
                    <Route path=path!("/invites/:id") view=invites::InvitePage/>
                    <Route path=path!("/clients") view=clients::Clients/>
                    <Route path=path!("/clients/:id") view=clients::ClientPage/>
                    <Route path=path!("/keys") view=keys::Keys/>
                    <Route path=path!("/batch") view=batch::Batch/>
                    <Route path=path!("/audit") view=audit::Audit/>
                    <Route path=path!("/passkeys") view=passkeys::Passkeys/>
                </Routes>
            </main>
        </div>
    }
}

/// Light, dark, or the system's colour scheme, remembered in this browser.
#[component]
fn ThemeChoice() -> impl IntoView {
    let chosen = storage()
        .and_then(|storage| storage.get_item(THEME_KEY).ok().flatten())
        .unwrap_or_else(|| "system".to_owned());
    let change = move |event| {
        let theme = event_target_value(&event);
        if let Some(storage) = storage() {
            let _ = match theme.as_str() {
                "light" | "dark" => storage.set_item(THEME_KEY, &theme),
                _ => storage.remove_item(THEME_KEY),
            };
        }
        apply_theme(&theme);
    };
    view! {
        <label class="theme">
            <span class="visually-hidden">"Colour scheme"</span>
            <select prop:value=chosen on:change=change>
                <option value="system">"System theme"</option>
                <option value="light">"Light"</option>
                <option value="dark">"Dark"</option>
            </select>
        </label>
    }
}

/// A navigation link that marks areas the operator can't use.
#[component]
fn NavLink(href: &'static str, label: &'static str, capability: Capability) -> impl IntoView {
    let console = use_console();
    view! {
        <A href=href>
            {label}
            {move || {
                (!console.allows(capability))
                    .then(|| view! {
                        <span class="lock" title=format!("Needs {}", capability.action())>
                            "no access"
                            <span class="visually-hidden">{format!(": needs {}", capability.action())}</span>
                        </span>
                    })
            }}
        </A>
    }
}
