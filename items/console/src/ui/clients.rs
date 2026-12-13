//! OIDC clients of Konklav's OpenID provider.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::NavigateOptions;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map};
use serde_json::Value;

use super::common::{
    Ask, Field, Gated, JsonField, Problem, Saved, Secret, Time, filled, loaded, parse_json, pretty,
};
use super::console::use_console;
use super::metadata::MetadataPanel;
use crate::api::endpoints::{self, Owner};
use crate::api::types::{NewClientSecret, OidcClient};
use crate::grants::Capability;

const CLIENT_EXAMPLE: &str = r#"{
  "kind": "confidential",
  "redirect_uris": ["https://app.example/callback"],
  "scopes": ["openid"],
  "audience": "app"
}"#;

#[component]
pub fn Clients() -> impl IntoView {
    view! {
        <h1>"OIDC clients"</h1>
        <Gated capability=Capability::Clients>
            <ClientList/>
            <RegisterClient/>
        </Gated>
    }
}

#[component]
fn ClientList() -> impl IntoView {
    let console = use_console();
    let clients =
        LocalResource::new(move || console.call::<Vec<OidcClient>>(endpoints::oidc_clients()));
    loaded(clients, move |clients: Vec<OidcClient>| {
        if clients.is_empty() {
            return view! { <p class="muted">"No clients are registered."</p> }.into_any();
        }
        view! {
            <table>
                <thead><tr><th>"Client"</th><th>"Kind"</th><th>"Audience"</th><th>"Redirect URIs"</th><th>"Secret"</th><th>"State"</th></tr></thead>
                <tbody>
                    {clients.into_iter().map(|client| {
                        let disabled = client.disabled_at.clone();
                        let off = disabled.is_some();
                        let secret = secret_state(&client);
                        view! {
                            <tr class:revoked=off>
                                <td><A href=format!("/clients/{}", client.id)><code>{client.id.clone()}</code></A></td>
                                <td>{client.kind.clone()}</td>
                                <td><code>{client.audience.clone()}</code></td>
                                <td>{client.redirect_uris.join(" ")}</td>
                                <td>{secret}</td>
                                <td>{disabled.map_or_else(|| view! { "enabled" }.into_any(), |at| view! { "disabled " <Time at/> }.into_any())}</td>
                            </tr>
                        }
                    }).collect_view()}
                </tbody>
            </table>
        }
        .into_any()
    })
}

/// Whether a client has a secret, which only confidential clients need.
fn secret_state(client: &OidcClient) -> &'static str {
    match (client.has_secret, client.kind == "confidential") {
        (true, _) => "set",
        (false, true) => "none yet",
        (false, false) => "—",
    }
}

#[component]
fn RegisterClient() -> impl IntoView {
    let console = use_console();
    let navigate = use_navigate();
    let error = RwSignal::new(None);
    let id = RwSignal::new(String::new());
    let definition = RwSignal::new(CLIENT_EXAMPLE.to_owned());
    let save = move |event: SubmitEvent| {
        event.prevent_default();
        let client = id.get_untracked().trim().to_owned();
        let navigate = navigate.clone();
        match parse_json(&definition.get_untracked(), "definition") {
            Ok(value) => console.act(
                endpoints::put_oidc_client(&client, value),
                error,
                move |_: Value| navigate(&format!("/clients/{client}"), NavigateOptions::default()),
            ),
            Err(failure) => error.set(Some(failure)),
        }
    };
    view! {
        <h2>"Register a client"</h2>
        <form class="card" on:submit=save>
            <p class="muted">
                "A new confidential client has no secret until you issue one on its page. "
                "Registering an id that exists replaces its registration."
            </p>
            <Field label="Client id" value=id placeholder="app" required=true/>
            <JsonField label="Definition" value=definition rows=10/>
            <Problem error/>
            <button type="submit" disabled=move || !filled(&[id])>"Register client"</button>
        </form>
    }
}

#[component]
pub fn ClientPage() -> impl IntoView {
    let console = use_console();
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    let error = RwSignal::new(None);
    let secret = RwSignal::new(None::<(String, String)>);
    // Outlives the reload after saving, which builds the form anew.
    let saved = RwSignal::new(false);
    let resource =
        LocalResource::new(move || console.call::<OidcClient>(endpoints::oidc_client(&id.get())));
    let rotate = move |_| {
        let client = id.get_untracked();
        Ask::new(
            format!("Issue a new secret for {client}?"),
            "The current secret stops working at once. The new one is shown only once.",
            "Issue secret",
        )
        .then(move |_| {
            let label = format!("The client secret of {client}");
            console.act(
                endpoints::new_client_secret(&client),
                error,
                move |new: NewClientSecret| {
                    secret.set(Some((label, new.client_secret)));
                    resource.refetch();
                },
            );
        });
    };
    let disable = move |_| {
        let client = id.get_untracked();
        Ask::new(
            format!("Disable {client}?"),
            "Its sessions end and it can't sign anyone in. Saving its registration again re-enables it.",
            "Disable client",
        )
        .then(move |_| {
            console.act(
                endpoints::disable_oidc_client(&client),
                error,
                move |_: Value| resource.refetch(),
            );
        });
    };
    view! {
        <p><A href="/clients">"← OIDC clients"</A></p>
        <h1>"OIDC client " <code>{id}</code></h1>
        <Gated capability=Capability::Clients>
            <Problem error/>
            {move || secret.get().map(|(label, value)| view! { <Secret label value/> })}
            {loaded(resource, move |client: OidcClient| {
                let confidential = client.kind == "confidential";
                let disabled = client.disabled_at.clone();
                view! {
                    <dl class="facts">
                        <dt>"Kind"</dt><dd>{client.kind.clone()}</dd>
                        <dt>"Audience"</dt><dd><code>{client.audience.clone()}</code></dd>
                        <dt>"Redirect URIs"</dt><dd>{client.redirect_uris.join(" ")}</dd>
                        <dt>"Secret"</dt><dd>{secret_state(&client)}</dd>
                        <dt>"State"</dt>
                        <dd>{disabled.clone().map_or_else(|| view! { "enabled" }.into_any(), |at| view! { "disabled " <Time at/> }.into_any())}</dd>
                    </dl>
                    <div class="row">
                        {confidential.then(|| view! { <button class="secondary" on:click=rotate>"Issue a new secret…"</button> })}
                        {disabled.is_none().then(|| view! { <button class="danger" on:click=disable>"Disable…"</button> })}
                    </div>
                    <EditClient client=client.clone() reload=move || resource.refetch() saved/>
                    <MetadataPanel owner=Owner::OidcClient(client.id.clone()) metadata=client.metadata.clone() etag=client.metadata_etag.clone()/>
                }
            })}
        </Gated>
    }
}

#[component]
fn EditClient(
    client: OidcClient,
    reload: impl Fn() + Copy + 'static,
    saved: RwSignal<bool>,
) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let mut definition = client.definition();
    // Metadata has its own panel and its own way of saving.
    if let Some(fields) = definition.as_object_mut() {
        fields.remove("metadata");
    }
    let text = RwSignal::new(pretty(&definition));
    let id = StoredValue::new(client.id);
    let save = move |event: SubmitEvent| {
        event.prevent_default();
        let mut value = match parse_json(&text.get_untracked(), "definition") {
            Ok(value) => value,
            Err(failure) => return error.set(Some(failure)),
        };
        // A registration replaces the metadata too, so it goes along as it
        // stands now, whatever the panel saved since this page loaded.
        spawn_local(async move {
            let id = id.get_value();
            match console
                .call::<OidcClient>(endpoints::oidc_client(&id))
                .await
            {
                Ok(current) => {
                    value["metadata"] = current.metadata;
                    console.save(
                        endpoints::put_oidc_client(&id, value),
                        error,
                        saved,
                        move |_: Value| reload(),
                    );
                }
                Err(failure) => error.set(Some(failure)),
            }
        });
    };
    view! {
        <h2>"Registration"</h2>
        <form class="card" on:submit=save>
            <p class="muted">"Saving replaces the registration, and enables the client again if it was disabled."</p>
            <JsonField label="Definition" value=text rows=10/>
            <Problem error/>
            <div class="row">
                <button type="submit">"Save registration"</button>
                <Saved saved/>
            </div>
        </form>
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_example_is_valid_json() {
        assert!(serde_json::from_str::<serde_json::Value>(super::CLIENT_EXAMPLE).is_ok());
    }
}
