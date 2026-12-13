//! The catalog, templates, roles, role assignments, and entitlement
//! explanations.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use serde_json::{Value, json};

use super::common::{
    Ask, Field, Gated, Id, JsonField, Problem, Saved, Time, filled, invalid_input, loaded,
    mirror_url, parse_json, pretty, query_param, reveal, utc_input, with_query,
};
use super::console::use_console;
use crate::api::endpoints;
use crate::api::types::{
    ActionExplanation, Assignment, Contribution, DecisionExplanation, Entitlements, Explanation,
    RegisteredScopePage, Role, Template,
};
use crate::grants::Capability;

#[component]
pub fn Authorization() -> impl IntoView {
    let chosen = Some(query_param("tenant"))
        .filter(|tenant| !tenant.is_empty())
        .unwrap_or_else(|| "root".to_owned());
    let tenant = RwSignal::new(chosen.clone());
    // The tenant whose roles are shown, kept in the URL.
    let shown = RwSignal::new(chosen);
    mirror_url(move || {
        let shown = shown.get();
        with_query(
            "/authz",
            &[("tenant", if shown == "root" { "" } else { &shown })],
        )
    });
    let subject = RwSignal::new(String::new());
    let explained = RwSignal::new(None::<String>);
    view! {
        <h1>"Authorization"</h1>
        <Gated capability=Capability::Authz>
            <h2>"Roles"</h2>
            <Roles tenant shown/>
            <h2>"Templates"</h2>
            <Templates/>
            <h2>"Catalog"</h2>
            <Catalog/>
            <h2>"Explain a subject's entitlements"</h2>
            <form class="filters" on:submit=move |event: SubmitEvent| {
                event.prevent_default();
                explained.set(Some(subject.get_untracked().trim().to_owned()));
            }>
                <Field label="Subject" value=subject placeholder="subject id" required=true/>
                <button type="submit" disabled=move || !filled(&[subject])>"Explain"</button>
            </form>
            {move || explained.get().map(|subject| view! {
                <Explain subject=Signal::stored(subject)/>
            })}
        </Gated>
        <h2>"Registered scopes"</h2>
        <Gated capability=Capability::Scopes>
            <RegisteredScopes/>
        </Gated>
    }
}

/// Lists, records and removes registered scopes.
#[component]
fn RegisteredScopes() -> impl IntoView {
    let console = use_console();
    // Bumped after a change, to list the scopes again.
    let fresh = RwSignal::new(0_u32);
    let kind = RwSignal::new(String::new());
    let id = RwSignal::new(String::new());
    let tenant = RwSignal::new(String::new());
    let containers = RwSignal::new("[]".to_owned());
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let record = move |event: SubmitEvent| {
        event.prevent_default();
        let Ok(containers @ Value::Array(_)) =
            serde_json::from_str::<Value>(&containers.get_untracked())
        else {
            return error.set(Some(invalid_input(
                r#"Containers must be a JSON array, such as [{"kind": "folder", "id": "f1"}]"#,
            )));
        };
        let request = endpoints::record_registered_scope(
            &kind.get_untracked(),
            &id.get_untracked(),
            &tenant.get_untracked(),
            &containers,
        );
        console.save(request, error, saved, move |_: Value| {
            fresh.update(|n| *n += 1);
        });
    };
    let remove = move |_| {
        let (kind, id) = (kind.get_untracked(), id.get_untracked());
        Ask::new(
            format!("Remove registered scope {}/{}?", kind.trim(), id.trim()),
            "Assignments and shares at it stop granting anything. It can be recorded again later, but only in the same tenant.",
            "Remove scope",
        )
        .then(move |_| {
            console.save(endpoints::remove_registered_scope(&kind, &id), error, saved, move |_: Value| {
                fresh.update(|n| *n += 1);
            });
        });
    };
    view! {
        <p class="muted">
            "A registered scope is a relying system's object, such as a project, recorded with the tenant that owns it, "
            "so roles assigned at it and shares of it can be checked."
        </p>
        <ScopeList fresh edit=move |(k, i, t)| {
            kind.set(k);
            id.set(i);
            tenant.set(t);
        }/>
        <form class="card" on:submit=record>
            <div class="row">
                <Field label="Kind" value=kind placeholder="project" required=true/>
                <Field label="Id" value=id placeholder="p-17" required=true/>
                <Field label="Owner tenant" value=tenant placeholder="a UUID or key" required=true/>
            </div>
            <JsonField label="Containing scopes" value=containers rows=2/>
            <Problem error/>
            <div class="row">
                <button type="submit" disabled=move || !filled(&[kind, id, tenant])>"Record"</button>
                <button type="button" class="danger" disabled=move || !filled(&[kind, id]) on:click=remove>"Remove…"</button>
                <Saved saved/>
            </div>
        </form>
    }
}

#[component]
fn Catalog() -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let catalog = LocalResource::new(move || console.call::<Value>(endpoints::catalog()));
    loaded(catalog, move |document: Value| {
        let text = RwSignal::new(pretty(&document));
        let save = move |event: SubmitEvent| {
            event.prevent_default();
            saved.set(false);
            match parse_json(&text.get_untracked(), "catalog") {
                Ok(document) => Ask::new(
                    "Replace the whole catalog?",
                    "The document replaces the catalog as one. Names it no longer declares stop being granted.",
                    "Replace catalog",
                )
                .then(move |_| {
                    console.save(endpoints::put_catalog(document), error, saved, move |_: Value| {
                        catalog.refetch();
                    });
                }),
                Err(failure) => error.set(Some(failure)),
            }
        };
        view! {
            <form class="card" on:submit=save>
                <p class="muted">
                    "Actions, groups, scope kinds, fact keys and session flags, replaced as one document. "
                    "The " <code>"konklav:"</code> " capabilities are built in and can't be declared."
                </p>
                <JsonField label="Catalog document" value=text rows=16/>
                <Problem error/>
                <div class="row">
                    <button type="submit">"Save catalog…"</button>
                    <Saved saved/>
                </div>
            </form>
        }
    })
}

/// Registered scopes by tenant, kind and state, a page at a time.
#[component]
fn ScopeList(
    fresh: RwSignal<u32>,
    edit: impl Fn((String, String, String)) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let console = use_console();
    let tenant = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let state = RwSignal::new("active".to_owned());
    let filter = RwSignal::new((String::new(), String::new(), "active".to_owned()));
    // The pages before this one, by where each starts, so "Back" can
    // return; the last is this page's start.
    let starts = RwSignal::new(Vec::<Option<(String, String)>>::new());
    let page = LocalResource::new(move || {
        fresh.track();
        let (tenant, kind, state) = filter.get();
        let after = starts.with(|starts| starts.last().cloned().flatten());
        console.call::<RegisteredScopePage>(endpoints::registered_scopes(
            &tenant,
            &kind,
            &state,
            after.as_ref().map(|(k, i)| (k.as_str(), i.as_str())),
        ))
    });
    let search = move |event: SubmitEvent| {
        event.prevent_default();
        starts.set(Vec::new());
        filter.set((
            tenant.get_untracked(),
            kind.get_untracked(),
            state.get_untracked(),
        ));
    };
    view! {
        <form class="filters" on:submit=search>
            <Field label="Owner tenant" value=tenant placeholder="any; a UUID or key"/>
            <Field label="Kind" value=kind placeholder="any"/>
            <label class="field">
                <span>"State"</span>
                <select prop:value=move || state.get() on:change=move |ev| state.set(event_target_value(&ev))>
                    <option value="active">"active"</option>
                    <option value="removed">"removed"</option>
                    <option value="">"any"</option>
                </select>
            </label>
            <button type="submit">"List"</button>
        </form>
        {loaded(page, move |page: RegisteredScopePage| {
            let next = page.next.clone();
            if page.scopes.is_empty() {
                return view! { <p class="muted">"No registered scopes match."</p> }.into_any();
            }
            view! {
                <table>
                    <thead><tr><th>"Scope"</th><th>"Owner tenant"</th><th>"Containing scopes"</th><th>"State"</th><th></th></tr></thead>
                    <tbody>
                        {page.scopes.into_iter().map(|scope| {
                            let picked = (scope.kind.clone(), scope.id.clone(), scope.tenant.clone());
                            let containers = scope.containers.iter().map(|c| format!("{}/{}", c.kind, c.id)).collect::<Vec<_>>().join(", ");
                            view! {
                                <tr class:revoked=scope.state == "removed">
                                    <td><code>{format!("{}/{}", scope.kind, scope.id)}</code></td>
                                    <td><Id id=scope.tenant.clone() href=format!("/tenants/{}", scope.tenant)/></td>
                                    <td>{containers}</td>
                                    <td>{scope.state.clone()}</td>
                                    <td><button class="small secondary" on:click=move |_| edit(picked.clone())>"Edit"</button></td>
                                </tr>
                            }
                        }).collect_view()}
                    </tbody>
                </table>
                {next.map(|next| view! {
                    <button class="secondary" on:click=move |_| starts.update(|s| s.push(Some((next.kind.clone(), next.id.clone()))))>"Next"</button>
                })}
            }
            .into_any()
        })}
        {move || (!starts.with(Vec::is_empty)).then(|| view! {
            <button class="link" on:click=move |_| starts.update(|s| { s.pop(); })>"Back"</button>
        })}
    }
}

const TEMPLATE_EXAMPLE: &str = r#"{
  "description": "",
  "metadata": {},
  "policies": [{"action": "project:read", "effect": "allow", "scope_bound": false}]
}"#;

#[component]
fn Templates() -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let key = RwSignal::new(String::new());
    let body = RwSignal::new(TEMPLATE_EXAMPLE.to_owned());
    let saved = RwSignal::new(false);
    let form = NodeRef::<leptos::html::Form>::new();
    let templates =
        LocalResource::new(move || console.call::<Vec<Template>>(endpoints::templates()));
    let save = move |event: SubmitEvent| {
        event.prevent_default();
        match parse_json(&body.get_untracked(), "template") {
            Ok(value) => console.save(
                endpoints::put_template(key.get_untracked().trim(), value),
                error,
                saved,
                move |_: Value| templates.refetch(),
            ),
            Err(failure) => error.set(Some(failure)),
        }
    };
    view! {
        {loaded(templates, move |templates: Vec<Template>| {
            if templates.is_empty() {
                return view! { <p class="muted">"No templates."</p> }.into_any();
            }
            view! {
                <table>
                    <thead><tr><th>"Template"</th><th>"Description"</th><th>"Policies"</th><th>"Updated"</th><th></th></tr></thead>
                    <tbody>
                        {templates.into_iter().map(|template| {
                            let edit_key = template.key.clone();
                            let edit_body = pretty(&json!({
                                "description": template.description,
                                "metadata": template.metadata,
                                "policies": template.policies,
                            }));
                            view! {
                                <tr>
                                    <td><code>{template.key.clone()}</code></td>
                                    <td>{template.description.clone()}</td>
                                    <td>{policy_summary(&template.policies)}</td>
                                    <td><Time at=template.updated_at.clone()/></td>
                                    <td><button class="small secondary" on:click=move |_| {
                                        key.set(edit_key.clone());
                                        body.set(edit_body.clone());
                                        saved.set(false);
                                        reveal(form);
                                    }>"Edit"</button></td>
                                </tr>
                            }
                        }).collect_view()}
                    </tbody>
                </table>
            }
            .into_any()
        })}
        <form class="card" node_ref=form on:submit=save>
            <p class="muted">"Saving a key that exists replaces that template. Its metadata is part of the document."</p>
            <Field label="Key" value=key placeholder="reader" required=true/>
            <JsonField label="Template" value=body rows=8/>
            <Problem error/>
            <div class="row">
                <button type="submit" disabled=move || !filled(&[key])>"Save template"</button>
                <Saved saved/>
            </div>
        </form>
    }
}

const ROLE_EXAMPLE: &str = r#"{
  "template": null,
  "priority": 0,
  "metadata": {},
  "policies": [{"action": "project:read", "effect": "allow", "scope_bound": false}]
}"#;

/// `action (effect)` for each policy.
fn policy_summary(policies: &Value) -> String {
    policies
        .as_array()
        .map(|policies| {
            policies
                .iter()
                .map(|policy| {
                    let action = policy["action"].as_str().unwrap_or("?");
                    match policy["effect"].as_str() {
                        Some("deny") => format!("deny {action}"),
                        _ => action.to_owned(),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

#[component]
fn Roles(tenant: RwSignal<String>, shown: RwSignal<String>) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let saved = RwSignal::new(false);
    let form = NodeRef::<leptos::html::Form>::new();
    let key = RwSignal::new(String::new());
    let body = RwSignal::new(ROLE_EXAMPLE.to_owned());
    let roles =
        LocalResource::new(move || console.call::<Vec<Role>>(endpoints::roles(&shown.get())));
    let show = move |event: SubmitEvent| {
        event.prevent_default();
        shown.set(tenant.get_untracked().trim().to_owned());
    };
    let save = move |event: SubmitEvent| {
        event.prevent_default();
        match parse_json(&body.get_untracked(), "role") {
            Ok(value) => console.save(
                endpoints::put_role(&shown.get_untracked(), key.get_untracked().trim(), value),
                error,
                saved,
                move |_: Value| roles.refetch(),
            ),
            Err(failure) => error.set(Some(failure)),
        }
    };
    let delete = move |role: String| {
        Ask::new(
            format!("Delete role {role}?"),
            "Its assignments go with it, and whatever they granted stops at once.",
            "Delete role",
        )
        .then(move |_| {
            console.act(
                endpoints::delete_role(&shown.get_untracked(), &role),
                error,
                move |_: Value| roles.refetch(),
            );
        });
    };
    view! {
        <form class="filters" on:submit=show>
            <Field label="Tenant" value=tenant placeholder="UUID, key or root" required=true/>
            <button type="submit" disabled=move || !filled(&[tenant])>"Show roles"</button>
        </form>
        {move || (shown.get() == "root").then(|| view! {
            <p class="muted">"Roles of the root tenant are global roles; they're assigned to subjects directly, and only they can grant " <code>"konklav:"</code> " capabilities. Roles whose keys start with " <code>"konklav."</code> " are built in: Konklav defines them, and they can be assigned but not changed."</p>
        })}
        {loaded(roles, move |roles: Vec<Role>| {
            if roles.is_empty() {
                return view! { <p class="muted">"No roles in this tenant."</p> }.into_any();
            }
            view! {
                <table>
                    <thead><tr><th>"Role"</th><th>"Template"</th><th>"Priority"</th><th>"Policies"</th><th>"Updated"</th><th></th></tr></thead>
                    <tbody>
                        {roles.into_iter().map(|role| {
                            let edit_key = role.key.clone();
                            let delete_key = role.key.clone();
                            let edit_body = pretty(&json!({
                                "template": role.template,
                                "priority": role.priority,
                                "metadata": role.metadata,
                                "policies": role.policies,
                            }));
                            view! {
                                <tr>
                                    <td><code>{role.key.clone()}</code></td>
                                    <td>{role.template.clone()}</td>
                                    <td>{role.priority}</td>
                                    <td>{policy_summary(&role.policies)}</td>
                                    <td><Time at=role.updated_at.clone()/></td>
                                    <td class="actions">
                                        {if role.builtin {
                                            view! { <span class="muted">"built in"</span> }.into_any()
                                        } else {
                                            view! {
                                                <button class="small secondary" on:click=move |_| {
                                                    key.set(edit_key.clone());
                                                    body.set(edit_body.clone());
                                                    saved.set(false);
                                                    reveal(form);
                                                }>"Edit"</button>
                                                <button class="small danger" on:click=move |_| delete(delete_key.clone())>"Delete…"</button>
                                            }
                                            .into_any()
                                        }}
                                    </td>
                                </tr>
                            }
                        }).collect_view()}
                    </tbody>
                </table>
            }
            .into_any()
        })}
        <form class="card" node_ref=form on:submit=save>
            <p class="muted">"In tenant " <code>{shown}</code> ". Saving a key that exists replaces that role; its own policies override its template's, action by action. Its metadata is part of the document."</p>
            <Field label="Key" value=key placeholder="editor" required=true/>
            <JsonField label="Role" value=body rows=8/>
            <Problem error/>
            <div class="row">
                <button type="submit" disabled=move || !filled(&[key])>"Save role"</button>
                <Saved saved/>
            </div>
        </form>
    }
}

/// Where an assignment applies: everywhere for global ones, otherwise
/// tenant-wide or at its scope.
fn scope_label(assignment: &Assignment) -> String {
    match &assignment.scope {
        _ if assignment.target.kind == "subject" => "global".to_owned(),
        Some(scope) => format!("{}/{}", scope.kind, scope.id),
        None => "tenant-wide".to_owned(),
    }
}

/// Role keys by role id, to name assignments.
fn role_key(roles: &[Role], id: &str) -> String {
    roles
        .iter()
        .find(|role| role.id == id)
        .map_or_else(|| id.to_owned(), |role| role.key.clone())
}

/// A subject's global role assignments.
#[component]
pub fn GlobalAssignments(subject: Signal<String>) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let role = RwSignal::new(String::new());
    let data = LocalResource::new(move || async move {
        let assignments = console
            .call::<Vec<Assignment>>(endpoints::global_assignments(&subject.get()))
            .await?;
        let roles = console.call::<Vec<Role>>(endpoints::roles("root")).await?;
        Ok((assignments, roles))
    });
    let assign = move |event: SubmitEvent| {
        event.prevent_default();
        console.act(
            endpoints::assign_global_role(&subject.get_untracked(), &role.get_untracked()),
            error,
            move |_: Value| {
                role.set(String::new());
                data.refetch();
            },
        );
    };
    let unassign = move |id: String| {
        Ask::new(
            "Remove this global assignment?",
            "What the role granted stops at once. One managed by an identity provider comes back at the subject's next login through it.",
            "Remove assignment",
        )
        .then(move |_| {
            console.act(endpoints::unassign(&id), error, move |_: Value| {
                data.refetch();
            });
        });
    };
    view! {
        <Problem error/>
        {loaded(data, move |(assignments, roles): (Vec<Assignment>, Vec<Role>)| {
            let options = roles.iter().map(|r| view! { <option value=r.key.clone()>{r.key.clone()}</option> }).collect_view();
            view! {
                <AssignmentTable assignments roles unassign/>
                <form class="card row" on:submit=assign>
                    <label class="field">
                        <span>"Global role"</span>
                        <select prop:value=move || role.get() on:change=move |ev| role.set(event_target_value(&ev))>
                            <option value="">"choose…"</option>
                            {options}
                        </select>
                    </label>
                    <button type="submit" disabled=move || !filled(&[role])>"Assign"</button>
                </form>
            }
        })}
    }
}

/// A membership's role assignments, in its tenant.
#[component]
pub fn MembershipAssignments(
    membership: Signal<String>,
    tenant: String,
    assignments: Vec<Assignment>,
    reload: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let role = RwSignal::new(String::new());
    let scope_kind = RwSignal::new(String::new());
    let scope_id = RwSignal::new(String::new());
    let tenant = StoredValue::new(tenant);
    let roles = LocalResource::new(move || {
        console.call::<Vec<Role>>(endpoints::roles(&tenant.get_value()))
    });
    let assignments = StoredValue::new(assignments);
    let assign = move |event: SubmitEvent| {
        event.prevent_default();
        let request = endpoints::assign_membership_role(
            &membership.get_untracked(),
            &role.get_untracked(),
            &scope_kind.get_untracked(),
            &scope_id.get_untracked(),
        );
        console.act(request, error, move |_: Value| reload());
    };
    let unassign = move |id: String| {
        Ask::new(
            "Remove this role assignment?",
            "What the role granted through this membership stops at once.",
            "Remove assignment",
        )
        .then(move |_| {
            console.act(endpoints::unassign(&id), error, move |_: Value| reload());
        });
    };
    view! {
        <Problem error/>
        {loaded(roles, move |roles: Vec<Role>| {
            let options = roles.iter().map(|r| view! { <option value=r.key.clone()>{r.key.clone()}</option> }).collect_view();
            view! {
                <AssignmentTable assignments=assignments.get_value() roles unassign/>
                <form class="card row" on:submit=assign>
                    <label class="field">
                        <span>"Role"</span>
                        <select prop:value=move || role.get() on:change=move |ev| role.set(event_target_value(&ev))>
                            <option value="">"choose…"</option>
                            {options}
                        </select>
                    </label>
                    <Field label="Scope kind" value=scope_kind placeholder="tenant-wide if blank"/>
                    <Field label="Scope id" value=scope_id/>
                    <button type="submit" disabled=move || !filled(&[role])>"Assign"</button>
                </form>
            }
        })}
    }
}

#[component]
fn AssignmentTable(
    assignments: Vec<Assignment>,
    roles: Vec<Role>,
    unassign: impl Fn(String) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    if assignments.is_empty() {
        return view! { <p class="muted">"No assignments."</p> }.into_any();
    }
    view! {
        <table>
            <thead><tr><th>"Role"</th><th>"Scope"</th><th>"Managed by"</th><th>"Assigned"</th><th></th></tr></thead>
            <tbody>
                {assignments.into_iter().map(|assignment| {
                    let id = assignment.id.clone();
                    view! {
                        <tr>
                            <td><code>{role_key(&roles, &assignment.role_id)}</code></td>
                            <td>{scope_label(&assignment)}</td>
                            <td>{assignment.managed_by.clone()}</td>
                            <td><Time at=assignment.created_at.clone()/></td>
                            <td><button class="small danger" on:click=move |_| unassign(id.clone())>"Remove…"</button></td>
                        </tr>
                    }
                }).collect_view()}
            </tbody>
        </table>
    }
    .into_any()
}

/// A subject's compiled entitlements in a tenant, and why it has (or
/// lacks) an action.
#[component]
pub fn Explain(subject: Signal<String>) -> impl IntoView {
    let console = use_console();
    let tenant = RwSignal::new(String::new());
    let action = RwSignal::new(String::new());
    let shown = RwSignal::new(None::<String>);
    let asked = RwSignal::new(None::<(String, String)>);
    let entitlements = LocalResource::new(move || {
        let tenant = shown.get().unwrap_or_default();
        console.call::<Entitlements>(endpoints::entitlements(&subject.get(), &tenant))
    });
    let explanation = LocalResource::new(move || async move {
        match asked.get() {
            Some((tenant, action)) => console
                .call::<Explanation>(endpoints::explain(&subject.get(), &tenant, &action))
                .await
                .map(Some),
            None => Ok(None),
        }
    });
    let show = move |event: SubmitEvent| {
        event.prevent_default();
        shown.set(Some(tenant.get_untracked()));
    };
    let explain = move |event: SubmitEvent| {
        event.prevent_default();
        asked.set(Some((
            tenant.get_untracked(),
            action.get_untracked().trim().to_owned(),
        )));
    };
    view! {
        <form class="filters" on:submit=show>
            <Field label="Tenant" value=tenant placeholder="global only if blank"/>
            <button type="submit">"Show entitlements"</button>
        </form>
        <h3>"Entitlement set"</h3>
        {loaded(entitlements, |entitlements: Entitlements| view! { <EntitlementView entitlements/> })}
        <form class="filters" on:submit=explain>
            <Field label="Action" value=action placeholder="project:read" required=true/>
            <button type="submit" disabled=move || !filled(&[action])>"Explain action"</button>
        </form>
        {loaded(explanation, |explanation: Option<Explanation>| explanation.map(|explanation| view! { <ExplanationView explanation/> }))}
        <h3>"Explain a decision"</h3>
        <ExplainDecision subject tenant=tenant.into()/>
    }
}

/// Requirements for `actions` (comma-separated) tenant-wide, or at a scope
/// when `id` is given, of another tenant when `owner` is.
fn decision_requirements(kind: &str, id: &str, owner: &str, actions: &str) -> Value {
    let actions: Vec<&str> = actions
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .collect();
    if id.trim().is_empty() {
        return json!({"tenant": actions});
    }
    let mut scope = json!({"kind": kind.trim(), "id": id.trim(), "actions": actions});
    if !owner.trim().is_empty() {
        scope["tenant"] = json!(owner.trim());
    }
    json!({"scopes": [scope]})
}

/// Why the subject would be allowed or denied actions, optionally for one
/// of its sessions, or as of a past time when history is enabled.
#[component]
fn ExplainDecision(subject: Signal<String>, tenant: Signal<String>) -> impl IntoView {
    let console = use_console();
    let actions = RwSignal::new(String::new());
    let kind = RwSignal::new("project".to_owned());
    let id = RwSignal::new(String::new());
    let owner = RwSignal::new(String::new());
    let session = RwSignal::new(String::new());
    let at = RwSignal::new(String::new());
    let asked = RwSignal::new(None::<(String, String, String, Value)>);
    let explanation = LocalResource::new(move || async move {
        match asked.get() {
            Some((tenant, session, at, requirements)) => console
                .call::<DecisionExplanation>(endpoints::explain_decision(
                    &subject.get(),
                    &tenant,
                    &session,
                    &at,
                    &requirements,
                ))
                .await
                .map(Some),
            None => Ok(None),
        }
    });
    let explain = move |event: SubmitEvent| {
        event.prevent_default();
        asked.set(Some((
            tenant.get_untracked(),
            session.get_untracked(),
            utc_input(&at.get_untracked()),
            decision_requirements(
                &kind.get_untracked(),
                &id.get_untracked(),
                &owner.get_untracked(),
                &actions.get_untracked(),
            ),
        )));
    };
    view! {
        <form class="filters" on:submit=explain>
            <Field label="Actions" value=actions placeholder="document:read, document:write" required=true/>
            <Field label="Scope kind" value=kind placeholder="project"/>
            <Field label="Scope id" value=id placeholder="tenant-wide if blank"/>
            <Field label="Owner tenant" value=owner placeholder="this tenant if blank"/>
            <Field label="Session" value=session placeholder="no authentication checks if blank"/>
            <Field label="As of (UTC; now if blank)" value=at kind="datetime-local"/>
            <button type="submit" disabled=move || !filled(&[actions])>"Explain decision"</button>
        </form>
        {loaded(explanation, |explanation: Option<DecisionExplanation>| explanation.map(|explanation| view! { <DecisionView explanation/> }))}
    }
}

#[component]
fn DecisionView(explanation: DecisionExplanation) -> impl IntoView {
    let verdict = if explanation.allowed {
        "Allowed."
    } else {
        "Denied."
    };
    view! {
        <p class="notice">{verdict}</p>
        <ul>
            {explanation.checks.into_iter().map(|check| view! {
                <li class:revoked=!check.passed>
                    {if check.passed { "✓ " } else { "✗ " }}{check.message}
                </li>
            }).collect_view()}
        </ul>
        {explanation.actions.into_iter().map(|action: ActionExplanation| view! {
            <p class:revoked=!action.granted>
                <code>{action.action.clone()}</code>" at "{action.level.clone()}
                {action.owner_tenant.clone().map(|owner| view! { " of tenant "<Id id=owner/> })}
                ": "{action.message.clone()}
            </p>
            <Contributions contributions=action.contributions/>
        }).collect_view()}
    }
}

#[component]
fn EntitlementView(entitlements: Entitlements) -> impl IntoView {
    let chips = |actions: Vec<String>| {
        if actions.is_empty() {
            view! { <span class="muted">"none"</span> }.into_any()
        } else {
            actions
                .into_iter()
                .map(|a| view! { <code class="chip">{a}</code> })
                .collect_view()
                .into_any()
        }
    };
    view! {
        <dl class="facts">
            <dt>"Global"</dt><dd>{chips(entitlements.global)}</dd>
            <dt>"Tenant-wide"</dt><dd>{chips(entitlements.tenant)}</dd>
            {entitlements.scoped.into_iter().map(|scoped| view! {
                <dt>{format!("{}/", scoped.kind)}<Id id=scoped.id.clone()/></dt>
                <dd>{chips(scoped.actions)}</dd>
            }).collect_view()}
        </dl>
    }
}

#[component]
fn ExplanationView(explanation: Explanation) -> impl IntoView {
    let granted = if explanation.granted_at.is_empty() {
        format!("{} is not granted anywhere.", explanation.action)
    } else {
        format!(
            "{} is granted at: {}.",
            explanation.action,
            explanation.granted_at.join(", ")
        )
    };
    view! {
        <p class="notice">{granted}</p>
        <Contributions contributions=explanation.contributions/>
    }
}

/// The policies bearing on an action.
#[component]
fn Contributions(contributions: Vec<Contribution>) -> impl IntoView {
    view! {
        {(!contributions.is_empty()).then(|| view! {
            <table>
                <thead><tr><th>"Assignment"</th><th>"Level"</th><th>"Policy"</th><th>"Effect"</th><th>"Priority"</th><th>"From template"</th></tr></thead>
                <tbody>
                    {contributions.into_iter().map(|c| view! {
                        <tr class:revoked=c.effect == "deny">
                            <td><Id id=c.assignment.clone()/></td>
                            <td>{c.level.clone()}</td>
                            <td><code>{c.policy.clone()}</code></td>
                            <td>{c.effect.clone()}</td>
                            <td>{c.priority}</td>
                            <td>{if c.from_template { "yes" } else { "no" }}</td>
                        </tr>
                    }).collect_view()}
                </tbody>
            </table>
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_requirements_are_tenant_wide_or_at_a_scope() {
        assert_eq!(
            decision_requirements("project", "", "", "document:read, document:write"),
            json!({"tenant": ["document:read", "document:write"]})
        );
        assert_eq!(
            decision_requirements("project", " p1 ", "", "document:read"),
            json!({"scopes": [{"kind": "project", "id": "p1", "actions": ["document:read"]}]})
        );
        assert_eq!(
            decision_requirements("project", "p-17", "t-1", "document:read"),
            json!({"scopes": [{"kind": "project", "id": "p-17", "tenant": "t-1", "actions": ["document:read"]}]})
        );
    }

    #[test]
    fn policies_summarise_as_actions_with_denies_marked() {
        let policies = json!([
            {"action": "project:read", "effect": "allow"},
            {"action": "document:delete", "effect": "deny"},
        ]);
        assert_eq!(
            policy_summary(&policies),
            "project:read, deny document:delete"
        );
        assert_eq!(policy_summary(&json!(null)), "");
    }

    #[test]
    fn global_assignments_apply_everywhere() {
        let mut assignment: Assignment = serde_json::from_value(json!({
            "id": "a1", "role_id": "r1", "target": {"type": "subject", "id": "s1"},
            "scope": null, "managed_by": null, "created_at": "2026-10-18T00:00:00Z",
        }))
        .unwrap();
        assert_eq!(scope_label(&assignment), "global");
        assignment.target.kind = "membership".into();
        assert_eq!(scope_label(&assignment), "tenant-wide");
        assignment.scope = Some(crate::api::types::Scope {
            kind: "project".into(),
            id: "p1".into(),
        });
        assert_eq!(scope_label(&assignment), "project/p1");
    }

    #[test]
    fn examples_are_valid_json() {
        for example in [ROLE_EXAMPLE, TEMPLATE_EXAMPLE] {
            assert!(serde_json::from_str::<Value>(example).is_ok());
        }
    }
}
