//! Subjects, their credentials, sessions, global assignments and
//! entitlements.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos_router::NavigateOptions;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map};
use serde_json::{Value, json};

use super::authz::{Explain, GlobalAssignments};
use super::common::{
    Ask, Field, Gated, Id, Problem, Saved, Secret, Time, filled, invalid_input, loaded,
    looks_like_id, mirror_url, pretty, query_param, save_file, timestamp, utc_field, utc_input,
    with_query,
};
use super::console::use_console;
use super::metadata::MetadataPanel;
use super::sessions::SessionList;
use crate::api::endpoints::{self, Owner, SessionFilter, list};
use crate::api::types::{
    CreatedCredential, Credential, RotatedSlot, Subject, SubjectDetail, SubjectPage,
};
use crate::grants::{CONTROL_ALL, Capability};
use crate::ids::new_id;

#[component]
pub fn Subjects() -> impl IntoView {
    view! {
        <h1>"Subjects"</h1>
        <Gated capability=Capability::Subjects>
            <SubjectSearch/>
            <CreateSubject/>
        </Gated>
    }
}

/// The search form. What it searches for, and the page shown, are kept in
/// the URL; a subject id goes straight to that subject.
#[component]
fn SubjectSearch() -> impl IntoView {
    let console = use_console();
    let navigate = use_navigate();
    let kind = RwSignal::new(query_param("kind"));
    let identifier = RwSignal::new(query_param("identifier"));
    let metadata = RwSignal::new(query_param("metadata"));
    let query = RwSignal::new((
        kind.get_untracked(),
        identifier.get_untracked(),
        metadata.get_untracked(),
    ));
    let before = RwSignal::new(Some(query_param("before")).filter(|b| !b.is_empty()));
    mirror_url(move || {
        let (kind, identifier, metadata) = query.get();
        with_query(
            "/subjects",
            &[
                ("kind", &kind),
                ("identifier", &identifier),
                ("metadata", &metadata),
                ("before", &before.get().unwrap_or_default()),
            ],
        )
    });
    let search = move |event: SubmitEvent| {
        event.prevent_default();
        let typed = identifier.get_untracked();
        if looks_like_id(&typed) {
            return navigate(
                &format!("/subjects/{}", typed.trim()),
                NavigateOptions::default(),
            );
        }
        before.set(None);
        query.set((kind.get_untracked(), typed, metadata.get_untracked()));
    };
    let page = LocalResource::new(move || {
        let (kind, identifier, metadata) = query.get();
        console.call::<SubjectPage>(endpoints::subjects(
            &kind,
            &identifier,
            &metadata,
            before.get().as_deref(),
        ))
    });
    view! {
        <form class="filters" on:submit=search>
            <label class="field">
                <span>"Kind"</span>
                <select prop:value=move || kind.get() on:change=move |ev| kind.set(event_target_value(&ev))>
                    <option value="">"any"</option>
                    <option value="human">"human"</option>
                    <option value="service">"service"</option>
                </select>
            </label>
            <Field label="Login identifier or subject id" value=identifier placeholder="email, phone, key id or UUID"/>
            <Field label="Metadata" value=metadata placeholder=r#"any; such as {"team": "billing"}"#/>
            <button type="submit">"Search"</button>
        </form>
        {loaded(page, move |page: SubjectPage| {
            let next = page.next.clone();
            if page.subjects.is_empty() {
                return view! { <p class="muted">"No subjects match."</p> }.into_any();
            }
            view! {
                <table>
                    <thead><tr><th>"Subject"</th><th>"Signs in as"</th><th>"Kind"</th><th>"State"</th><th>"Created"</th></tr></thead>
                    <tbody>{page.subjects.into_iter().map(|s| view! { <SubjectRow subject=s/> }).collect_view()}</tbody>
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

/// The login identifiers of a subject's active credentials, for telling
/// subjects apart in a list.
fn identifiers(credentials: &[Credential]) -> String {
    let mut shown: Vec<&str> = credentials
        .iter()
        .filter(|c| c.is_active() && !c.identifier.is_empty() && c.kind != "secret_key")
        .map(|c| c.identifier.as_str())
        .collect();
    shown.dedup();
    shown.join(", ")
}

#[component]
fn SubjectRow(subject: Subject) -> impl IntoView {
    let console = use_console();
    let inactive = subject.state != "active";
    // Listings carry no credentials, so each row looks its subject up.
    let id = subject.id.clone();
    let detail = LocalResource::new(move || console.call::<SubjectDetail>(endpoints::subject(&id)));
    let signs_in_as = move || match detail.get() {
        Some(Ok(detail)) => identifiers(&detail.credentials),
        _ => String::new(),
    };
    view! {
        <tr class:revoked=inactive>
            <td><Id id=subject.id.clone() href=format!("/subjects/{}", subject.id)/></td>
            <td>{signs_in_as}</td>
            <td>{subject.kind}</td>
            <td>{subject.state}</td>
            <td><Time at=subject.created_at/></td>
        </tr>
    }
}

#[component]
fn CreateSubject() -> impl IntoView {
    let console = use_console();
    let kind = RwSignal::new("human".to_owned());
    let error = RwSignal::new(None);
    let navigate = use_navigate();
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let id = new_id();
        let navigate = navigate.clone();
        console.act(
            endpoints::create_subject(&id, &kind.get_untracked()),
            error,
            move |subject: Subject| {
                navigate(
                    &format!("/subjects/{}", subject.id),
                    NavigateOptions::default(),
                );
            },
        );
    };
    view! {
        <h2>"New subject"</h2>
        <form class="card row" on:submit=submit>
            <label class="field">
                <span>"Kind"</span>
                <select on:change=move |ev| kind.set(event_target_value(&ev))>
                    <option value="human">"human (a person)"</option>
                    <option value="service">"service (a service principal)"</option>
                </select>
            </label>
            <button type="submit">"Create"</button>
            <Problem error/>
        </form>
    }
}

#[component]
pub fn SubjectPage() -> impl IntoView {
    let params = use_params_map();
    let id = Signal::derive(move || params.read().get("id").unwrap_or_default());
    // Set by the details once they know; an erased subject takes no roles.
    let erased = RwSignal::new(false);
    view! {
        <p><A href="/subjects">"← Subjects"</A></p>
        <h1>"Subject " <code>{id}</code></h1>
        <Gated capability=Capability::Subjects>
            <SubjectDetails id erased/>
        </Gated>
        <h2>"Sessions"</h2>
        <Gated capability=Capability::Sessions>
            // Listed anew after an erasure, which ends them all.
            {move || {
                erased.track();
                view! { <SessionList filter=Signal::derive(move || SessionFilter::subject(&id.get()))/> }
            }}
        </Gated>
        {move || (!erased.get()).then(|| view! {
            <h2>"Global assignments"</h2>
            <Gated capability=Capability::Authz>
                <GlobalAssignments subject=id/>
            </Gated>
            <h2>"Entitlement set"</h2>
            <Gated capability=Capability::Authz>
                <Explain subject=id/>
            </Gated>
        })}
    }
}

/// A secret to show once, with what it is.
type Shown = Option<(String, String)>;

/// What the credentials section keeps across the reload that follows each
/// change, which builds the section anew.
#[derive(Clone, Copy)]
struct Kept {
    /// The credential whose settings are open.
    settings: RwSignal<Option<String>>,
    /// After a rotation, the credential and the slot that still holds the
    /// old secret.
    rotated: RwSignal<Option<(String, &'static str)>>,
    /// Which form last saved, as `<credential>/<form>`, to say "Saved." by.
    saved: RwSignal<Option<String>>,
    console: super::console::Console,
}

impl Kept {
    fn new() -> Self {
        Self {
            settings: RwSignal::new(None),
            rotated: RwSignal::new(None),
            saved: RwSignal::new(None),
            console: use_console(),
        }
    }

    /// A "Saved." flag for one form, already set if that form saved just
    /// before the reload.
    fn saved(self, form: &str) -> RwSignal<bool> {
        RwSignal::new(self.saved.get_untracked().as_deref() == Some(form))
    }

    /// Saves through `request`, remembering which form saved, then reloads.
    fn save(
        self,
        request: crate::api::Request,
        form: String,
        error: RwSignal<Option<crate::api::ApiError>>,
        saved: RwSignal<bool>,
        reload: impl Fn() + 'static,
    ) {
        self.saved.set(None);
        self.console.save(request, error, saved, move |_: Value| {
            self.saved.set(Some(form));
            reload();
        });
    }
}

#[component]
fn SubjectDetails(id: Signal<String>, erased: RwSignal<bool>) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let secret = RwSignal::new(None::<Shown>);
    let kept = Kept::new();
    let resource =
        LocalResource::new(move || console.call::<SubjectDetail>(endpoints::subject(&id.get())));
    Effect::new(move |_| {
        if let Some(Ok(detail)) = resource.get() {
            erased.set(detail.subject.is_erased());
        }
    });
    let set_enabled = move |enabled: bool| {
        let change = move || {
            console.act(
                endpoints::set_subject_enabled(&id.get_untracked(), enabled),
                error,
                move |_: Value| resource.refetch(),
            );
        };
        if enabled {
            change();
        } else {
            Ask::new(
                "Disable this subject?",
                "Its sessions end and it can't sign in until it is enabled again.",
                "Disable subject",
            )
            .then(move |_| change());
        }
    };
    view! {
        <Problem error/>
        {move || secret.get().flatten().map(|(label, value)| view! { <Secret label value/> })}
        {loaded(resource, move |detail: SubjectDetail| {
            let subject = detail.subject.clone();
            if subject.is_erased() {
                return view! { <ErasedSubject subject/> }.into_any();
            }
            let active = subject.state == "active";
            let kind = subject.kind.clone();
            view! {
                <dl class="facts">
                    <dt>"Kind"</dt><dd>{subject.kind.clone()}</dd>
                    <dt>"State"</dt><dd>{subject.state.clone()}</dd>
                    <dt>"Created"</dt><dd><Time at=subject.created_at.clone()/></dd>
                </dl>
                {if active {
                    view! { <button class="danger" on:click=move |_| set_enabled(false)>"Disable…"</button> }.into_any()
                } else {
                    view! { <button on:click=move |_| set_enabled(true)>"Enable"</button> }.into_any()
                }}
                <MetadataPanel owner=Owner::Subject(subject.id.clone()) metadata=subject.metadata.clone() etag=subject.metadata_etag.clone()/>
                <h2>"Credentials"</h2>
                <Credentials credentials=detail.credentials reload=move || resource.refetch() secret kept/>
                <AddCredential subject=id kind reload=move || resource.refetch() secret/>
                <h2>"Personal data"</h2>
                <PersonalData subject=id reload=move || resource.refetch()/>
            }
            .into_any()
        })}
    }
}

/// What is left of an erased subject. It offers no actions, since Konklav
/// refuses every change to it.
#[component]
fn ErasedSubject(subject: Subject) -> impl IntoView {
    view! {
        <dl class="facts">
            <dt>"Kind"</dt><dd>{subject.kind}</dd>
            <dt>"State"</dt><dd>{subject.state}</dd>
            <dt>"Created"</dt><dd><Time at=subject.created_at/></dd>
            <dt>"Erased"</dt><dd>{subject.erased_at.map(|at| view! { <Time at/> })}</dd>
        </dl>
        <div class="notice warning" role="note">
            <strong>"This subject was erased. "</strong>
            "Konklav holds no personal data about it: no credentials, MFA factors, role \
             assignments or membership facts. Only its id, kind and state are left. The id is \
             never used again, and nothing can be added to it."
        </div>
    }
}

/// The file a subject's personal data report is saved as.
fn report_file_name(subject: &str) -> String {
    format!("konklav-personal-data-{subject}.json")
}

/// The personal data report as a download, and erasure behind a
/// confirmation that says what it removes.
#[component]
fn PersonalData(
    subject: Signal<String>,
    reload: impl Fn() + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let confirming = RwSignal::new(false);
    let download = move |_| {
        let id = subject.get_untracked();
        console.act(
            endpoints::personal_data(&id),
            error,
            move |report: Value| {
                if !save_file(&report_file_name(&id), "application/json", &pretty(&report)) {
                    error.set(Some(invalid_input("the browser didn't take the file")));
                }
            },
        );
    };
    let erase = move |_| {
        console.act(
            endpoints::erase_subject(&subject.get_untracked()),
            error,
            move |_: Value| {
                confirming.set(false);
                reload();
            },
        );
    };
    let erasing = move || {
        if console.subject().as_deref() == Some(subject.get().as_str()) {
            return view! { <p class="muted">"You can't erase your own subject."</p> }.into_any();
        }
        if !console.allows(Capability::Erase) {
            return view! {
                <p class="muted">
                    "Erasing this subject needs " <code>{Capability::Erase.action()}</code>
                    " or " <code>{CONTROL_ALL}</code> "."
                </p>
            }
            .into_any();
        }
        if !confirming.get() {
            return view! {
                <button class="danger" on:click=move |_| confirming.set(true)>"Erase…"</button>
            }
            .into_any();
        }
        view! {
            <div class="card" role="alertdialog" aria-label="Erase this subject">
                <p><strong>"Erase this subject? This can't be undone."</strong></p>
                <p>"Konklav removes all personal data it holds about the subject:"</p>
                <ul>
                    <li>"its credentials and login identifiers, MFA factors and pending challenges"</li>
                    <li>"its role assignments, and the facts on its memberships, in history too"</li>
                    <li>"what identity providers reported about it, and its recorded login attempts"</li>
                </ul>
                <p>
                    "Its sessions and memberships end. The subject stays as "<code>"erased"</code>
                    ", its id is never used again, and relying systems are told so they can \
                     remove what they hold. If the person comes back, they get a new subject."
                </p>
                <p class="muted">"Download the personal data report first if you need a record of what was held."</p>
                <div class="row">
                    <button class="danger" on:click=erase>"Erase for good"</button>
                    <button type="button" class="link" on:click=move |_| confirming.set(false)>"Cancel"</button>
                </div>
            </div>
        }
        .into_any()
    };
    view! {
        <p class="muted">
            "The report holds everything Konklav has about this subject, without secrets. \
             Relying systems answer for what they hold themselves."
        </p>
        <Problem error/>
        <p><button class="secondary" on:click=download>"Download personal data report"</button></p>
        {erasing}
    }
}

/// A credential kind as the console names it, the same in the table and
/// the form.
fn kind_label(kind: &str) -> &str {
    match kind {
        "password" => "password",
        "password_hash" => "password (from an Argon2id hash)",
        "secret_key" => "secret key",
        "email_link" => "email magic link",
        "phone_otp" => "phone code",
        "public_key" => "passkey",
        "federated" => "identity provider account",
        "client" => "OIDC client",
        other => other,
    }
}

/// The other slot of a secret key.
fn other_slot(slot: &str) -> &'static str {
    if slot == "a" { "b" } else { "a" }
}

#[component]
fn Credentials(
    credentials: Vec<Credential>,
    reload: impl Fn() + Copy + Send + Sync + 'static,
    secret: RwSignal<Option<Shown>>,
    kept: Kept,
) -> impl IntoView {
    let console = use_console();
    let error = RwSignal::new(None);
    let replacing = RwSignal::new(None::<String>);
    let password = RwSignal::new(String::new());
    let Kept {
        settings, rotated, ..
    } = kept;
    if credentials.is_empty() {
        return view! { <p class="muted">"No credentials."</p> }.into_any();
    }
    let all = StoredValue::new(credentials.clone());
    let revoke = move |id: String| {
        Ask::new(
            "Revoke this credential?",
            "It stops signing in, and sessions established with it end. Revoked credentials stay listed as history.",
            "Revoke credential",
        )
        .with_reason("such as: left the company")
        .then(move |reason| {
            console.act(
                endpoints::revoke_credential(&id, &reason),
                error,
                move |_: Value| reload(),
            );
        });
    };
    let break_glass = move |id: String, on: bool| {
        let (title, detail, action) = if on {
            (
                "Mark this credential as break-glass?",
                "It's meant for emergencies: it still signs in, and every use of it shows up as a break-glass event on the change feed for you to follow up.",
                "Mark break-glass",
            )
        } else {
            (
                "Unmark this break-glass credential?",
                "It becomes an ordinary credential, and its uses no longer stand out on the change feed.",
                "Unmark",
            )
        };
        Ask::new(title, detail, action).then(move |_| {
            console.act(
                endpoints::set_break_glass(&id, on),
                error,
                move |_: Value| reload(),
            );
        });
    };
    let rotate = move |id: String, slot: &'static str| {
        Ask::new(
            format!("Replace the secret in slot {slot}?"),
            format!(
                "Clients using slot {slot}'s secret stop working at once; slot {} keeps working. The new secret is shown once.",
                other_slot(slot)
            ),
            format!("Rotate slot {slot}"),
        )
        .then(move |_| {
            console.act(
                endpoints::rotate_slot(&id, slot),
                error,
                move |new: RotatedSlot| {
                    secret.set(Some(Some((
                        format!("Secret key for slot {}", new.slot),
                        new.secret_key,
                    ))));
                    rotated.set(Some((id, other_slot(slot))));
                    reload();
                },
            );
        });
    };
    let replace = move |event: SubmitEvent| {
        event.prevent_default();
        let Some(id) = replacing.get_untracked() else {
            return;
        };
        console.act(
            endpoints::replace_password(&id, &password.get_untracked()),
            error,
            move |_: Value| {
                password.set(String::new());
                replacing.set(None);
                reload();
            },
        );
    };
    let rows = credentials
        .into_iter()
        .map(|credential| {
            let id = StoredValue::new(credential.id.clone());
            let active = credential.is_active();
            let status = match (&credential.revoked_at, &credential.revoked_reason) {
                (Some(at), reason) => format!("revoked {} ({})", timestamp(at), reason.as_deref().unwrap_or("revoked")),
                (None, _) => "active".to_owned(),
            };
            let slots = credential.slots.clone().map(|slots| {
                format!(
                    "a: {}{}, b: {}{}",
                    timestamp(&slots.a.created_at),
                    slots.a.expires_at.map(|e| format!(" until {}", timestamp(&e))).unwrap_or_default(),
                    timestamp(&slots.b.created_at),
                    slots.b.expires_at.map(|e| format!(" until {}", timestamp(&e))).unwrap_or_default(),
                )
            });
            let federated = credential.federated.clone().map(|account| {
                let email = account.email.map(|email| format!(" ({email})")).unwrap_or_default();
                format!("{} at {}{email}", account.subject, account.provider)
            });
            let is_password = credential.kind == "password";
            let is_key = credential.kind == "secret_key";
            let can_break_glass = credential.can_be_break_glass();
            let marked = credential.break_glass;
            let mfa = match (credential.mfa_factors_required, credential.mfa_setup_pending) {
                (0, _) => String::new(),
                (n, true) => format!("{n} factor(s), not set up yet"),
                (n, false) => format!("{n} factor(s)"),
            };
            view! {
                <tr class:revoked=!active>
                    <td><Id id=credential.id.clone()/></td>
                    <td>{kind_label(&credential.kind).to_owned()}</td>
                    <td>
                        <code>{credential.identifier.clone()}</code>
                        {federated.map(|account| view! { <div class="muted">{account}</div> })}
                    </td>
                    <td>{mfa}</td>
                    <td>{slots}</td>
                    <td>
                        {status}
                        {marked.then(|| view! { <span class="chip warning">"break-glass"</span> })}
                        {credential.session_flags.iter().map(|flag| view! { <span class="chip">{flag.clone()}</span> }).collect_view()}
                    </td>
                    <td class="actions">
                        {active.then(|| view! {
                            <button class="small secondary" on:click=move |_| {
                                let id = id.get_value();
                                settings.update(|open| *open = (open.as_deref() != Some(id.as_str())).then_some(id));
                            }>"Settings"</button>
                            <button class="danger small" on:click=move |_| revoke(id.get_value())>"Revoke…"</button>
                        })}
                        {(active && is_password).then(|| view! {
                            <button class="small secondary" on:click=move |_| replacing.set(Some(id.get_value()))>"Replace password"</button>
                        })}
                        {(active && is_key).then(|| view! {
                            <button class="small secondary" on:click=move |_| rotate(id.get_value(), "a")>"Rotate a…"</button>
                            <button class="small secondary" on:click=move |_| rotate(id.get_value(), "b")>"Rotate b…"</button>
                        })}
                        {can_break_glass.then(|| view! {
                            <button class="small secondary" on:click=move |_| break_glass(id.get_value(), !marked)>
                                {if marked { "Unmark break-glass…" } else { "Mark break-glass…" }}
                            </button>
                        })}
                    </td>
                </tr>
            }
        })
        .collect_view();
    let open = move || {
        let id = settings.get()?;
        all.with_value(|all| all.iter().find(|c| c.id == id).cloned())
    };
    view! {
        <Problem error/>
        <table>
            <thead><tr><th>"Credential"</th><th>"Kind"</th><th>"Identifier"</th><th>"MFA"</th><th>"Slots"</th><th>"State"</th><th></th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
        {move || rotated.get().map(|(id, slot)| view! {
            <div class="card">
                <p>
                    "Slot " {slot} " still holds the previous secret, and keeps working until it expires. "
                    "Once every client uses the new one, set when slot " {slot} " stops working:"
                </p>
                <SlotExpiry credential=id which=slot reload kept/>
                <button type="button" class="link" on:click=move |_| rotated.set(None)>"Not now"</button>
            </div>
        })}
        {move || replacing.get().map(|id| view! {
            <form class="card row" on:submit=replace>
                <span>"New password for " <Id id/></span>
                <Field label="Password" value=password kind="password" required=true/>
                <button type="submit" disabled=move || !filled(&[password])>"Replace"</button>
                <button type="button" class="link" on:click=move |_| replacing.set(None)>"Cancel"</button>
            </form>
        })}
        {move || open().map(|credential| view! { <CredentialSettings credential reload kept/> })}
    }
    .into_any()
}

/// When one slot of a secret key stops working, set or cleared.
#[component]
fn SlotExpiry(
    #[prop(into)] credential: String,
    which: &'static str,
    #[prop(optional, into)] current: Option<String>,
    reload: impl Fn() + Copy + Send + Sync + 'static,
    kept: Kept,
) -> impl IntoView {
    let error = RwSignal::new(None);
    let form = format!("{credential}/expiry-{which}");
    let saved = kept.saved(&form);
    let at = RwSignal::new(current.as_deref().map(utc_field).unwrap_or_default());
    let credential = StoredValue::new(credential);
    let form = StoredValue::new(form);
    let set = move |expires: Option<String>| {
        let request =
            endpoints::set_slot_expiry(&credential.get_value(), which, expires.as_deref());
        kept.save(request, form.get_value(), error, saved, reload);
    };
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        set(Some(utc_input(&at.get_untracked())));
    };
    view! {
        <form class="row" on:submit=submit>
            <Field label=format!("Slot {which} stops working at (UTC)") value=at kind="datetime-local" required=true/>
            <button type="submit" disabled=move || !filled(&[at])>"Set expiry"</button>
            <button type="button" class="secondary" on:click=move |_| {
                at.set(String::new());
                set(None);
            }>"Never expires"</button>
            <Saved saved/>
        </form>
        <Problem error/>
    }
}

/// What can change on an active credential after it was made.
#[component]
fn CredentialSettings(
    credential: Credential,
    reload: impl Fn() + Copy + Send + Sync + 'static,
    kept: Kept,
) -> impl IntoView {
    let error = RwSignal::new(None);
    let mfa_form = format!("{}/mfa", credential.id);
    let flags_form = format!("{}/flags", credential.id);
    let saved_mfa = kept.saved(&mfa_form);
    let saved_flags = kept.saved(&flags_form);
    let id = StoredValue::new(credential.id.clone());
    let factors = RwSignal::new(credential.mfa_factors_required.to_string());
    let pending = RwSignal::new(credential.mfa_setup_pending);
    let flags = RwSignal::new(credential.session_flags.join(", "));
    let save_mfa = move |event: SubmitEvent| {
        event.prevent_default();
        let Ok(count) = factors.get_untracked().trim().parse::<i16>() else {
            return error.set(Some(invalid_input("MFA factors must be a whole number")));
        };
        let request =
            endpoints::set_mfa_requirement(&id.get_value(), count, pending.get_untracked());
        kept.save(request, mfa_form.clone(), error, saved_mfa, reload);
    };
    let save_flags = move |event: SubmitEvent| {
        event.prevent_default();
        let request = endpoints::set_session_flags(&id.get_value(), &list(&flags.get_untracked()));
        kept.save(request, flags_form.clone(), error, saved_flags, reload);
    };
    let is_password = credential.kind == "password";
    let slots = credential.slots.clone();
    view! {
        <div class="card">
            <h3>"Settings of " <Id id=credential.id.clone()/></h3>
            {is_password.then(|| view! {
                <form class="row" on:submit=save_mfa>
                    <Field label="MFA factors required" value=factors required=true/>
                    <label class="check">
                        <input type="checkbox" bind:checked=pending/>
                        " Not set up yet: the next sign-in may enroll a TOTP factor"
                    </label>
                    <button type="submit" disabled=move || !filled(&[factors])>"Save MFA"</button>
                    <Saved saved=saved_mfa/>
                </form>
            })}
            <form class="row" on:submit=save_flags>
                <Field label="Session flags" value=flags placeholder="none; comma-separated, from the catalog"/>
                <button type="submit">"Save flags"</button>
                <Saved saved=saved_flags/>
            </form>
            <p class="muted">"Session flags are copied onto every session the credential starts from now on."</p>
            {slots.map(|slots| view! {
                <SlotExpiry credential=credential.id.clone() which="a" current=slots.a.expires_at.unwrap_or_default() reload kept/>
                <SlotExpiry credential=credential.id.clone() which="b" current=slots.b.expires_at.unwrap_or_default() reload kept/>
            })}
            <Problem error/>
            <MetadataPanel owner=Owner::Credential(credential.id.clone()) metadata=credential.metadata.clone() etag=credential.metadata_etag.clone()/>
        </div>
    }
}

/// The control plane's credential body for `kind`. For `password_hash`,
/// `password` holds an Argon2id hash made elsewhere.
fn credential_body(
    kind: &str,
    identifier: &str,
    password: &str,
    mfa: &str,
) -> Result<Value, crate::api::ApiError> {
    let identifier = identifier.trim();
    match kind {
        "password" | "password_hash" => {
            let mfa: i16 = if mfa.trim().is_empty() {
                0
            } else {
                mfa.trim()
                    .parse()
                    .map_err(|_| invalid_input("MFA factors must be a number"))?
            };
            let mut body =
                json!({"kind": "password", "identifier": identifier, "mfa_factors_required": mfa});
            if kind == "password" {
                body["password"] = json!(password);
            } else {
                body["password_hash"] = json!(password.trim());
            }
            Ok(body)
        }
        "secret_key" => Ok(json!({"kind": "secret_key"})),
        "email_link" | "phone_otp" => Ok(json!({"kind": kind, "identifier": identifier})),
        other => Err(invalid_input(format!("unknown credential kind {other}"))),
    }
}

#[component]
fn AddCredential(
    subject: Signal<String>,
    kind: String,
    reload: impl Fn() + Copy + Send + Sync + 'static,
    secret: RwSignal<Option<Shown>>,
) -> impl IntoView {
    let console = use_console();
    let human = kind == "human";
    let chosen = RwSignal::new(if human { "password" } else { "secret_key" }.to_owned());
    let identifier = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let mfa = RwSignal::new(String::new());
    let error = RwSignal::new(None);
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        let body = match credential_body(
            &chosen.get_untracked(),
            &identifier.get_untracked(),
            &password.get_untracked(),
            &mfa.get_untracked(),
        ) {
            Ok(body) => body,
            Err(failure) => return error.set(Some(failure)),
        };
        console.act(
            endpoints::create_credential(&subject.get_untracked(), body),
            error,
            move |created: CreatedCredential| {
                if let Some(keys) = created.secret_keys {
                    secret.set(Some(Some((
                        "Both secret keys (slot a, then slot b)".to_owned(),
                        format!("{}\n{}", keys.a, keys.b),
                    ))));
                }
                identifier.set(String::new());
                password.set(String::new());
                reload();
            },
        );
    };
    let options = if human {
        view! {
            <option value="password">{kind_label("password")}</option>
            <option value="password_hash">{kind_label("password_hash")}</option>
            <option value="email_link">{kind_label("email_link")}</option>
            <option value="phone_otp">{kind_label("phone_otp")}</option>
        }
        .into_any()
    } else {
        view! { <option value="secret_key">{kind_label("secret_key")}</option> }.into_any()
    };
    view! {
        <h3>"Add a credential"</h3>
        <form class="card" on:submit=submit>
            <div class="row">
                <label class="field">
                    <span>"Kind"</span>
                    <select on:change=move |ev| {
                        password.set(String::new());
                        chosen.set(event_target_value(&ev));
                    }>{options}</select>
                </label>
                {move || (chosen.get() != "secret_key").then(|| view! {
                    <Field label="Login identifier" value=identifier placeholder="email address or +E.164 phone" required=true/>
                })}
                {move || match chosen.get().as_str() {
                    "password" => Some(view! {
                        <Field label="Password" value=password kind="password" required=true/>
                        <Field label="MFA factors required" value=mfa placeholder="0"/>
                    }.into_any()),
                    "password_hash" => Some(view! {
                        <Field label="Argon2id hash" value=password placeholder="$argon2id$v=19$m=65536,t=3,p=4$…" required=true/>
                        <Field label="MFA factors required" value=mfa placeholder="0"/>
                    }.into_any()),
                    _ => None,
                }}
            </div>
            {move || (chosen.get() == "password_hash").then(|| view! {
                <p class="muted">"The hash is stored as given, so the password never reaches Konklav. Konklav rehashes it under its own parameters at the first login."</p>
            })}
            <Problem error/>
            <button type="submit" disabled=move || {
                let chosen = chosen.get();
                (chosen != "secret_key" && !filled(&[identifier]))
                    || (chosen.starts_with("password") && !filled(&[password]))
            }>"Add"</button>
        </form>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_have_one_name_everywhere() {
        assert_eq!(kind_label("public_key"), "passkey");
        assert_eq!(kind_label("phone_otp"), "phone code");
        assert_eq!(other_slot("a"), "b");
        assert_eq!(other_slot("b"), "a");
    }

    #[test]
    fn a_report_is_saved_under_the_subjects_id() {
        assert_eq!(report_file_name("s1"), "konklav-personal-data-s1.json");
    }

    #[test]
    fn credential_bodies_follow_their_kind() {
        assert_eq!(
            credential_body("password", " ada@example.com ", "pw", "1").unwrap(),
            json!({"kind": "password", "identifier": "ada@example.com", "password": "pw", "mfa_factors_required": 1})
        );
        assert_eq!(
            credential_body("password", "ada", "pw", "").unwrap()["mfa_factors_required"],
            0
        );
        assert!(credential_body("password", "ada", "pw", "two").is_err());
        assert_eq!(
            credential_body("password_hash", "ada", " $argon2id$x ", "").unwrap(),
            json!({"kind": "password", "identifier": "ada", "password_hash": "$argon2id$x", "mfa_factors_required": 0})
        );
        assert_eq!(
            credential_body("secret_key", "ignored", "", "").unwrap(),
            json!({"kind": "secret_key"})
        );
        assert_eq!(
            credential_body("phone_otp", "+46700000000", "", "").unwrap(),
            json!({"kind": "phone_otp", "identifier": "+46700000000"})
        );
    }
}
