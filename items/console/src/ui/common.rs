//! Pieces every page uses.

use leptos::prelude::*;
use leptos_router::components::A;
use serde_json::Value;

use super::console::use_console;
use crate::api::ApiError;
use crate::api::encode;
use crate::grants::{CONTROL_ALL, Capability};

pub type Loaded<T> = LocalResource<Result<T, ApiError>>;

/// A form-input problem, reported like a refusal from Konklav.
pub fn invalid_input(message: impl Into<String>) -> ApiError {
    ApiError::Api {
        status: 0,
        code: "INVALID_INPUT".to_owned(),
        message: message.into(),
    }
}

/// Parses a JSON text field, treating a blank field as `{}`.
pub fn parse_json(text: &str, what: &str) -> Result<Value, ApiError> {
    if text.trim().is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(text).map_err(|error| invalid_input(format!("{what}: {error}")))
}

#[must_use]
pub fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// An RFC 3339 timestamp to the minute, in UTC, saying so.
///
/// ```
/// use konklav_console::ui::common::timestamp;
/// assert_eq!(timestamp("2026-10-18T02:12:48.831317Z"), "2026-10-18 02:12 UTC");
/// assert_eq!(timestamp("soon"), "soon");
/// ```
#[must_use]
pub fn timestamp(value: &str) -> String {
    match value.get(..16) {
        Some(minute) if value.as_bytes().get(10) == Some(&b'T') => {
            format!("{} UTC", minute.replacen('T', " ", 1))
        }
        _ => value.to_owned(),
    }
}

/// A `datetime-local` input's value, read as UTC, as RFC 3339; blank stays
/// blank.
///
/// ```
/// use konklav_console::ui::common::utc_input;
/// assert_eq!(utc_input("2026-11-01T12:00"), "2026-11-01T12:00:00Z");
/// assert_eq!(utc_input("2026-11-01T12:00:30"), "2026-11-01T12:00:30Z");
/// assert_eq!(utc_input(" "), "");
/// ```
#[must_use]
pub fn utc_input(value: &str) -> String {
    let value = value.trim();
    match value.len() {
        0 => String::new(),
        16 => format!("{value}:00Z"),
        19 => format!("{value}Z"),
        _ => value.to_owned(),
    }
}

/// An RFC 3339 time as a `datetime-local` input shows it, in UTC.
///
/// ```
/// use konklav_console::ui::common::utc_field;
/// assert_eq!(utc_field("2026-11-01T12:00:00.5Z"), "2026-11-01T12:00");
/// ```
#[must_use]
pub fn utc_field(value: &str) -> String {
    value.get(..16).unwrap_or(value).to_owned()
}

/// The start of an identifier, which is usually enough to tell it apart.
///
/// ```
/// use konklav_console::ui::common::short;
/// assert_eq!(short("0193a2f1-0000-7fff-bfff-ffffffffffff"), "0193a2f1…");
/// assert_eq!(short("root"), "root");
/// ```
#[must_use]
pub fn short(id: &str) -> String {
    match id.get(..8) {
        Some(start) if id.len() > 12 => format!("{start}…"),
        _ => id.to_owned(),
    }
}

/// Whether `value` is shaped like a UUID, as every Konklav id is.
///
/// ```
/// use konklav_console::ui::common::looks_like_id;
/// assert!(looks_like_id(" 0193a2f1-0000-7fff-bfff-ffffffffffff "));
/// assert!(!looks_like_id("ada@example.com"));
/// ```
#[must_use]
pub fn looks_like_id(value: &str) -> bool {
    let value = value.trim();
    value.len() == 36
        && value.char_indices().all(|(index, c)| match index {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// `path` with a query of the non-blank `pairs`, so a page's filters and
/// cursor live in its URL.
///
/// ```
/// use konklav_console::ui::common::with_query;
/// assert_eq!(with_query("/subjects", &[("kind", "human"), ("before", "")]), "/subjects?kind=human");
/// assert_eq!(with_query("/subjects", &[("identifier", "a+b@x")]), "/subjects?identifier=a%2Bb%40x");
/// assert_eq!(with_query("/subjects", &[]), "/subjects");
/// ```
#[must_use]
pub fn with_query(path: &str, pairs: &[(&str, &str)]) -> String {
    let mut url = path.to_owned();
    for (key, value) in pairs.iter().filter(|(_, value)| !value.trim().is_empty()) {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(key);
        url.push('=');
        url.push_str(&encode(value.trim()));
    }
    url
}

/// A query parameter of the page's URL as it was when the page opened.
pub fn query_param(key: &str) -> String {
    leptos_router::hooks::use_query_map().with_untracked(|query| query.get(key).unwrap_or_default())
}

/// Keeps the address bar at `url()`, replacing the history entry, so a
/// list's filters and page survive a reload and can be shared.
pub fn mirror_url(url: impl Fn() -> String + 'static) {
    let navigate = leptos_router::hooks::use_navigate();
    Effect::new(move |_| {
        let url = url();
        let location = window().location();
        let here = format!(
            "{}{}",
            location.pathname().unwrap_or_default(),
            location.search().unwrap_or_default()
        );
        if here != url {
            navigate(
                &url,
                leptos_router::NavigateOptions {
                    replace: true,
                    scroll: false,
                    ..Default::default()
                },
            );
        }
    });
}

/// The JSON merge patch (RFC 7396) that turns `old` into `new`: changed
/// keys, and `null` for removed ones.
#[must_use]
pub fn merge_patch(old: &Value, new: &Value) -> Value {
    let (Some(old), Some(new)) = (old.as_object(), new.as_object()) else {
        return new.clone();
    };
    let mut patch = serde_json::Map::new();
    for key in old.keys().filter(|key| !new.contains_key(*key)) {
        patch.insert(key.clone(), Value::Null);
    }
    for (key, value) in new {
        match old.get(key) {
            Some(was) if was == value => {}
            Some(was) if was.is_object() && value.is_object() => {
                patch.insert(key.clone(), merge_patch(was, value));
            }
            _ => {
                patch.insert(key.clone(), value.clone());
            }
        }
    }
    Value::Object(patch)
}

/// Whether every one of `fields` holds more than blanks. Reactive, for a
/// submit button's `disabled`.
pub fn filled(fields: &[RwSignal<String>]) -> bool {
    fields
        .iter()
        .all(|field| field.with(|value| !value.trim().is_empty()))
}

/// Scrolls `form` into view and puts the cursor in its first field, as
/// after "Edit".
pub fn reveal(form: NodeRef<leptos::html::Form>) {
    use wasm_bindgen::JsCast;
    let Some(form) = form.get_untracked() else {
        return;
    };
    form.scroll_into_view();
    if let Some(field) = form
        .query_selector("input, select, textarea")
        .ok()
        .flatten()
        .and_then(|field| field.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = field.focus();
    }
}

/// What a confirmation asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    title: String,
    detail: String,
    action: String,
    /// The reason field's placeholder, when a reason may be given.
    reason: Option<String>,
}

/// What to do once the operator confirms, given the reason they wrote.
type Then = Box<dyn FnOnce(String)>;

thread_local! {
    static ASKING: std::cell::Cell<Option<RwSignal<Option<Ask>>>> = const { std::cell::Cell::new(None) };
    static THEN: std::cell::RefCell<Option<Then>> = std::cell::RefCell::new(None);
}

impl Ask {
    /// A confirmation titled `title`, explaining `detail`, whose button
    /// says `action`.
    pub fn new(
        title: impl Into<String>,
        detail: impl Into<String>,
        action: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            detail: detail.into(),
            action: action.into(),
            reason: None,
        }
    }

    /// Offers an optional reason, with `placeholder` in its field.
    #[must_use]
    pub fn with_reason(mut self, placeholder: impl Into<String>) -> Self {
        self.reason = Some(placeholder.into());
        self
    }

    /// Asks in the console's dialog, and calls `then` with the reason (or
    /// "") if the operator confirms.
    pub fn then(self, then: impl FnOnce(String) + 'static) {
        let Some(asking) = ASKING.with(std::cell::Cell::get) else {
            return;
        };
        THEN.with(|pending| *pending.borrow_mut() = Some(Box::new(then)));
        asking.set(Some(self));
    }
}

/// The console's one confirmation dialog, which [`Ask::then`] opens: a
/// modal `<dialog>`, so focus stays in it and Escape cancels.
#[component]
pub fn ConfirmDialog() -> impl IntoView {
    let asking = RwSignal::new(None::<Ask>);
    ASKING.with(|cell| cell.set(Some(asking)));
    let reason = RwSignal::new(String::new());
    let dialog = NodeRef::<leptos::html::Dialog>::new();
    Effect::new(move |_| {
        let open = asking.with(Option::is_some);
        let Some(dialog) = dialog.get() else {
            return;
        };
        if open && !dialog.open() {
            let _ = dialog.show_modal();
        } else if !open && dialog.open() {
            dialog.close();
        }
    });
    let settle = move |confirmed: bool| {
        let then = THEN.with(|pending| pending.borrow_mut().take());
        let given = reason.get_untracked();
        reason.set(String::new());
        asking.set(None);
        if let (true, Some(then)) = (confirmed, then) {
            then(given);
        }
    };
    view! {
        <dialog node_ref=dialog class="confirm" aria-labelledby="confirm-title" on:close=move |_| settle(false)>
            {move || asking.get().map(|ask| view! {
                <form on:submit=move |event: leptos::ev::SubmitEvent| {
                    event.prevent_default();
                    settle(true);
                }>
                    <h2 id="confirm-title">{ask.title}</h2>
                    <p>{ask.detail}</p>
                    {ask.reason.map(|placeholder| view! {
                        <label class="field">
                            <span>"Reason (optional)"</span>
                            <input placeholder=placeholder autofocus bind:value=reason/>
                        </label>
                    })}
                    <div class="row">
                        <button type="submit" class="danger">{ask.action}</button>
                        <button type="button" class="secondary" autofocus on:click=move |_| settle(false)>"Cancel"</button>
                    </div>
                </form>
            })}
        </dialog>
    }
}

/// Hands the operator `text` as a file to save, named `name`. Returns
/// whether the browser took it.
pub fn save_file(name: &str, media_type: &str, text: &str) -> bool {
    use wasm_bindgen::{JsCast, JsValue};
    use web_sys::{Blob, BlobPropertyBag, HtmlElement, Url};

    let options = BlobPropertyBag::new();
    options.set_type(media_type);
    let parts = js_sys::Array::of1(&JsValue::from_str(text));
    let Ok(url) = Blob::new_with_str_sequence_and_options(&parts, &options)
        .and_then(|blob| Url::create_object_url_with_blob(&blob))
    else {
        return false;
    };
    // The object URL is left to the page's unloading: revoking it here can
    // cancel the download in some browsers.
    document()
        .create_element("a")
        .ok()
        .and_then(|link| {
            link.set_attribute("href", &url).ok()?;
            link.set_attribute("download", name).ok()?;
            link.dyn_into::<HtmlElement>().ok()
        })
        .map(|link| link.click())
        .is_some()
}

/// Copies `text` to the clipboard, saying so for a moment.
#[component]
pub fn CopyButton(#[prop(into)] text: String, #[prop(into)] label: String) -> impl IntoView {
    let copied = RwSignal::new(false);
    let text = StoredValue::new(text);
    let copy = move |_| {
        let promise = window()
            .navigator()
            .clipboard()
            .write_text(&text.get_value());
        leptos::task::spawn_local(async move {
            if wasm_bindgen_futures::JsFuture::from(promise).await.is_ok() {
                copied.set(true);
                set_timeout(
                    move || copied.set(false),
                    std::time::Duration::from_millis(1500),
                );
            }
        });
    };
    view! {
        <button type="button" class="copy" title=label.clone() aria-label=label on:click=copy>
            {move || if copied.get() { "✓" } else { "⧉" }}
        </button>
    }
}

/// An identifier, shortened, with its whole value on hover, a copy button,
/// and a link when `href` is given.
#[component]
pub fn Id(#[prop(into)] id: String, #[prop(optional, into)] href: Option<String>) -> impl IntoView {
    let code = view! { <code class="id" title=id.clone()>{short(&id)}</code> };
    let shown = match href {
        Some(href) => view! { <A href=href>{code}</A> }.into_any(),
        None => code.into_any(),
    };
    view! { <span class="id-wrap">{shown}<CopyButton text=id label="Copy id"/></span> }
}

/// A time in UTC, with the operator's local time on hover.
#[component]
pub fn Time(#[prop(into)] at: String) -> impl IntoView {
    let local = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(&at))
        .to_locale_string("default", &wasm_bindgen::JsValue::UNDEFINED)
        .as_string()
        .map(|local| format!("Your local time: {local}"))
        .unwrap_or_default();
    view! { <time datetime=at.clone() title=local>{timestamp(&at)}</time> }
}

/// Says "Saved." beside a save button once its save succeeded.
#[component]
pub fn Saved(saved: RwSignal<bool>) -> impl IntoView {
    view! { <span class="saved" role="status">{move || saved.get().then_some("Saved.")}</span> }
}

/// The Konklav mark: a K whose stem is a keyhole. Its colours come from
/// the stylesheet, so it follows the colour scheme.
#[component]
pub fn Mark(size: u32) -> impl IntoView {
    view! {
        <svg class="mark" viewBox="0 0 64 64" width=size height=size aria-hidden="true">
            <g transform="translate(-1 0)">
                <circle class="keyhole" cx="20" cy="17" r="10"/>
                <polygon class="keyhole" points="15,22 25,22 28.5,58 11.5,58"/>
                <polygon class="arm" points="26.2,36 46,7 56,7 27.2,49"/>
                <polygon class="arm" points="33,37 39,30 56,58 45,58"/>
            </g>
        </svg>
    }
}

#[component]
pub fn Loading() -> impl IntoView {
    view! { <p class="muted" role="status">"Loading…"</p> }
}

/// Explains a capability the operator lacks.
// r[impl item.console.capability-gating]
#[component]
pub fn Denied(#[prop(into)] capability: String) -> impl IntoView {
    view! {
        <div class="notice denied" role="note">
            <strong>"Not available to you. "</strong>
            "This needs " <code>{capability}</code> " or " <code>{CONTROL_ALL}</code>
            ", granted through a global role. An operator who manages authorization can assign one."
        </div>
    }
}

/// Shows a failed call; refusals for a missing capability say which.
#[component]
pub fn Failure(error: ApiError) -> impl IntoView {
    match error.missing_capability() {
        Some(capability) => view! { <Denied capability=capability.to_owned()/> }.into_any(),
        None => {
            view! { <div class="notice error" role="alert">{error.to_string()}</div> }.into_any()
        }
    }
}

/// The latest failure of a form's action, if any.
#[component]
pub fn Problem(error: RwSignal<Option<ApiError>>) -> impl IntoView {
    move || error.get().map(|error| view! { <Failure error/> })
}

/// Renders `children` only if the operator holds `capability`, and says
/// what's missing otherwise.
#[component]
pub fn Gated(capability: Capability, children: ChildrenFn) -> impl IntoView {
    let console = use_console();
    move || {
        if console.allows(capability) {
            children().into_any()
        } else {
            view! { <Denied capability=capability.action()/> }.into_any()
        }
    }
}

/// A secret Konklav shows only once.
#[component]
pub fn Secret(#[prop(into)] label: String, #[prop(into)] value: String) -> impl IntoView {
    view! {
        <div class="notice secret">
            <strong>{label}</strong>
            " is shown only now. Copy it somewhere safe. "
            <CopyButton text=value.clone() label="Copy the secret"/>
            <pre class="secret-value">{value}</pre>
        </div>
    }
}

/// Renders a resource: loading, its failure, or `render` of its value.
pub fn loaded<T, V>(
    resource: Loaded<T>,
    render: impl Fn(T) -> V + Send + Sync + 'static,
) -> impl IntoView
where
    T: Clone + 'static,
    V: IntoView + 'static,
{
    move || match resource.get() {
        None => view! { <Loading/> }.into_any(),
        Some(Err(error)) => view! { <Failure error/> }.into_any(),
        Some(Ok(value)) => render(value).into_any(),
    }
}

/// A labelled text input bound to `value`.
#[component]
pub fn Field(
    #[prop(into)] label: String,
    value: RwSignal<String>,
    #[prop(optional, into)] placeholder: String,
    #[prop(optional, into)] kind: Option<String>,
    /// Marks the field required; pair it with [`filled`] on the submit
    /// button.
    #[prop(optional)]
    required: bool,
) -> impl IntoView {
    view! {
        <label class="field">
            <span>{label}{required.then_some(" (required)")}</span>
            <input
                type=kind.unwrap_or_else(|| "text".to_owned())
                placeholder=placeholder
                required=required
                bind:value=value
            />
        </label>
    }
}

/// A labelled JSON text area bound to `value`.
#[component]
pub fn JsonField(
    #[prop(into)] label: String,
    value: RwSignal<String>,
    #[prop(default = 6)] rows: u32,
) -> impl IntoView {
    view! {
        <label class="field wide">
            <span>{label}</span>
            <textarea class="json" rows=rows spellcheck="false" bind:value=value></textarea>
        </label>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_patches_set_changes_and_remove_what_went() {
        let old = serde_json::json!({"a": 1, "b": {"c": 1, "d": 2}, "gone": true});
        let new = serde_json::json!({"a": 1, "b": {"c": 3, "d": 2}, "new": "x"});
        assert_eq!(
            merge_patch(&old, &new),
            serde_json::json!({"gone": null, "b": {"c": 3}, "new": "x"})
        );
        assert_eq!(merge_patch(&old, &old), serde_json::json!({}));
    }

    #[test]
    fn blank_json_fields_are_empty_objects() {
        assert_eq!(parse_json("  ", "facts").unwrap(), serde_json::json!({}));
        assert_eq!(
            parse_json("{", "facts").unwrap_err().code(),
            Some("INVALID_INPUT")
        );
    }
}
