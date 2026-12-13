# Console

`konklav-console` is a browser UI for operating Konklav's control plane.
It's a client-side Leptos app, compiled to WASM and bundled by
[Trunk](https://trunkrs.dev). Operators sign in with their own Konklav
credentials, and the console calls the control plane with their access
token.

## Responsibilities

- Signing operators in through the subject-facing surface: password login
  as a browser client, MFA when the credential requires it, passkey login,
  and restoring the session from the refresh cookie on reload. The bootstrap token is
  accepted as a first-run option.
- The operator's own passkeys (**Passkeys** in the header): adding,
  listing and removing them, confirming with the password or a passkey
  first when Konklav asks for a fresher sign-in.
- Showing what the operator may do. `GET /v1/capabilities` lists their
  `konklav:` capabilities; areas they lack one for say which capability
  is missing, and so do control-plane refusals.
- Views over the control plane:
  - subjects, found by login identifier, id or metadata, listed with the
    identifiers they sign in with, and their credentials (add, including a
    password from an Argon2id hash, revoke, replace a password, rotate a
    secret-key slot and then set when the other slot expires, mark
    break-glass, and change a credential's MFA requirement, session flags
    and slot expiry), sessions, global assignments and entitlement set
  - a subject's personal data report, downloaded as JSON, and erasure,
    behind a confirmation that says what is removed and that it can't be
    undone. Erasing needs `konklav:subjects:erase`. An erased subject
    shows only what is left of it, with no actions.
  - tenants (create, with a key if wanted, facts, state, children, and
    setting a key on a tenant that has none), memberships (create, facts,
    end, role assignments) and shares (list a tenant's, offer one, accept
    and revoke)
  - roles per tenant (the root tenant's are global, and built-in
    `konklav.` roles are shown read-only), templates, the catalog,
    entitlement explanations, and decision explanations, as of a past
    time when history is enabled
  - sessions, with a page for each, revoked one at a time or by filter;
    revoking by filter names the filter and, where Konklav can list by it,
    how many active sessions match
  - invites, by email or link: making one, and listing them by tenant,
    state, address and metadata, viewing and revoking them
  - access requests: listing them by tenant and state, with a page for
    each, approving one with roles in its tenant, or denying it
    (`konklav:tenants:manage`)
  - OIDC clients, each with its own page: register or replace, issue a
    new secret, disable
  - signing keys, with break-glass revocation
  - registered scopes: listing them by owner tenant, kind and state,
    recording and removing one (`konklav:scopes:register`)
  - the audit log (`konklav:audit:read`): every control-plane change,
    by actor, id, operation and time; subject and tenant pages link to
    their own changes
  - batches: a pasted or uploaded batch document, previewed operation by
    operation, then applied all or nothing, with each operation's answer
- Metadata: subjects, credentials, tenants, memberships, invites, shares
  and OIDC clients have a metadata panel that saves only what changed, as
  a merge patch guarded by the object's `metadata_etag`. Roles and
  templates carry their metadata in the document that saves them. The
  subject, tenant, membership and invite lists filter by metadata.
- Working with it:
  - every list keeps its filters and page in the URL, so a reload or a
    shared link shows the same list; `/authz` keeps `?tenant=` in step
    with the roles shown
  - forms refuse to submit until their required fields are filled, say
    "Saved." beside the button once a save succeeds, and show a failure
    beside the form that caused it
  - destructive actions ask in an in-page dialog that says what ends;
    some take an optional reason
  - ids are shortened with a copy button, and so are one-time secrets;
    times are shown in UTC with the local time on hover, and times typed
    in (such as "As of") are read as UTC
  - the navigation folds into a menu on narrow screens, keyboard focus is
    always visible, and the colour scheme is light, dark or the system's,
    remembered in the browser

Out of scope:

- Anything the HTTP API doesn't offer. The console adds no server
  endpoints of its own; it uses the subject-facing and control-plane
  surfaces like any other client.
- Bulk import (`/v1/import/*`), which is for migration tooling, and
  delivery (Konklav doesn't send messages).
- Serving itself in production. The build is static files.

## Public interface

- `mise run console:serve`: serves the console on
  <http://127.0.0.1:8083>, rebuilding on change, and proxies to the
  development server from `mise run serve`.
- `mise run console:build`: a release build into `target/console/dist`.
- The library's non-UI modules, which hold the logic that is tested
  natively:
  - `api`: requests as data (`Request`, `Surface`), every endpoint the
    console calls (`api::endpoints`), the error envelope (`ApiError`),
    DTOs (`api::types`) and the `fetch` transport
  - `grants`: which areas a set of capabilities opens (`Grants`,
    `Capability`)
  - `operator`: the signed-in operator and the decisions around their
    access token: reading claims, recovering from a rejected token, and
    what follows the first factor
  - `ids`: `UUIDv7`s for the resources the console creates with
    idempotent `PUT`s
- `ui`: the Leptos components, by area.

## Relationships

### Dependency summary

| Software item | Relationship |
| --- | --- |
| `konklav-server` (over HTTP) | The only backend. The console uses the subject-facing surface to sign in and the control-plane surface for everything else. It shares no Rust types with the server and keeps its own DTOs. |
| Leptos, `leptos_router` | Rendering, fine-grained reactivity and client-side routing. |
| Trunk | Compiles the WASM, runs `wasm-bindgen`, bundles the page, and proxies Konklav during development. Its inline loader script is replaced by `boot.js`, which the page's Content-Security-Policy allows. |

### Dependent summary

None. Operators use it in a browser.

## Deployment

The console must reach Konklav on its own origin
(`r[item.console.same-origin]`):

- `/v1/` goes to the subject-facing surface, keeping its paths.
- `/control/v1/` goes to the control-plane surface's `/v1/`.
- Everything else serves the built files, with `index.html` as the
  fallback for client-side routes.

Same-origin requests keep the `SameSite=Strict` refresh cookie
first-party, and Konklav serves no CORS. Konklav still checks the
`Origin` of cookie requests, so add the console's origin to
`browser.allowed_origins`. Konklav also requires an `X-Konklav-Client`
header, which the console sends on every request. In development, Trunk
does the routing (see `Trunk.toml`), and `config/dev.styx` allows
`http://127.0.0.1:8083`.

### The refresh cookie

The refresh cookie has `Path=/`, which its `__Host-` prefix requires, so
the browser sends it with every request to the console's origin: not only
the `/v1/refresh` and `/v1/sign-out` calls that need it, but also the
`/control/v1/` calls and the static files. The control-plane surface
never reads it. So the proxy should remove the `Cookie` header from what it forwards
to the control-plane surface, as the nginx example below does, and must
not log that header on any route: the cookie is a session's refresh
token.

### Response headers

The page carries a Content-Security-Policy in a `<meta>` tag
(`r[item.console.content-security-policy]`): scripts, styles, images and
connections from its own origin only, nothing inline, and no `eval` beyond
compiling the WASM. A deployment doesn't have to send that policy, but a
page can't declare everything, so whatever serves the console must send
these (`r[item.console.response-headers]`):

| Header | On | Why |
| --- | --- | --- |
| `Content-Security-Policy: frame-ancestors 'none'` | every response | No other page can frame the console and trick an operator into clicking in it. A `<meta>` policy can't say this. Add `X-Frame-Options: DENY` for browsers that predate it. |
| `X-Content-Type-Options: nosniff` | every response | The browser runs only what is served as a script. |
| `Cache-Control: no-store` | `index.html`, including when it is the fallback | The browser always gets the current policy and bundle names. Every other file has a content hash in its name and can be cached for as long as you like. |

Over HTTPS, send `Strict-Transport-Security` too. With nginx, for
example:

```nginx
server {
    listen 443 ssl;
    server_name console.example.com;
    root /srv/konklav-console;

    add_header Content-Security-Policy "frame-ancestors 'none'" always;
    add_header X-Content-Type-Options nosniff always;
    add_header Strict-Transport-Security "max-age=63072000" always;

    location /v1/ {
        proxy_pass http://konklav.internal:8080;
    }
    location /control/v1/ {
        proxy_pass http://konklav.internal:8082/v1/;
        # The control plane has no use for the refresh cookie.
        proxy_set_header Cookie "";
    }

    # Hashed file names: safe to cache.
    location / {
        try_files $uri /index.html;
    }
    # A location with its own add_header inherits none, so they repeat.
    location = /index.html {
        add_header Cache-Control no-store always;
        add_header Content-Security-Policy "frame-ancestors 'none'" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Strict-Transport-Security "max-age=63072000" always;
    }
}
```

In development, `trunk serve` sends the same headers (`Trunk.toml`). Its
reload script is inline, which the policy refuses, so auto-reload is off:
reload the page after a rebuild.

### DPoP

The console's sessions are bound to a DPoP key (`r[item.console.dpop]`):
a non-extractable WebCrypto P-256 key, kept in IndexedDB, that signs a
proof for every request, so an access token taken from the page is useless
elsewhere. Konklav checks each proof's URL against `tokens.dpop_urls`,
which by default holds every `browser.allowed_origins` entry with and
without the `/control` prefix, so a console deployed as above needs no
more configuration.
`browser { require_dpop true }` then refuses unbound browser sessions.

## Running

```sh
mise run serve            # Konklav on 8080–8082
mise run console:serve    # the console on http://127.0.0.1:8083
```

Passkeys need the console at `http://localhost:8083` instead: WebAuthn
doesn't accept IP addresses, and the dev config's relying party ID is
`localhost`.

On a fresh database, choose **Bootstrap token** and paste the
`control.bootstrap_token` from `config/dev.secrets.styx`. Then:

1. Create an operator: a human subject with a password credential.
2. Under **Authorization**, save a role in the root tenant whose policies
   allow `konklav:control:all` or narrower capabilities.
3. Assign that role on the subject's page, sign out, and sign in as the
   operator.

The console keeps tokens in memory only
(`r[item.console.token-in-memory]`). Reloading restores an operator's
session from the refresh cookie, but forgets the bootstrap token. Debug
builds are large, so the first load takes a few seconds.

## Testing

```sh
cargo test -p konklav-console   # request building, errors, DTOs, grants, token decisions
mise run console:smoke           # builds the app with trunk and checks the bundle
```

`tests/page.rs` checks the page's Content-Security-Policy and that
nothing in `index.html` or Trunk's configuration is inline.

`mise run lint` also runs clippy for the `wasm32-unknown-unknown` target,
and `mise run test` includes the smoke build.

Coverage shape:

- Direct coverage
  - unit tests and doctests for everything outside `ui`, plus small pure
    helpers in `ui` (credential bodies, labels, summaries)
  - the smoke build, which compiles the components to WASM and bundles
    them
- Indirect coverage
  - the server's tests cover the endpoints the console relies on,
    including `GET /v1/capabilities`, factor listing for partial
    sessions, and the refresh cookie after MFA
  - the components themselves are checked by hand against
    `mise run serve`

## Behavior notes

- Refresh tokens rotate, and presenting a rotated one ends the session.
  So the console runs at most one refresh at a time, and a request whose
  token was replaced while it was in flight retries with the new token
  instead of refreshing again (`operator::after_rejection`).
- A refusal for a missing capability is shown as such. Any other
  `UNAUTHENTICATED` or `SESSION_ENDED` answer that a refresh can't fix
  signs the operator out.
- Secrets that Konklav shows only once (secret keys, rotated slots and
  OIDC client secrets) are shown once and never stored.
- Passkey ceremonies go through the browser's JSON forms
  (`PublicKeyCredential.parseCreationOptionsFromJSON`,
  `parseRequestOptionsFromJSON` and `toJSON()`, in `src/webauthn.rs`), so
  they need a browser that has them; older ones get a clear error.
- Destructive actions ask for confirmation in a modal `<dialog>`, so
  focus stays in it and Escape cancels, and the confirmation says what
  else ends, such as sessions, tokens or assignments.
- Saving an OIDC client's registration sends its metadata as it stands at
  that moment, since a registration replaces the metadata too.

## Traceability and related docs

- [Console spec](../../docs/spec/software-items/console.md)
- Product rules the console depends on: `session.browser.cookie`,
  `session.browser.csrf`, `session.browser.mfa`,
  `authn.mfa.partial-factors` and `authz.control-plane.own-capabilities`
  in [`docs/spec/`](../../docs/spec/)
- [Sessions and tokens](../../docs/architecture/sessions-and-tokens.md)
- [Traceability guidance](../../docs/traceability-guidance.md)
- [Nomenclature](../../docs/nomenclature.md)
