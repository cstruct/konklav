# Login page

`items/login` is the login page built into `konklav-server`: a small
[Svelte](https://svelte.dev) app, bundled by Vite, that the server embeds
and serves at `/login/` on the subject-facing surface when `login_page` is
configured. It is a login application for Konklav's OpenID provider, so
off-the-shelf OIDC clients (a Kubernetes cluster through `kubelogin`,
Harbor, Grafana, Argo CD and the like) can sign people in through Konklav
without the deployment writing a login application of its own.

## Responsibilities

- Answering login requests that Konklav hands off to it
  (`?login_request=<id>`), at `/v1/login-requests/{id}`, from OIDC clients
  and from native apps on the person's computer such as the operator CLI:
  - a native app's request is accepted only after the person confirms it
    on a page that names the app, even when they are already signed in
  - single sign-on: a person already signed in here is sent straight back
    to the client
  - `prompt=none` (refused with `login_required` when nobody is signed in)
    and `prompt=login` (a fresh sign-in, never an existing one)
  - `login_hint`, which fills in the email address
  - entering the tenant a `tenant:<id>` scope asks for, and, when the
    person isn't a member and the server takes access requests, asking for
    access, showing where the request stands, and withdrawing it
  - cancelling, which refuses the request with `access_denied`
- Signing in through the subject-facing surface as a browser client:
  - password, followed by MFA (TOTP or an emailed code) when the credential
    requires it, setting up an authenticator app first when the account has
    no factor yet and awaits MFA setup, as one signed up with an invite that
    requires MFA does
  - passkeys, when `passkeys` is configured, with the button or from the
    email field's autofill where the browser offers passkeys there
  - identity providers, OpenID providers and GitHub alike, one button
    each, with MFA afterwards when the provider requires local factors;
    when the provider's account isn't linked to anyone, signing in another
    way and then linking it
  - an emailed link (`/login/#email-link=<token>`) and a code by SMS, when
    `login_page.email_link` and `login_page.phone_code` are on
- Without a login request, the person's account: whom they're signed in
  as; changing the password (which signs them out everywhere else);
  registering, listing and removing passkeys; listing and removing second
  factors, never leaving fewer than the account requires; setting up an
  authenticator app, and codes by email when `login_page.email_factors`
  is on; linking the identity providers they haven't yet; signing out
  everywhere else; and signing out, which ends every client session
  started from that sign-in. Changes to how they sign in ask for the
  password or a passkey again when the sign-in is over ten minutes old.
- Explaining every failure in its own words, chosen by Konklav's error
  code rather than its message, and, when Konklav rate-limits attempts,
  counting down its `Retry-After` with retrying disabled until then.
- Speaking the first of the browser's preferred languages that it has
  (English and Swedish), and showing the deployment's logo, tab icon and
  accent colour (`login_page.logo_file`, `favicon_file`, `accent_color`).
- Working with the browser's Back button (from a nested view back to
  sign-in or the account, without losing a login request), keyboards and
  screen readers (focus moves to each new view's heading or first field,
  errors are tied to their fields), and password managers.
- Password reset, when `login_page.password_reset` is on: asking for a
  reset link, and choosing a new password from one
  (`/login/#reset=<token>`).
- Invite links (`/login/#invite=<token>`), such as the operator CLI
  prints: previewing the invite, then redeeming a link-only invite signed
  in, by signing in (MFA included) or, where the invite allows, by signing
  up; or an emailed invite with the password of its address.

Out of scope:

- Choosing a tenant when the request names none: Konklav has no endpoint
  that lists a subject's memberships, so the client's session gets none.
- Deciding access requests: operators do that on the control plane.
- Listing one's own sessions one by one: only the control plane lists
  sessions.
- Recovery codes and changing the email address: Konklav has no endpoint
  for them.
- Registration outside invites, and consent screens (clients are
  pre-consented).

## Public interface

- The page learns the sign-in methods from `/login/config.json`. A relying
  system building its own sign-in screen reads the same list, without the
  page's settings, from the public `GET /v1/login/methods`.
- What the server serves under `/login/`: `index.html`, the hashed files in
  `assets/`, and `config.json`, which the server writes and the page reads
  on load (`src/lib/settings.ts`): the title, whether passkeys are
  configured, the identity providers and the URL they return to,
  whether the server takes access requests, which delivered challenges
  to offer (password reset, sign-in links and codes, email-code factors),
  and the branding; plus `brand/logo` and `brand/favicon` when configured.
- Links a relying system's delivery worker (or anyone) may send people to:
  `{issuer}/login/#reset=<token>` for a `reset_password` delivery request,
  `{issuer}/login/#email-link=<token>` for an `email_link` one, and
  `{issuer}/login/#invite=<token>` for an invite. The token goes in the
  fragment, which browsers never send to a server, and the page removes it
  from the address before using it.
- `src/lib/`, the logic apart from the components:
  - `api.ts`: calls to `/v1` with a DPoP proof each, Konklav's error
    envelope, and where `/v1` is relative to the page
  - `dpop.ts`: the page's non-extractable P-256 key and its proofs
  - `webauthn.ts`: passkey options, assertions and attestations to and
    from webauthn-rs' JSON, and passkeys in autofill
  - `account.ts`: the account's calls and decisions: passwords, passkeys,
    factors, linking providers
  - `i18n.ts` and `strings/`: the page's text in each language, every one
    checked against English's keys
  - `brand.ts`: applying the deployment's accent colour and tab icon
  - `history.ts`: which views Back steps back from
  - `limit.svelte.ts`, `wait.ts`: the rate-limit countdown
  - `autofill.ts`: keeping a conditional passkey request open
  - `login-request.ts`: the request id from the address, its kind, the
    requester's name, `prompt`, and keeping the id across an identity
    provider's round trip
  - `flow.ts`: what to do on load and after each step, without the DOM,
    the access-request calls, and the decisions of the invite, reset and
    authenticator-app views
  - `links.ts`: the reset, invite and sign-in link tokens in the
    address's fragment, and keeping an invite's and the chosen provider
    across an identity provider's round trip
  - `qr.ts`: a QR code encoder for the authenticator app's `otpauth://` link,
    written here so the page keeps no runtime dependencies
- `src/*.svelte`: the views (`App`, `SignIn`, `EmailLink`, `PhoneCode`, `Mfa`,
  `Confirm`, `RequestAccess`, `Account`, `StepUp`, `Totp`, `Qr`, `ResetStart`,
  `NewPassword`, `NewPasswordFields`, `PasswordInput`, `ChangePassword`,
  `InviteConfirm`, `RateLimit`).

To add a language, copy `src/lib/strings/en.ts` to `<code>.ts` under its
BCP 47 primary subtag, translate every text keeping each `{parameter}`,
and add it to `LANGUAGES` in `src/lib/i18n.ts`; `npm run check` and the
tests refuse a table that misses a key or a parameter.

## Relationships

### Dependency summary

| Software item | Relationship |
| --- | --- |
| `konklav-server` (over HTTP) | The only backend, called from the server's own origin. The page uses only the subject-facing surface's public endpoints, like any other login application. |
| Svelte 5, Vite, TypeScript | Components, bundling and types. Svelte compiles away, so the page ships about 20 kB of gzipped JavaScript and no framework runtime to speak of. |
| Vitest, `svelte-check` | Unit tests and type checking. |

### Dependent summary

| Software item | Relationship |
| --- | --- |
| `konklav-server` | Embeds `dist/` at build time (`items/server/build.rs`, feature `login-page`, on by default) and serves it. Without a build it embeds a placeholder page and warns; with `KONKLAV_REQUIRE_LOGIN_PAGE=1`, as release builds and the container image set, it fails instead. |

## Usage

Turn the page on in the server's configuration. `browser` is required, since
the page signs people in as a browser client:

```styx
tokens {
    issuer "https://id.example"
    // ...
}
browser {
    allowed_origins ("https://id.example")
}
oidc_provider {
    id_token_key_file "/etc/konklav/id-token-key.pem"
    // No login_url: authorization requests go to https://id.example/login/.
}
login_page {
    enabled true
    title "Example Corp"
}
```

With the page on, the server:

- makes `{issuer}/login/` the login URL of every client that registers none,
  unless `oidc_provider.login_url` says otherwise
- adds the issuer's origin to `browser.allowed_origins`, and to
  `passkeys.origins` when those are listed
- adds `{issuer}/login/` to every identity provider's `return_urls`

To offer GitHub, register an OAuth app (or a GitHub App) whose callback URL
is the provider's `redirect_uri`, and add it as an identity provider of
kind `github`, with its client secret in the secrets file:

```styx
identity_providers ({
    id github
    kind github
    name GitHub
    issuer "https://github.com"
    client_id "Iv1.0123456789abcdef"
    redirect_uri "https://id.example/v1/login/oidc/github/callback"
    // read:org adds the person's organizations and teams as `groups`.
    scopes (read:user user:email read:org)
    return_urls ()
    provisioning create
    link_verified_email_domains (example.com)
    local_mfa_factors 0
    grants ({claim groups, contains "example/platform", tenant "01936f4e-2b1a-7c3d-9e8f-0a1b2c3d4e5f", roles (admin)})
})
```

To let people who sign in for a client asking for a tenant they aren't a
member of request access, name the tenants that take requests; operators
then approve or deny on the control plane (`/v1/access-requests`), or a
tenant's own members holding `konklav:tenant:admit` there do, through a
relying system, at `/v1/tenants/{id}/access-requests`, and
`access_request.changed` on the change feed tells a relying system there is
something to decide:

```styx
access_requests {
    tenants ("01936f4e-2b1a-7c3d-9e8f-0a1b2c3d4e5f")
}
```

Then register clients through the control plane as usual. For a Kubernetes
cluster with `kubelogin`, a public client:

```json
{
  "kind": "public",
  "redirect_uris": ["http://localhost:8000", "http://localhost:18000"],
  "scopes": ["openid", "email", "groups"],
  "audience": "kubernetes"
}
```

with the API server's `--oidc-issuer-url` set to the issuer and
`--oidc-client-id` to the client's id. Harbor and other server-side
applications use a confidential client and its secret instead.

The page must be served from the issuer's origin at `/login/`. Behind a
reverse proxy that mounts Konklav under a path, the page finds `/v1` next to
itself, but proofs name that path, so list it in `tokens.dpop_urls`.

## Running

```sh
mise run login:build   # into items/login/dist, which the server embeds
mise run serve         # builds it too, then serves config/dev.styx
```

The development configuration turns the page on, so it is at
<http://127.0.0.1:8080/login/>. While changing it, `mise run login:dev`
serves it on <http://localhost:5174> with hot reloading and proxies `/v1`
to `mise run serve`, whose configuration allows that origin.

## Testing

```sh
mise run login:test    # svelte-check and the Vitest unit tests
cargo test -p konklav-server --test login_page
```

The unit tests cover the page's decisions (`src/lib/flow.test.ts`). The
server's tests check how the page is served and run a login request through
the calls the page makes.

## Behavior notes

- No token is kept in web storage. The refresh token is Konklav's HttpOnly
  cookie, the access token lives in memory, and sessions are bound to a
  non-extractable DPoP key kept in IndexedDB. Only the login request's id
  goes to `sessionStorage`, while an identity provider has the browser; it
  is no secret, since only the browser that started a request can finish
  it. An invite's token goes there too, for that round trip only, and is
  removed when the page reads it back.
- The server sends a Content-Security-Policy allowing only the page's own
  scripts, styles and connections, forbids framing, and sends
  `Referrer-Policy: no-referrer`, since the address holds the login
  request. The build therefore inlines nothing.

## Traceability and related docs

- [`docs/spec/federation.md`](../../docs/spec/federation.md):
  `oidc.provider.login-page`, `oidc.provider.login-page.headers`,
  `oidc.provider.login-page.storage`,
  `oidc.provider.login-page.link-tokens`,
  `oidc.provider.login-page.password-reset`,
  `oidc.provider.login-page.totp`, `oidc.provider.login-page.mfa-setup`,
  `oidc.provider.login-page.invites`, and the hand-off rules it follows
  (`oidc.provider.login-handoff`, `oidc.provider.login-refusal`,
  `oidc.provider.prompt`).
- [OIDC and federation](../../docs/architecture/oidc-and-federation.md#the-built-in-login-page).
