# HTTP endpoints

Every HTTP endpoint `konklav-server` serves, by surface. This page is a
lookup reference; the specs in [`docs/spec/`](../spec/README.md) are
normative, and the routes themselves are wired in
[`items/server/src/surface.rs`](../../items/server/src/surface.rs). The
surfaces' `/v1` endpoints are described in full, with request and response
schemas, by their API documents:
[`control-plane.json`](../../items/server/openapi/control-plane.json),
[`relying.json`](../../items/server/openapi/relying.json) and
[`subject.json`](../../items/server/openapi/subject.json), in
`items/server/openapi/`.

## Listeners

Konklav has three surfaces, and each is bound to the address in its own
`listen` setting: `listen.subject`, `listen.relying` and `listen.control`
(see [configuration](configuration.md#listen)). Surfaces given the same
address share a listener, and their routes are merged. A surface on port 0
always gets a listener of its own.

Every listener serves:

| Method | Path | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/healthz` | Liveness. | none |
| `GET` | `/readyz` | Readiness: the database is reachable and no migrations are pending. | none |

A listener that serves the subject-facing or the relying surface also
serves:

| Method | Path | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/.well-known/jwks.json` | The public signing keys, for verifying access tokens and ID tokens. Readable from any origin. | none |

Versioned endpoints are under `/v1`. Unknown paths and methods answer the
typed error model, `{"error": {"code": …, "message": …}}`, with
`NOT_FOUND` or `METHOD_NOT_ALLOWED`.

## Reading the tables

**Authentication** names what the endpoint expects:

- **none**: nothing, or only what the request itself carries, such as a
  code, a link token or a login request id.
- **access token**: a Konklav access token in `Authorization`, with the
  `DPoP` scheme and a DPoP proof when the session is bound to a DPoP key,
  or `Bearer` when it isn't. A token bound to a key is refused without its
  proof. "Full session" means a session that finished logging in, not a
  partial one waiting for MFA. "Recent" means the session authenticated in
  the last few minutes; [step up](#mfa-and-step-up) first otherwise.
  Impersonated sessions are refused where the table says "own session".
- **browser checks**: the request must come from an allowed origin
  (`browser.allowed_origins`) and carry the `X-Konklav-Client` header,
  which forces a CORS preflight, so other sites cannot send it. Login
  endpoints apply these checks when the body asks for `client: browser`.
- **refresh cookie**: the `konklav_refresh` `HttpOnly` cookie a browser
  session holds, with the browser checks.
- **service principal**: an access token of a service principal's full
  session. Every relying-surface endpoint needs one.
- **client authentication**: an OIDC client authenticating itself, with
  `client_secret_basic`, `client_secret_post` or a `private_key_jwt`
  assertion.
- **operator**: an access token whose subject holds the named
  control-plane capability, or `konklav:control:all`; or the bootstrap
  token (`control.bootstrap_token`) while it is configured and not
  expired. With `control.require_dpop`, access tokens that aren't
  sender-constrained are refused.

**Paced** endpoints are subject to [pacing](../spec/authentication.md#login):
login attempts are counted per identifier and per client address, and slow
down or refuse when the limits are reached.

**Needs** names the configuration section an endpoint needs. Without it,
the route is still registered but refuses the request: with `404` for
most sections, `INVALID_REQUEST` for `browser`, and `FORBIDDEN` for
`access_requests`. The login page is the exception: its paths are only
served with `login_page`. The sections are described in
[configuration](configuration.md#sections).

## Subject-facing surface

Used by people and software to log in and manage their own sessions.
Specified in [authentication](../spec/authentication.md) and
[federation](../spec/federation.md).
The surface's API document,
[`subject.json`](../../items/server/openapi/subject.json), has every `/v1`
request and response schema; the OAuth 2.0 and OpenID Connect endpoints
there answer errors in the OAuth form (see [errors](errors.md#oauth-20-errors)).

### Login and sessions

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `GET` | `/v1/login/methods` | The sign-in methods this instance accepts: password, passkeys, and each identity provider with its start URL. Readable from any origin. | none | |
| `POST` | `/v1/login/password` | Logs in with a login identifier and password. Paced. | none; browser checks for `client: browser` | |
| `POST` | `/v1/login/secret-key` | A service principal exchanges a secret key for tokens. Native clients only. Paced. | none | |
| `POST` | `/v1/refresh` | Rotates a refresh token for new tokens, with reuse detection. | `refresh_token` in the body (native), or refresh cookie (browser) | |
| `POST` | `/v1/login/tenant` | Moves the session into a tenant where the subject has an active membership, and issues a tenant token. | access token | |
| `POST` | `/v1/sign-out` | Ends the caller's session. | access token, or refresh cookie | |
| `POST` | `/v1/sign-out/others` | Ends every other session of the caller's subject. | access token | |
| `GET` | `/v1/capabilities` | The `konklav:` capabilities the caller holds, for operator tools. | access token | |

### Email-link and phone-code login

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `POST` | `/v1/login/email-link/start` | Asks for a login link by email. Always accepted, so it reveals nothing about which addresses exist. Paced. | none | |
| `POST` | `/v1/login/email-link/complete` | Redeems the link's token for a session. Paced. | none; browser checks for `client: browser` | |
| `POST` | `/v1/login/phone/start` | Asks for a login code by phone. Paced. | none | |
| `POST` | `/v1/login/phone/complete` | Redeems the code for a session. Each guess counts as a login attempt. Paced. | none; browser checks for `client: browser` | |

Konklav sends nothing itself: these emit `delivery.requested` events for a
relying system to deliver.

### MFA and step-up

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `POST` | `/v1/login/mfa` | Proves one MFA factor in a partial session. Once enough are proven, the session is a full one and gets its refresh token. A credential that awaits MFA setup may prove an inactive TOTP factor, which the code activates. Paced. | access token (partial session); browser checks for browser sessions | |
| `POST` | `/v1/step-up` | Proves a factor, the password or a passkey again, refreshing the session's authentication time. Paced. | access token (full session) | |
| `GET` | `/v1/mfa` | The subject's MFA factors. A partial session sees only the active ones. | access token | |
| `GET` | `/v1/credentials` | The subject's active credentials, with the email address, phone number or identity provider each signs in with. Never a secret. | access token (full session) | |
| `POST` | `/v1/mfa/totp` | Registers an inactive TOTP factor. | access token (recent own session, or a partial session whose credential awaits MFA setup) | |
| `POST` | `/v1/mfa/email` | Registers an inactive email-code factor and sends a code to activate it. | access token (recent own session) | |
| `POST` | `/v1/mfa/{id}/activate` | Activates a factor with a code from it. | access token (recent own session) | |
| `POST` | `/v1/mfa/{id}/send` | Sends a code for an email factor, during login or step-up. | access token | |
| `DELETE` | `/v1/mfa/{id}` | Removes a factor. | access token (recent own session) | |

### Passkeys

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `POST` | `/v1/login/passkey/options` | Starts a usernameless passkey login. Limited per client address. Paced. | none | `passkeys` |
| `POST` | `/v1/login/passkey` | Finishes a passkey login with a discoverable passkey. Paced. | none; browser checks for `client: browser` | `passkeys` |
| `POST` | `/v1/step-up/passkey/options` | Starts a step-up with one of the subject's passkeys; finish it with `POST /v1/step-up`. Paced. | access token (full session) | `passkeys` |
| `GET` | `/v1/passkeys` | The caller's active passkeys. | access token (full session) | |
| `POST` | `/v1/passkeys/registration/options` | Starts registering a passkey. | access token (recent full session of a person) | `passkeys` |
| `POST` | `/v1/passkeys/registration` | Finishes registering a passkey. | access token (recent full session of a person) | `passkeys` |
| `DELETE` | `/v1/passkeys/{id}` | Revokes one of the caller's passkeys and ends the other sessions started with it. | access token (recent full session) | |

### Password

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `POST` | `/v1/password-reset/start` | Asks for a password reset. Always accepted. Paced. | none | |
| `POST` | `/v1/password-reset/complete` | Sets a new password with the reset token and ends every session of the subject. Paced. | none (the reset token) | |
| `POST` | `/v1/password/change` | Changes the password given the current one. Keeps the caller's session and ends the others. Paced. | access token (own session) | |

### Impersonation

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `POST` | `/v1/impersonate` | Starts a time-bounded session as another subject. Its tokens carry the caller in `act`, and it ends with the caller's session. | access token (own session) holding `konklav:subject:impersonate` | |

### Invites

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `POST` | `/v1/invites/preview` | What an invite is for, so a login application can say who invites the holder to what. Paced. | none (the invite token) | |
| `POST` | `/v1/invites/redeem` | Redeems an invite: with a password for an emailed invite's address, as a signed-in subject, or with an existing account's identifier and password. Paced. | none (the invite token); an access token when a signed-in subject redeems a link-only invite | |
| `POST` | `/v1/tenants/{id}/invites` | Makes a link-only invite into the tenant. The token is shown once. | access token (own session) holding the tenant capability `konklav:tenant:invite` there | |
| `GET` | `/v1/tenants/{id}/invites` | The tenant's link-only invites, newest first. | as above | |
| `GET` | `/v1/tenants/{id}/invites/roles` | The roles the caller's invites may give in the tenant. | as above | |
| `POST` | `/v1/tenants/{id}/invites/{invite}/revoke` | Revokes one of the tenant's link-only invites. | as above | |

### Access requests

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `GET` | `/v1/tenants/{id}/access-request` | The caller's latest access request for the tenant. | access token (own session) | `access_requests` |
| `POST` | `/v1/tenants/{id}/access-request` | Asks for a membership in the tenant. | access token (own session) | `access_requests` |
| `DELETE` | `/v1/tenants/{id}/access-request` | Withdraws the caller's pending request. | access token (own session) | `access_requests` |
| `GET` | `/v1/tenants/{id}/access-requests` | The tenant's access requests, newest first. | access token (own session) holding the tenant capability `konklav:tenant:admit` there | |
| `POST` | `/v1/tenants/{id}/access-requests/{request}/approve` | Approves a request, giving only roles the caller holds there. | as above | |
| `POST` | `/v1/tenants/{id}/access-requests/{request}/deny` | Denies a request. | as above | |

A tenant that takes no access requests answers like a missing one.

### Identity providers

Sign-in through an [identity provider](../spec/federation.md#identity-providers).
`{provider}` is the provider's id in `identity_providers`; an id that isn't
configured answers `404`.

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `GET` | `/v1/login/oidc/{provider}/start` | Redirects the browser to the provider to sign in. | none | `identity_providers`, `browser` |
| `GET` | `/v1/login/oidc/{provider}/callback` | Where the provider returns the browser. Starts the session, or a partial one when local MFA is needed. | none (the `konklav_oidc` state cookie) | `identity_providers`, `browser` |
| `POST` | `/v1/login/oidc/partial` | Hands the page, once, the partial access token a federated sign-in left in the `konklav_partial` cookie, for completing MFA with `POST /v1/login/mfa`. | browser checks and the `konklav_partial` cookie | `browser` |
| `POST` | `/v1/credentials/oidc/{provider}/link` | Starts linking a provider account to the signed-in subject. The browser then goes to the returned `authorization_url`. | access token, browser checks | `identity_providers`, `browser` |

### Login requests and the native login hand-off

A [login request](../spec/authentication.md#native-login-hand-off) is
started by an OIDC client (`kind` `oidc`, needs `oidc_provider`) or by a
native app (`kind` `native`, needs `native_handoff`). The login application
reads it and accepts or refuses it.

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `GET` | `/v1/login-requests/{id}` | What the login application needs to know to satisfy the request. | none (the request id) | `oidc_provider` or `native_handoff`, by kind |
| `POST` | `/v1/login-requests/{id}/accept` | Accepts the request for the signed-in subject, and answers where to send the browser. | access token, browser checks | as above |
| `POST` | `/v1/login-requests/{id}/reject` | Refuses the request, and answers where to send the browser. | browser checks | as above |
| `GET` | `/v1/login-requests/native/authorize` | A native app's start: a loopback `redirect_uri`, a PKCE `S256` challenge, `dpop_jkt`, `state` and an allowed `app`. Sends the browser to the login application. | none | `native_handoff` |
| `GET` | `/v1/login-requests/native/resume` | Where the browser resumes once the request is accepted. Redirects to the loopback URI with a single-use code. | none | `native_handoff` |
| `POST` | `/v1/login-requests/native/token` | Exchanges the code, its verifier and the redirect URI for a new bound session with the refresh token in the body. Paced. | a DPoP proof made with the `dpop_jkt` key | `native_handoff` |
| `GET` | `/v1/oauth2/login-requests/{id}` | **Deprecated** alias of `GET /v1/login-requests/{id}`, until the next major version. | as the target | as the target |
| `POST` | `/v1/oauth2/login-requests/{id}/accept` | **Deprecated** alias of `POST /v1/login-requests/{id}/accept`. | as the target | as the target |
| `POST` | `/v1/oauth2/login-requests/{id}/reject` | **Deprecated** alias of `POST /v1/login-requests/{id}/reject`. | as the target | as the target |

### OpenID provider

Konklav as an [OpenID provider](../spec/federation.md#openid-provider) for
OIDC clients registered on the control plane. `/v1/oauth2/token`,
`/v1/oauth2/userinfo` and `/v1/oauth2/revoke` also answer CORS preflights
(`OPTIONS`) from registered public clients' origins.

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `GET` | `/.well-known/openid-configuration` | Discovery metadata. Served at the issuer root, readable from any origin. | none | `oidc_provider` |
| `GET` | `/v1/oauth2/authorize` | The authorization endpoint. Starts a login request and sends the browser to the login URL. | none | `oidc_provider` |
| `POST` | `/v1/oauth2/authorize` | The same request as a form. | none | `oidc_provider` |
| `GET` | `/v1/oauth2/authorize/resume` | Where the browser resumes after the login application answered. Redirects to the client with a code or an error. | none | `oidc_provider` |
| `POST` | `/v1/oauth2/token` | The token endpoint: `authorization_code`, `refresh_token`, `client_credentials`, and the JWT bearer grant. DPoP optional or required, by client and `oidc_provider.require_dpop`. | client authentication; for the JWT bearer grant, the assertion alone | `oidc_provider`; `identity_providers` for the JWT bearer grant |
| `GET` | `/v1/oauth2/userinfo` | Claims about the token's subject. | access token issued to an OIDC client (`Bearer` or `DPoP`) | `oidc_provider` |
| `POST` | `/v1/oauth2/userinfo` | The same, with the token in the header or the form body. | as above | `oidc_provider` |
| `POST` | `/v1/oauth2/revoke` | Revokes the session behind a refresh or access token the client was issued (RFC 7009). | client authentication | `oidc_provider` |
| `GET` | `/v1/oauth2/logout` | RP-initiated logout: with a valid `id_token_hint`, ends the sign-in and the client sessions started from it, then redirects to a registered `post_logout_redirect_uri`. | none (`id_token_hint`) | `oidc_provider` |

### Peering

For a downstream instance or other confidential OIDC client, about the
subjects that have had a session for it. See
[federation between instances](../spec/federation.md#federation-between-instances).

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `POST` | `/v1/oauth2/peer/events` | The client's view of the change feed. | client authentication (confidential clients only) | `oidc_provider` |
| `POST` | `/v1/oauth2/peer/subjects` | Whether a subject is still active, and the claims the client would receive for it. | client authentication (confidential clients only) | `oidc_provider` |

### Login page

The built-in [login page](configuration.md#login_page-optional), served at
the issuer root. These paths exist only with `login_page` enabled.

| Method | Path | Purpose | Authentication | Needs |
|---|---|---|---|---|
| `GET` | `/login` | Redirects to `/login/`, keeping the query. | none | `login_page` |
| `GET` | `/login/` | The page. | none | `login_page` |
| `GET` | `/login/config.json` | Which sign-in methods are configured, and the page's branding, for the page. | none | `login_page` |
| `GET` | `/login/brand/{name}` | The deployment's `logo` or `favicon`, from `logo_file` and `favicon_file`. | none | `login_page` |
| `GET` | `/login/{*path}` | The page's other files. | none | `login_page` |

## Relying surface

Used by [relying systems](../spec/relying-systems.md) to fetch keys and
authorization data, ask for decisions and read events. Every `/v1` endpoint
here needs a **service principal**. `/.well-known/jwks.json` is also served
here (see [listeners](#listeners)). The surface's API document,
[`relying.json`](../../items/server/openapi/relying.json), has every
request and response schema.

### Entitlements and checks

| Method | Path | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/v1/entitlements/{subject}` | A subject's global entitlements. | service principal |
| `GET` | `/v1/entitlements/{subject}/{tenant}` | A subject's entitlement set in a tenant. | service principal |
| `POST` | `/v1/check` | Decides a check from current state, including whether the token's session is still valid. | service principal |
| `GET` | `/v1/registered-scopes/{kind}/{id}` | A registered scope's tenant, state and containing scopes. | service principal |
| `GET` | `/v1/role-holders/{tenant}/{role}` | The subjects holding one of the tenant's roles now, by subject id (`after`, `limit`): active subjects whose active membership has an assignment of the role that isn't at a scope, or, in `root`, a global assignment of a global role. An unknown tenant is refused like one the caller may not list in; an unknown role is `NOT_FOUND`. | service principal holding the tenant capability `konklav:tenant:holders` there, or globally |
| `GET` | `/v1/erased-subjects` | The erased subjects in the order they were erased (`since`, `after`, `limit`), for catching up on `subject.erased` events the feed no longer holds. | service principal |

### Change feed

Specified in [change feed](../spec/change-feed.md).

| Method | Path | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/v1/events` | The feed as Server-Sent Events. Each event's `id` is its cursor; reconnect with `Last-Event-ID`. | service principal |
| `GET` | `/v1/events/batch` | The feed as paged JSON (`after`, `kinds`, `limit`). | service principal |
| `GET` | `/v1/session-states/{id}` | A session's state, shaped like a `session.changed` payload. | service principal |

## Control-plane surface

Used to administer the [Konklav control plane](../spec/tenancy-and-identity.md).
Every endpoint needs an **operator** holding the control-plane capability
in the table, or `konklav:control:all`, or the bootstrap token. The
capabilities, request and response schemas and errors are in the API
document,
[`control-plane.json`](../../items/server/openapi/control-plane.json), as
`x-konklav-capability` on each operation. The [operator CLI](../../items/cli/README.md)
covers the same operations.

### Tenants and memberships

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/tenants` | Lists tenants. | `konklav:tenants:manage` |
| `GET` | `/v1/tenants/{id}` | Gets a tenant. | `konklav:tenants:manage` |
| `PUT` | `/v1/tenants/{id}` | Creates a tenant. | `konklav:tenants:manage` |
| `PUT` | `/v1/tenants/{id}/facts` | Replaces a tenant's facts. | `konklav:tenants:manage` |
| `PUT` | `/v1/tenants/{id}/key` | Gives a tenant that has none a key. | `konklav:tenants:manage` |
| `PATCH` | `/v1/tenants/{id}/metadata` | Merge-patches a tenant's metadata. | `konklav:tenants:manage` |
| `PUT` | `/v1/tenants/{id}/state` | Sets a tenant's state. | `konklav:tenants:manage` |
| `GET` | `/v1/memberships/{id}` | Gets a membership. | `konklav:tenants:manage` |
| `PUT` | `/v1/memberships/{id}` | Creates a membership. | `konklav:tenants:manage` |
| `POST` | `/v1/memberships/{id}/end` | Ends a membership. | `konklav:tenants:manage` |
| `PUT` | `/v1/memberships/{id}/facts` | Replaces a membership's facts. | `konklav:tenants:manage` |
| `PATCH` | `/v1/memberships/{id}/metadata` | Merge-patches a membership's metadata. | `konklav:tenants:manage` |
| `GET` | `/v1/tenants/{id}/memberships` | Lists a tenant's memberships. | `konklav:tenants:manage` |

### Access requests

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/access-requests` | Lists access requests, newest first. | `konklav:tenants:manage` |
| `GET` | `/v1/access-requests/{id}` | Gets an access request. | `konklav:tenants:manage` |
| `POST` | `/v1/access-requests/{id}/approve` | Approves an access request: the subject becomes a member of the tenant. | `konklav:tenants:manage` |
| `POST` | `/v1/access-requests/{id}/deny` | Denies an access request. | `konklav:tenants:manage` |

### Subjects and credentials

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/subjects` | Lists subjects, each with the login identifiers its active credentials sign in with. | `konklav:subjects:manage` |
| `GET` | `/v1/subjects/{id}` | Gets a subject. | `konklav:subjects:manage` |
| `PUT` | `/v1/subjects/{id}` | Creates a subject. | `konklav:subjects:manage` |
| `POST` | `/v1/subjects/{id}/disable` | Disables a subject. | `konklav:subjects:manage` |
| `POST` | `/v1/subjects/{id}/enable` | Enables a disabled subject. | `konklav:subjects:manage` |
| `POST` | `/v1/subjects/{id}/erase` | Erases a subject. | `konklav:subjects:erase` |
| `PATCH` | `/v1/subjects/{id}/metadata` | Merge-patches a subject's metadata. | `konklav:subjects:manage` |
| `GET` | `/v1/subjects/{id}/personal-data` | Gets the personal data report of a subject. | `konklav:subjects:manage` |
| `PUT` | `/v1/credentials/{id}/break-glass` | Marks a credential as break-glass. | `konklav:subjects:manage` |
| `PUT` | `/v1/credentials/{id}/mfa-requirement` | Sets how many MFA factors a password credential requires (`mfa_factors_required`) and whether its subject sets them up when next signing in (`mfa_setup_pending`). | `konklav:subjects:manage` |
| `PATCH` | `/v1/credentials/{id}/metadata` | Merge-patches a credential's metadata. | `konklav:subjects:manage` |
| `POST` | `/v1/credentials/{id}/replace` | Replaces a password. | `konklav:subjects:manage` |
| `POST` | `/v1/credentials/{id}/revoke` | Revokes a credential. | `konklav:subjects:manage` |
| `PUT` | `/v1/credentials/{id}/session-flags` | Sets a credential's session flags. | `konklav:subjects:manage` |
| `PUT` | `/v1/credentials/{id}/slots/{slot}/expiry` | Sets when one slot of a secret key expires. | `konklav:subjects:manage` |
| `POST` | `/v1/credentials/{id}/slots/{slot}/rotate` | Rotates one slot of a secret key. | `konklav:subjects:manage` |
| `POST` | `/v1/subjects/{id}/credentials` | Creates a credential for a subject. | `konklav:subjects:manage` |

### Sessions and signing keys

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/sessions` | Lists sessions. | `konklav:sessions:manage` |
| `POST` | `/v1/sessions/revoke` | Revokes the sessions matching a filter. | `konklav:sessions:manage` |
| `GET` | `/v1/sessions/{id}` | Gets a session. | `konklav:sessions:manage` |
| `GET` | `/v1/signing-keys` | Lists signing keys. | `konklav:keys:manage` |
| `GET` | `/v1/audit` | Lists audit records, newest first, by `actor`, `target` (an id the record names), `operation`, `since` and `until`. Every control-plane change that succeeds writes one, in its transaction. | `konklav:audit:read` |
| `POST` | `/v1/signing-keys/{kid}/revoke` | Revokes a signing key. | `konklav:keys:manage` |

### Authorization

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/catalog` | Gets the action catalog. | `konklav:authz:manage` |
| `PUT` | `/v1/catalog` | Replaces the action catalog. | `konklav:authz:manage` |
| `GET` | `/v1/templates` | Lists role templates. | `konklav:authz:manage` |
| `GET` | `/v1/templates/{key}` | Gets a role template. | `konklav:authz:manage` |
| `PUT` | `/v1/templates/{key}` | Creates or replaces a role template. | `konklav:authz:manage` |
| `PATCH` | `/v1/templates/{key}/metadata` | Merge-patches a template's metadata. | `konklav:authz:manage` |
| `GET` | `/v1/tenants/{id}/roles` | Lists a tenant's roles. | `konklav:authz:manage` |
| `GET` | `/v1/tenants/{id}/roles/{key}` | Gets a role. | `konklav:authz:manage` |
| `PUT` | `/v1/tenants/{id}/roles/{key}` | Creates or replaces a role. | `konklav:authz:manage` |
| `DELETE` | `/v1/tenants/{id}/roles/{key}` | Deletes a role. | `konklav:authz:manage` |
| `PATCH` | `/v1/tenants/{id}/roles/{key}/metadata` | Merge-patches a role's metadata. | `konklav:authz:manage` |
| `DELETE` | `/v1/assignments/{id}` | Ends a role assignment. | `konklav:authz:manage` |
| `POST` | `/v1/memberships/{id}/assignments` | Assigns a tenant role to a membership. | `konklav:authz:manage` |
| `GET` | `/v1/subjects/{id}/global-assignments` | Lists a subject's global role assignments. | `konklav:authz:manage` |
| `POST` | `/v1/subjects/{id}/global-assignments` | Assigns a global role to a subject. | `konklav:authz:manage` |
| `GET` | `/v1/subjects/{id}/entitlements` | Gets a subject's entitlements. | `konklav:authz:manage` |
| `GET` | `/v1/subjects/{id}/explain` | Explains why a subject holds an action or not. | `konklav:authz:manage` |
| `POST` | `/v1/subjects/{id}/explain-decision` | Explains an authorization decision. | `konklav:authz:manage` |

### Shares

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/shares/{id}` | Gets a share. | `konklav:authz:manage` |
| `PUT` | `/v1/shares/{id}` | Offers a share or changes its terms. | `konklav:authz:manage` |
| `POST` | `/v1/shares/{id}/accept` | Accepts a share. | `konklav:authz:manage` |
| `PATCH` | `/v1/shares/{id}/metadata` | Merge-patches a share's metadata. | `konklav:authz:manage` |
| `POST` | `/v1/shares/{id}/revoke` | Revokes a share. | `konklav:authz:manage` |
| `GET` | `/v1/tenants/{id}/shares` | Lists a tenant's shares. | `konklav:authz:manage` |

### Registered scopes

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/registered-scopes` | Lists registered scopes, active and removed, in kind and id order, optionally of one tenant, kind or state; pages with `after_kind` and `after_id`. | `konklav:scopes:register` |
| `POST` | `/v1/registered-scopes` | Records and removes registered scopes in a batch. | `konklav:scopes:register` |
| `PUT` | `/v1/registered-scopes/{kind}/{id}` | Records a registered scope. | `konklav:scopes:register` |
| `DELETE` | `/v1/registered-scopes/{kind}/{id}` | Removes a registered scope. | `konklav:scopes:register` |

### Invites

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/invites` | Lists invites, newest first, optionally by tenant, `state`, `email` or metadata. | `konklav:invites:manage` |
| `POST` | `/v1/invites` | Invites someone, optionally to a tenant with `roles`, and with `global_roles` (`konklav:control:all` for one naming a `konklav:` action); a sign-up invite's `mfa_factors_required` makes the newcomer set up MFA when signing up. | `konklav:invites:manage` |
| `GET` | `/v1/invites/{id}` | Gets an invite, without its token. | `konklav:invites:manage` |
| `PATCH` | `/v1/invites/{id}/metadata` | Merge-patches an invite's metadata. | `konklav:invites:manage` |
| `POST` | `/v1/invites/{id}/revoke` | Revokes an invite, so it can no longer be redeemed. | `konklav:invites:manage` |

### OIDC clients

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `GET` | `/v1/oidc/clients` | Lists OIDC clients. | `konklav:clients:manage` |
| `GET` | `/v1/oidc/clients/{id}` | Gets an OIDC client. | `konklav:clients:manage` |
| `PUT` | `/v1/oidc/clients/{id}` | Registers or replaces an OIDC client. | `konklav:clients:manage` |
| `DELETE` | `/v1/oidc/clients/{id}` | Disables an OIDC client. | `konklav:clients:manage` |
| `PATCH` | `/v1/oidc/clients/{id}/metadata` | Merge-patches an OIDC client's metadata. | `konklav:clients:manage` |
| `POST` | `/v1/oidc/clients/{id}/secret` | Issues a new OIDC client secret. | `konklav:clients:manage` |

### Import

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `POST` | `/v1/import/credentials` | Imports credentials. | `konklav:import` |
| `POST` | `/v1/import/mfa-factors` | Imports MFA factors. | `konklav:import` |
| `POST` | `/v1/import/sessions` | Imports sessions. | `konklav:import` |
| `POST` | `/v1/import/subjects` | Imports subjects. | `konklav:import` |

### Batches

| Method | Path | Purpose | Capability |
|---|---|---|---|
| `POST` | `/v1/batch` | Applies operations in order, all or nothing. | any capability; each operation needs its own |
