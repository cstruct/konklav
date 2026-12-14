# Changelog

This file lists what each Konklav release added, changed, deprecated, removed or fixed, for people who run Konklav and for those who integrate relying systems with it. Versions follow the server, `konklav-server`. Every package (the Docker image `cstruct/konklav`, the published Rust crates and the Python packages `konklav-relying`, `konklav-control-plane` and `konklav-fastapi`) is released at the same version, and packages require each other at exactly that version. Release archives and notes are on [GitHub releases](https://github.com/cstruct/konklav/releases). The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Each release that adds database migrations says so under Upgrading. Run `konklav-server migrate` before serving the new version: `/readyz` reports not ready while migrations are pending.

## [Unreleased]

### Added

- The login page changes the password of the person signed in, from the current one, and says that this signed them out everywhere else.
- The login page signs the person out everywhere else (`POST /v1/sign-out/others`), after asking.
- The login page offers passkeys in the email field's autofill, where the browser supports it, renewing the request before its five-minute ceremony expires.
- The login page's account view shows whom the person is signed in as, and lets them register, list and remove passkeys, list and remove second factors (never below what their account requires), and link identity providers they haven't yet. Changes to how they sign in ask for the password or a passkey again when the sign-in is over ten minutes old.
- When an identity provider's account isn't linked to anyone, the login page offers to sign in another way and then links it.
- `login_page.email_link`, `phone_code` and `email_factors` make the login page offer sign-in with an emailed link (`{issuer}/login/#email-link=<token>`), sign-in with a code by SMS, and setting up email-code factors. Turn each on only where a relying system delivers those challenges.
- `login_page.logo_file`, `favicon_file` and `accent_color` brand the login page. The server reads the files at startup, refuses to start when one can't be read, is over 512 KiB or isn't an image type the page shows, and serves them at `/login/brand/logo` and `/login/brand/favicon`.
- The login page speaks the first of the browser's preferred languages it has: English and, new, Swedish.
- `GET /v1/credentials` lists the caller's active credentials with the email address, phone number or identity provider each signs in with, and how many MFA factors each requires. Never a secret.
- An audit log of the control plane. Every change that succeeds, alone or in a batch, writes an audit record in its own transaction: the operator's subject and session (none for the bootstrap token), the method and route, the path and the ids it names, what it created, the status and the batch. Records hold no request or answer bodies, never change, and are kept for `retention.audit_days` (365). `GET /v1/audit` lists them by `actor`, `target`, `operation`, `since` and `until`, and needs the new `konklav:audit:read` capability. `audit.events` also puts each on the change feed as `audit.recorded`, for a SIEM. `konklav audit list`, the Python control-plane client's `audit.list` and `iter`, and the console's Audit log page read it.
- `GET /v1/registered-scopes` lists registered scopes, active and removed, in kind and id order, optionally only one tenant's, one kind or one state, a page at a time (`after_kind` and `after_id`). It needs `konklav:scopes:register`. The Python control-plane client has `registered_scopes.list` and `iter`.
- `GET /v1/invites` also filters by `state` and by `email`, and `konklav invites list` takes `--state` and `--email`; the Python control-plane client's `invites.list` and `iter` take `state` and `email`.
- Each subject `GET /v1/subjects` lists carries `identifiers`: the login identifiers of its active passwords, email links, phone codes and secret keys. `konklav subjects list` shows them.
- The console lists, shows and revokes invites; changes a credential's MFA requirement, session flags and secret-key slot expiry, offering the expiry right after a rotation; and has pages for each session, access request, OIDC client, invite and share.
- The console edits metadata on subjects, credentials, tenants, memberships, invites, shares and OIDC clients, saving only what changed and only if no one else changed it since, and filters the subject, tenant, membership and invite lists by metadata.
- The console lists a tenant's shares, offers, accepts and revokes them, lists, records and removes registered scopes, and applies a pasted or uploaded batch after previewing it.
- `oidc_provider.published_key_files` publishes more P-256 or RSA keys in JWKS without signing ID tokens, so ID-token keys rotate like access-token keys: publish the next key, switch to it, and keep the previous one published while its ID tokens are in use. [Rotating signing keys](docs/guides/key-rotation.md) walks through both.
- The `rate_limits` section sets the login rate limits: failures per identifier and per address, codes sent, TOTP failures and passkey logins started, each a list of windows. Left out, each keeps today's values. `serve` and `check-config` refuse a limit with no windows, a window outside 1 second to 30 days, or a count below one.
- `examples/deployment` has an OpenTelemetry Collector config that serves Konklav's metrics for Prometheus (`docker compose --profile metrics`). The new [metrics reference](docs/reference/metrics.md) lists every metric and its Prometheus name, and the [metrics guide](docs/guides/metrics.md) says what to watch.
- The operator CLI covers the rest of the common control plane: `memberships list|get|create|end|set-facts`; `credentials list|add|revoke|replace|rotate|set-expiry|set-mfa`, printing a secret key's secrets or a generated password once; `access-requests list|get|approve|deny`; `entitlements SUBJECT [--tenant] [--action]`; `templates list|get|put` and `catalog get|put`; `tenants set-facts` and `set-key`; `clients list|get|put|disable|secret`; `signing-keys list|revoke`; `subjects erase` and `personal-data`; `metadata patch` for any object with metadata, with `--if-match`; and `--metadata` on `tenants create`, `subjects create` and `memberships create`.
- `konklav profiles list|use|show|delete`, and `konklav completions bash|zsh|fish|powershell`.
- `--all` on every paged list follows every page, printing one array with `--json`; `--jsonl` prints a row per line.
- `KONKLAV_URL`, `KONKLAV_CONTROL_URL` and `KONKLAV_OUTPUT=json` configure the CLI from the environment, for CI.
### Changed

- Keys in `tokens.published_key_files` and `oidc_provider.published_key_files` may be public keys alone (SPKI PEM), so the next key's private half needn't be deployed before it signs.
- The duration histograms (`http.server.request.duration`, `http.client.request.duration`, `konklav.hashing.wait`) have bucket boundaries from 5 ms to 10 s, as OpenTelemetry's HTTP semantic conventions advise, instead of the SDK's defaults, which put nearly every duration in the first bucket. Dashboards built on the old buckets see new `le` values.
- The login page explains every failure in its own words, chosen by the error code; it no longer shows Konklav's error `message`, which may change between releases. A failure with no answer from the server says so, and a failure while the page loads offers to try again.
- When Konklav rate-limits attempts, the login page counts down the wait its `Retry-After` names and keeps retrying disabled until then.
- The login page works with the browser's Back button: from resetting a password, signing up, a sign-in link or code, changing the password or setting up an authenticator app, Back returns to where it was opened instead of leaving the page and its login request.
- The login page moves focus to each new view's heading (or its first field), ties errors to their fields, and announces only status and errors rather than every view change. Password fields have a button that shows what was typed, and new passwords say as they are typed whether they are long enough and whether the two match.
- After "Email me a code", the login page offers to send another, and shows a line while it loads the second factors.
- The console keeps each list's filters and page in its URL, accepts a subject id in the subject search, and shows what each listed subject signs in with.
- The console's forms keep their button disabled until required fields are filled, say "Saved." when a save succeeds and show failures beside the form that failed. Explaining a subject's entitlements waits for the form to be submitted instead of asking Konklav on every keystroke.
- The console confirms destructive actions in its own dialog, which says what ends; break-glass marking now asks too, and revoking sessions by filter names the filter and how many sessions match.
- The console has copy buttons on ids and one-time secrets, labels times as UTC with the local time on hover, shows keyboard focus, folds its navigation into a menu on narrow screens, and remembers a light, dark or system colour scheme.
- The operator CLI asks before it removes, revokes, ends, disables, suspends or replaces anything, naming what will change, and for `sessions revoke --subject` or `--credential`, how many sessions. `--yes` (`-y`) answers for scripts; without a terminal and without `--yes`, such commands exit with 2 before sending anything. `subjects erase` asks for the subject's id to be typed back.
- The operator CLI exits with 5, not 1, when something on the operator's computer fails (the credential store, the configuration directory, a file), and with 3 from every command when Konklav refuses a token even after a refresh. Konklav's error details, such as a failed batch's `operation`, are printed under its message.
- `konklav roles get` prints the role and a table of its policies, assignment tables show each role's key beside its id, and `assignments remove` says when there was no such assignment.

### Deprecated

- Operator CLI forms, which keep working until the next major release with a note on standard error: `roles list TENANT` and `roles get|put|delete TENANT KEY` (use `--tenant TENANT`), `assignments list SUBJECT` (use `--subject`), `subjects set-mfa` (use `credentials set-mfa`), `--before` (use `--after`) and `invites create --expires-in-hours N` (use `--expires-in`, such as `48h` or `7d`).

### Upgrading

- New migration: `add_audit_records`, which adds the audit log and the `konklav:audit:read` capability.

## [1.15.0] - 2026-12-09

### Added

- The login page shows a QR code of the `otpauth://` link when setting up an authenticator app, so the app can scan it instead of the key being typed in.

### Fixed

- The `otpauth://` link from `POST /v1/mfa/totp` names the issuer's host (`auth.example.com`) instead of the whole issuer URL, and the person's email address instead of their subject id, with both percent-encoded. Authenticator apps split the label at its first colon, so they took `http` as the issuer and listed factors under confusing names. The subject id is still used when no credential holds an email address.

### Security

- Requires `serde_json` 1.0.157 or later, which fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.
- Requires `lettre` 0.11.26 or later, which fixes RUSTSEC-2026-0665 to RUSTSEC-2026-0669, among them header and SMTP command injection through line breaks.

## [1.14.0] - 2026-12-02

### Added

- Sign-up invites can require MFA: `mfa_factors_required` on `POST /v1/invites` (with `sign_up`) makes the newcomer's password credential require that many factors. Signing up redeems the invite and starts a partial session in which the newcomer enrolls a TOTP factor (`POST /v1/mfa/totp`) and completes MFA with its code (`POST /v1/login/mfa`), which activates it; the login page leads them through it. `konklav invites create --sign-up --mfa-factors N`.
- Invites can give global roles: `global_roles` on `POST /v1/invites`, with or without a tenant, assigned to whoever redeems the invite, so OIDC clients see them in `groups`. A role naming a `konklav:` action needs `konklav:control:all`, as assigning it does. `konklav invites create --global-role KEY` (repeatable).
- `PUT /v1/credentials/{id}/mfa-requirement` sets how many MFA factors a password credential requires and, with `mfa_setup_pending`, lets its person set up an authenticator app when next signing in, until a sign-in completes MFA. Credentials show `mfa_setup_pending`. `konklav subjects set-mfa CREDENTIAL --mfa-factors N [--mfa-setup]`, and `credentials.set_mfa_requirement` in the Python control-plane client.

### Upgrading

- New migration: `add_credential_mfa_setup`.

## [1.13.0] - 2026-12-02

### Added

- The login page sets up authenticator apps: signed in without a login request, a person adds a TOTP factor, confirming their password or a passkey first when the sign-in is over ten minutes old.
- The login page resets passwords when `login_page.password_reset` is on: it asks for a reset link and sets the new password from `{issuer}/login/#reset=<token>`. Turn it on only where a relying system delivers `reset_password` challenges as links there.
- The login page redeems invites from `{issuer}/login/#invite=<token>`: a link-only invite signed in, by signing in, or by signing up where the invite allows it, and an emailed invite with the password of its address.
- `konklav invites create --link` makes a link-only invite and prints its link to the login page, or its token when the server serves no login page; `--json` adds it as `link`. `--sign-up`, `--public-metadata` and `--metadata` set the invite's fields.

## [1.12.0] - 2026-12-01

### Added

- Reference documentation in [`docs/reference/`](docs/reference/README.md): every configuration setting, HTTP endpoint, change-feed event, error code and environment variable. And this changelog.

- A guide to a first relying system, [`docs/guides/first-integration.md`](docs/guides/first-integration.md), carrying on from the quickstart.
- A deployment to start from, [`examples/deployment`](examples/deployment/README.md): the image and PostgreSQL in Docker Compose, with fresh secrets.
- An API document for the relying surface, `items/server/openapi/relying.json`, like the control plane's: every relying endpoint with its request and response schemas, for generating clients. Its transport types (`CheckRequest`, `CheckResponse`, `ErasedSubjectPage`, `EventPage` and their parts) are now in `konklav-api`.
- An API document for the subject-facing surface, `items/server/openapi/subject.json`: every `/v1` endpoint with its request and response schemas, cookies and redirects included, and the deprecated `/v1/oauth2/login-requests/…` aliases marked deprecated.
- `subject.changed` and `break_glass.used` are now listed among the feed's event kinds in the spec. Both were already emitted.
- Listing who holds a role from a relying system: `GET /v1/role-holders/{tenant}/{role}` on the relying surface, and `role_holders(tenant, role)` in the Rust (`konklav-relying-client`) and Python (`konklav-relying`) relying clients. It answers with the subject ids, paged, of the active subjects whose active membership of the tenant has an assignment of the role that isn't at a scope, so ended memberships and disabled or erased subjects are left out; global roles are named in `root`. The service principal needs the new tenant capability `konklav:tenant:holders` in that tenant, through its membership there, or globally through a global role.

### Upgrading

- New migration: `add_tenant_holders_capability`.

### Fixed

- The docs named the container image `konklav/konklav`; releases publish it as `cstruct/konklav`.
- The README quickstart builds the login page and creates the ID-token key the development configuration needs, without which `serve` fails at startup.

## [1.11.1] - 2026-11-27

There is no 1.11.0. The release commit moved every version from 1.10.1 straight to 1.11.1; the history does not record why.

### Added

- The operator CLI, `konklav` (crate `konklav-cli`). `konklav login` signs in through the browser with the native login hand-off, or at the terminal with `--password` (with MFA) or `--secret-key`; `--no-browser` prints the sign-in URL instead. Every session is bound to a DPoP key kept in the OS keyring or a private file.
- Typed CLI commands for common operator tasks: `tenants`, `subjects`, `invites`, `roles`, `assignments`, `sessions`, `explain` and `batch apply`, with tables by default or `--json`. `logout`, `whoami` and a raw `api` command cover the rest.
- The native login hand-off: with `native_handoff { enabled true }`, a native app on the subject's computer, such as the operator CLI, signs in through the login application with a loopback redirect URI, PKCE and a DPoP key, and gets a bound native session of its own. It works without the OpenID provider. `native_handoff.login_url`, `apps` and `session_lifetime_seconds` (12 hours by default) configure it.
- `control.require_dpop` refuses access tokens on the control plane that aren't DPoP-bound, except the bootstrap token.
- Login applications answer login requests at `/v1/login-requests/{id}` (with `/accept` and `/reject`), whichever kind of requester started them. The built-in login page confirms native requests.
- `konklav-token` gains a DPoP proof signer, `ProofSigner`, behind the new `sign` feature.
- First release of the `konklav-api` and `konklav-cli` crates on crates.io. The release attaches `konklav` archives for x86_64 and aarch64 Linux, aarch64 macOS and x86_64 Windows, with `SHA256SUMS`.

### Deprecated

- `/v1/oauth2/login-requests/{id}` (and its `/accept` and `/reject`) are now aliases of `/v1/login-requests/{id}`. Move login applications to the new paths.

### Upgrading

- New migration: `add_native_login_requests`.
- To sign the CLI in through the browser, turn on `native_handoff`. If the control plane is served at a base URL of its own, list it in `tokens.dpop_urls` and pass it to the CLI with `--control-url`.

## [1.10.1] - 2026-11-24

### Added

- `GET /v1/tenants/{id}/invites/roles` lists the role keys a member may give in an invite into a tenant, so a relying system can offer exactly those.

## [1.10.0] - 2026-11-24

### Added

- An optional login page built into the server. With `login_page { enabled true }`, the subject-facing surface serves it at `/login/`, and it becomes the OpenID provider's login URL unless `oidc_provider.login_url` is set. It covers password with MFA, passkeys, identity providers, single sign-on and tenant selection, keeps tokens out of web storage and binds sessions to a DPoP key. Off-the-shelf OIDC clients can then sign people in without a login application of the deployment's own.
- GitHub and GitHub Enterprise as identity providers (`kind github`). The numeric user id is the `sub`, only verified addresses count as verified, and with `read:org` organizations and teams become a `groups` claim for claim mapping. Identity providers take an optional display `name`.
- Access requests: someone signed in for a tenant they aren't a member of can ask to join it. `access_requests` names the tenants that take requests (or `all_tenants`) and `retry_after_denial_hours`. Operators with `konklav:tenants:manage` decide at `/v1/access-requests`, and members holding the new tenant capability `konklav:tenant:admit` at `/v1/tenants/{id}/access-requests`. Changes emit `access_request.changed`. The login page, the console and the Python control-plane client support them.
- Tenant keys, such as `acme-north`: set at creation or once with `PUT /v1/tenants/{id}/key`, never changed or removed. A key works wherever a tenant can be named by its UUID. Tokens, events and stored records keep the UUID; `tenant.changed` carries the key.
- Bootstrap format 1.2: a tenant's `key` is stored as its tenant key, a tenant may have both an `id` and a `key`, and `tenants.csv` gains a `key` column. Export writes keys.
- `GET /v1/login/methods`, a public list of the sign-in methods an instance accepts.
- Members invite into their own tenant: a member whose full session holds `konklav:tenant:invite` tenant-wide makes, lists and revokes link-only invites at `/v1/tenants/{id}/invites` on the subject-facing surface, giving only roles they hold there and none naming a `konklav:` action.
- Invites may let a newcomer sign up (`sign_up`): redeemed with an email and a password, the invite creates an unverified account and joins the tenant. The invite preview says whether it allows this.
- Every invite records its inviter as `invited_by`.
- `decide_for_subject` in the relying SDK, Rust and Python, decides for a subject in a tenant without a token, from the cached entitlement set. Anything only a token carries is unmet, with the new deny reason `no_token` for step-up. It fails closed while the cached sets can't be trusted.

### Changed

- `oidc_provider.login_url` is now optional when the login page is enabled.
- Identity providers keep their configuration order, and configuring one id twice is refused.
- Release binaries are built with fat LTO, which makes `konklav-server` about a third smaller.

### Upgrading

- New migrations: `add_tenant_invite_capability`, `add_access_requests`, `add_tenant_keys`.
- Bootstrap sets in formats 1.0 and 1.1 keep their meaning.

## [1.9.0] - 2026-11-23

This release is mostly a security review. Several fixes change behaviour; see Upgrading.

### Added

- Catalog actions and groups can vouch for other actions. When a request's route decision allows, its later decisions count the vouched actions as granted. `/v1/check` takes `route_authority`, and `decide_accepted` takes a `route` flag in Rust and Python. konklav-axum and konklav-fastapi mark their layer's decision as the route decision, and konklav-fastapi gains `RequestDecider`.
- `oidc_provider.backchannel_logout_private_addresses` allows back-channel logout tokens to private addresses. It is off by default.
- konklav-fastapi: `KonklavRoutes(unprotected=...)` names plain routes and mounts that are served without a route policy.
- konklav-axum and konklav-fastapi: `public_origin` sets the origin DPoP proofs must name, and `trust_host_header` restores the old Host-based behaviour for tests or a proxy that refuses every other Host. `OptionalTokenOfAnyKind` gives a public route a token of any kind.
- A security policy, `SECURITY.md`.

### Changed

- `serve` and `check-config` refuse a bootstrap token or TOTP key the repository has published, and require the issuer and the claims hook URL to be `https` or plain HTTP on a loopback host. A development configuration is exempt.
- OIDC client registrations need `https` URLs, or plain `http` on a loopback host, for redirect, login, post-logout and back-channel logout URIs. Logout tokens go only to public addresses unless allowed.
- The server's outbound HTTP clients follow no redirects and read at most 1 MiB of an answer.
- The relying clients time out after 10 seconds (the feed after its missed-heartbeat window) and follow no redirects. The Rust `ClientConfig` redacts its secret.
- The DPoP check now runs on every listener, so a relying surface on a listener of its own requires proofs for bound tokens, and refuses partial sessions.
- The relying core decides through the check API after the feed reconnects until it has caught up, and after a `signing_keys.changed` or `reset` event until a JWKS fetched after it arrives. Feed streams mark the point they catch up with `caught_up`.
- On public routes, `OptionalToken` gives only an `identity` or `tenant` token.
- konklav-fastapi refuses to start with a plain route or mount that declares no `RoutePolicy`, unless named in `unprotected`.
- Per-address limits key IPv6 clients by their /64 and IPv4-mapped addresses as IPv4, and an unparsable `X-Forwarded-For` hop ends the walk, on the server and in the relying integrations.
- Passkey login starts are limited per client address (300 in ten minutes, 5000 a day).
- The password hashing queue is bounded: a request that finds no place gets `503 OVERLOADED`.
- Stored Argon2 hashes may ask for at most 256 MiB, 16 iterations and a parallelism of 16. Imports and bootstrap sets refuse others.
- In the relying core, one DPoP key takes at most a hundredth of the replay set (`dpop_replay_capacity`), and a proof's `jti` may be at most 128 bytes.
- Control-plane batches need at least one capability, or the bootstrap token.
- New TOTP seeds are encrypted bound to their factor and subject.
- The console declares a Content-Security-Policy. Its README lists the headers a deployment must add.
- Development and example ports are published on loopback only.
- Breaking for Rust callers: `Decision::Allow` gained `vouches`, `decide_accepted` gained `route: bool`, `ExplainInput` and `DecisionExplanation` gained `route`, and `Reason` gained `Vouched`.

### Fixed

- Narrower control-plane capabilities could lead to more: secret-key rotation, imports, deny policies, disabled operators and OIDC client bindings now respect the `konklav:control:all` reservation.
- An imported session is checked against its subject's credentials, memberships, tenant and the catalog's flags. Importing a subject as `disabled` ends its sessions.
- Invites: a link-only invite redeemed with a password waits until MFA has completed, a subject that isn't active redeems nothing, and the password check of an invite to an existing account counts as a login attempt.
- Phone-code guesses count toward the login limits.
- A password reset checks its token before hashing.
- Replacing a password keeps the credential's session flags, break-glass mark and metadata.
- A passkey gets the restrictive flags of the session that registers it, and impersonation carries the impersonator's session flags.
- A client's session gets the tenant its login request was accepted in.
- `client_credentials` answers `token_type: DPoP` for a bound session.
- Assertion and workload-token ids are remembered for as long as they are accepted.
- A revoked session is no longer upgraded when its MFA factor verifies, and an unknown stored login stage reads as `partial`.
- Writes wait for an erasure in progress, and erasure and reports match only addresses that are the subject's own.
- Shares are locked while offered, accepted or revoked.
- The reference delivery worker skips requests it can never send instead of stopping all later mail.
- TOTP encryption failures no longer reveal their cause to clients.
- Relying SDKs: a DPoP proof is remembered only once its token has verified, a JWKS requested before a key change is not trusted, background work backs off while fetches fail, and ids that are dot segments are refused in request paths.
- konklav-axum: DPoP proofs on nested routes are checked against the whole path, accepted presentations are released however a request ends, and only real upgrade requests count as websockets.
- Bootstrap sets are held to the Argon2 cost limits.

### Upgrading

- New migrations: `add_catalog_vouches`, `lock_subject_before_erased_check`.
- A deployment that copied the repository's secrets, or has an `http` issuer on a non-loopback host with secure cookies, no longer starts.
- Relying systems on konklav-axum or konklav-fastapi that relied on the Host header must set `public_origin`. konklav-fastapi applications with static mounts or plain routes must list them in `unprotected`.
- A relying surface addressed at a URL of its own needs that URL in `tokens.dpop_urls`.
- Provider, claims hook and logout URLs that answer with a redirect must be configured with the final URL.
- Stored OIDC clients with URLs that are now refused keep working, but must get valid ones the next time they are replaced. Clients on Konklav's own network need `backchannel_logout_private_addresses` to receive logout tokens.
- Login attempts recorded for IPv6 clients don't match the new keys, so their counts start over.
- TOTP seeds stored before this release stay unbound until re-enrolled or re-imported.
- A login request accepted before the upgrade and exchanged after it starts its client session without a tenant.

## [1.8.0] - 2026-11-13

### Added

- One accepted presentation can answer every decision of its request until it expires or is released, with `release_accepted` in the core, the Rust client and the Python binding. konklav-axum hands an allowed request's handler a `RequestDecider` for further decisions. A relying system that decides per field, such as a GraphQL server, can then serve DPoP-bound tokens.

## [1.7.0] - 2026-11-12

### Added

- Subject erasure: `POST /v1/subjects/{id}/erase`, behind the new capability `konklav:subjects:erase`, removes the personal data Konklav holds about a subject in one transaction, leaves the subject in the new state `erased` and appends `subject.erased` to the change feed. Erasing an operator needs `konklav:control:all`, and nobody can erase their own subject.
- The personal data report, `GET /v1/subjects/{id}/personal-data`, behind `konklav:subjects:manage`.
- `GET /v1/erased-subjects` on the relying surface lists every erasure in order. The relying SDKs drop an erased subject's cached state and hand the host erasure notices (`RelyingClient::erasures()` in Rust, `on_erasure=` in Python), and both clients gain `erased_subjects(since)`.
- The console downloads personal data reports and erases subjects.
- Opaque, control-plane-only `metadata` on subjects, credentials, invites, tenants, memberships, shares and OIDC clients. `PATCH .../metadata` applies a merge patch, optionally conditional on `If-Match`. Lists filter on top-level keys. `control.metadata_max_bytes` (16384) caps it. Changes emit `metadata.changed`.
- Bootstrap format 1.1, which carries metadata. History, export and the import API carry it too.
- Link-only invites, with no email: the create response shows the token once, for the relying system to share as a link. `POST /v1/invites/preview` shows an invite's state and its new `public_metadata`. `GET /v1/invites` lists invites.
- Credential reads show a federated credential's provider, its `sub` and the email it reported.

### Changed

- Metadata-only writes no longer emit `entitlements.changed` or `share.changed`, and the feed withholds metadata from consumers without the managing capability.
- A session's credential reference may be empty once the session has ended.
- Invite redemption emits `invite.redeemed`.

### Upgrading

- New migrations: `add_metadata`, `add_subject_erasure`.
- `konklav:subjects:manage` doesn't include `konklav:subjects:erase`; grant it to whoever should erase.
- Relying SDKs older than this release ignore `subject.erased`. `docs/architecture/erasure.md` describes what an operator and relying systems must handle.

## [1.6.0] - 2026-11-08

### Added

- `konklav-axum`, route policies and rate limits for Rust relying systems on axum, first published to crates.io in this release. `RelyingClient` gains `accept_request`, `decide_accepted` and `verify_request`.
- Rate limits in the relying SDK, Rust and Python, over several windows per key, optionally shared through a Valkey or Redis 6.2+ store with an in-memory fallback. konklav-fastapi and konklav-axum gain `RouteRateLimit` with key templates and `429` answers with a jittered `Retry-After`. Shared limits need a secret for their key digests.
- Pacing and fake ids in the relying SDKs, so a relying system's own endpoints don't reveal by timing or ids whether a record exists: `pacing` and `fake_ids` in Python and Rust, `RoutePacing` in both integrations and `PacingMiddleware` in konklav-fastapi.
- Access tokens for several audiences: `audiences` in `konklav-token`, the relying config (still read from `audience`), the check API and both Python packages. `RoutePolicy(audiences=...)` narrows them per route.
- Email-link, phone-code and invite logins can start browser sessions, taking `client` and `flags` as password login does.

### Changed

- The single sign-on example is now the notes app, `examples/notes-app`.

## [1.5.0] - 2026-11-06

### Added

- DPoP sender-constrained tokens (RFC 9449). The OpenID provider binds sessions to the proof's key, its access tokens carry `cnf.jkt`, and refresh checks the proof before rotating. Konklav's own session-starting endpoints bind sessions too, and the console signs a proof for every request.
- DPoP settings: `tokens.dpop_urls`, `tokens.dpop_max_age_seconds`, `browser.require_dpop`, `oidc_provider.require_dpop` (`none`, `public_clients` or `all`) and `require_dpop` on OIDC clients.
- The relying SDKs verify DPoP proofs: `decide_request` in Rust and Python, `verify_request` in Python, and `accept_request` with `decide_accepted` to verify once and then decide.
- `konklav-fastapi`, route policies for FastAPI, first published to PyPI in this release. `konklav-relying` gains a framework-free route-policy layer and typed `*_typed` results.
- Restrictive session flags can be confined to tenants whose facts match. Decisions deny with `confined_session` otherwise.
- Decisions can require tenant facts with `tenant_facts`.
- Bootstrap sets carry registered scopes.
- Bootstrap format versions, starting with 1.0, introduced and released in this release. A set declares its version with a top-level `format` key; a set without one is 1.0. A newer minor or another major is refused.
- The Python control-plane client remembers its highest write cursor as `last_cursor`.
- A single sign-on example with DPoP in Docker Compose.

### Changed

- Step-up demands carry `WWW-Authenticate` with `error="insufficient_user_authentication"` (RFC 9470).
- A refused token is challenged in the scheme it came in, and a missing one with both Bearer and DPoP.
- A change of a tenant's facts emits `entitlements.changed`, and entitlement sets carry every portable tenant fact.

### Upgrading

- New migrations: `add_dpop`, `add_session_flag_confinements`.
- Without `tokens.dpop_urls`, Konklav accepts proofs for the issuer and every `browser.allowed_origins` entry, with and without the console's `/control` prefix. Set it if clients address Konklav at other URLs.

## [1.4.0] - 2026-11-03

### Added

- Control-plane batches: `POST /v1/batch` applies several write operations in order, all or nothing. A batch may carry an idempotency key. Settings: `control.batch_max_operations` (100), `control.batch_key_seconds` (600) and `control.batch_key_max_seconds`.
- Every control-plane create is idempotent on a caller-chosen id.
- An OpenAPI document for the control-plane surface, `items/server/openapi/control-plane.json`.
- `konklav-control-plane`, the Python control-plane client, first published to PyPI in this release: sync and async clients with a method per operation, batches, retries and write cursors.
- `konklav-server export` writes the database as a bootstrap set.
- Secret-key slot expiry, `GET /v1/invites/{id}`, invite revocation and MFA factors in subject reads.
- Cross-origin requests to the token, revocation and userinfo endpoints from active public clients' redirect origins.
- Change-feed streams start with a `position` event.

### Changed

- Invite and registered-scope batch answers flatten `Written<T>` like every other write.

### Fixed

- Change-feed events are committed in cursor order, so a reader resuming from its last cursor no longer skips one.

### Upgrading

- New migrations: `order_event_cursors`, `create_batch_results`, `add_challenge_revoked_at`.

## [1.3.0] - 2026-11-02

### Added

- First releases of the relying packages: `konklav-relying` on PyPI (wheels for Linux x86_64 and aarch64, glibc and musl, and macOS aarch64, Python 3.12 and later), and `konklav-core`, `konklav-token`, `konklav-authz`, `konklav-relying` and `konklav-relying-client` on crates.io.

### Fixed

- The Python sdist includes its licence file at its root. PyPI rejected the 1.3.0rc1 sdist for that after its wheels had been uploaded.

## [1.2.0] - 2026-11-01

### Added

- Registered scopes: a relying system records an object's id as belonging to one tenant and its containing scopes, at `PUT`/`DELETE /v1/registered-scopes/{kind}/{id}` or in batches, behind `konklav:scopes:register`. Requirements can then name the object alone, and Konklav enforces the tenant boundary. Changes emit `scope.changed`.
- Optional history, `history { enabled true, retention_days 90 }`, so `explain-decision` can explain a decision as of a past time with `at`.
- Credential session flags: `PUT /v1/credentials/{id}/session-flags`, by import or in a bootstrap set. Every session started with the credential carries them.

### Upgrading

- New migrations: `create_registered_scopes`, `add_history`, `add_credential_session_flags`.

## [1.1.0] - 2026-11-01

### Added

- Templates and roles in bootstrap sets' Styx documents take `metadata`.
- The console shows the Keyhole K mark.

## [1.0.0] - 2026-11-01

First release of Konklav, a standalone identity and access service on PostgreSQL 18 with `pg_jsonschema`.

### Added

- Subjects and credentials: humans and service principals; passwords, secret keys, passkeys, email links and phone codes; MFA, step-up, invites, password reset and change, and impersonation.
- Server-side sessions with refresh rotation, browser cookies, and Ed25519 access tokens published through JWKS.
- Tenants and memberships with facts, the action catalog, templates, roles, assignments, session flags, and the entitlements and check APIs.
- A change feed over SSE, and a relying SDK with a native Rust client and a Python binding.
- Delivery requests on the change feed in place of sending messages.
- The control plane, authorized by `konklav:` capabilities, and the operators' console.
- A bulk import API and the `bootstrap` command.
- OpenID Connect in both directions, peering between Konklav instances and workload tokens.
- The Docker image `cstruct/konklav` for linux/amd64 and linux/arm64, and server and console archives on the GitHub release.

The `v1` tag holds an earlier prototype backed by Feldera, which is not documented here.

[Unreleased]: https://github.com/cstruct/konklav/compare/v1.15.0...HEAD
[1.15.0]: https://github.com/cstruct/konklav/releases/tag/v1.15.0
[1.14.0]: https://github.com/cstruct/konklav/releases/tag/v1.14.0
[1.13.0]: https://github.com/cstruct/konklav/releases/tag/v1.13.0
[1.12.0]: https://github.com/cstruct/konklav/releases/tag/v1.12.0
[1.11.1]: https://github.com/cstruct/konklav/releases/tag/v1.11.1
[1.10.1]: https://github.com/cstruct/konklav/releases/tag/v1.10.1
[1.10.0]: https://github.com/cstruct/konklav/releases/tag/v1.10.0
[1.9.0]: https://github.com/cstruct/konklav/releases/tag/v1.9.0
[1.8.0]: https://github.com/cstruct/konklav/releases/tag/v1.8.0
[1.7.0]: https://github.com/cstruct/konklav/releases/tag/v1.7.0
[1.6.0]: https://github.com/cstruct/konklav/releases/tag/v1.6.0
[1.5.0]: https://github.com/cstruct/konklav/releases/tag/v1.5.0
[1.4.0]: https://github.com/cstruct/konklav/releases/tag/v1.4.0
[1.3.0]: https://github.com/cstruct/konklav/releases/tag/v1.3.0
[1.2.0]: https://github.com/cstruct/konklav/releases/tag/v1.2.0
[1.1.0]: https://github.com/cstruct/konklav/releases/tag/v1.1.0
[1.0.0]: https://github.com/cstruct/konklav/releases/tag/v1.0.0
