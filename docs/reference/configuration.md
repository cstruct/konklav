# Configuration

Every setting `konklav-server` reads, by section. This page is a lookup
reference; the rules the server enforces are in
[the platform spec](../spec/platform.md#configuration), and the source of
truth is [`items/server/src/config.rs`](../../items/server/src/config.rs).
[`config/dev.styx`](../../config/dev.styx) and
[`config/dev.secrets.styx`](../../config/dev.secrets.styx) are a commented
development configuration.

## Sources

The server reads three sources. A later one overrides an earlier one, and
every problem in any of them is reported at once:

1. the config file, `--config` or `KONKLAV_CONFIG`
2. the secrets file, `--secrets` or `KONKLAV_SECRETS`
3. `KONKLAV__*` environment variables: the path in upper case with `__`
   between parts, such as `KONKLAV__LISTEN__SUBJECT=0.0.0.0:8080` or
   `KONKLAV__TELEMETRY__LOGS__LEVEL=debug`. Only single values can be set
   this way, not lists such as `tokens.dpop_urls`.

Settings marked **secret** below are accepted only from the secrets file, and
the secrets file accepts nothing else. The environment can't supply them.

`konklav-server check-config` loads everything `serve` loads, runs the
deployment checks below, and prints `configuration is valid` or the problems.

### Which commands read what

| Command | Sections |
|---|---|
| `serve`, `check-config` | all |
| `migrate` | `database`, `telemetry` |
| `bootstrap`, `export` | `database`, `telemetry`, `mfa`, `control`, `access_requests` |

Keys of sections a command doesn't read are still checked, so a typo is an
unknown-key error for every command.

### Deployment checks

Unless the configuration is a development one (`browser.secure_cookies false`,
or an `http://` issuer on a loopback host), `serve` and `check-config` refuse
to start when:

- `tokens.issuer` or `oidc_provider.claims_hook.url` isn't an `https` URL
- `control.bootstrap_token` or a key in `mfa.totp_keys` is one this
  repository has published in its development or example files

A bootstrap token shorter than 32 characters, or a
`control.bootstrap_token_expires_at` that isn't RFC 3339, is refused in any
configuration.

## Sections

Required settings have no default. A section marked optional may be left out
entirely; its settings then take their defaults or turn the feature off.

### `listen`

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `subject` | address | required | Where the subject-facing surface listens, as `host:port`. |
| `relying` | address | required | Where the relying surface listens. |
| `control` | address | required | Where the control-plane surface listens. |
| `trusted_proxies` | list of IPs | empty | Reverse proxies whose `X-Forwarded-For` is believed when working out a client's address for rate limits. |

Surfaces given the same address share one listener.

### `limits` (optional)

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `request_timeout_seconds` | integer | 30 | How long a request may take to be answered. A change-feed stream counts only until it starts. |
| `max_body_bytes` | integer | 2097152 | The largest request body. |
| `max_concurrent_requests` | integer | 1024 | Requests served at once per listener; more are refused with `OVERLOADED`. |

### `rate_limits` (optional)

Login rate limits. Each is a list of `{window_seconds, limit}` windows, all
of which apply; a limit left out keeps its default windows, and one given
replaces them. [Errors](errors.md#login-rate-limits) lists the defaults.
Windows run from 1 second to 30 days, and limits are at least 1; `serve`
and `check-config` refuse anything else, and a limit with no windows.
Login attempts and challenges are kept as long as the longest window that
counts them.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `identifier` | list of windows | 30 per 10 minutes, 60 per hour, 120 per day | Failed sign-ins per login identifier and credential kind. |
| `address` | list of windows | 100 per 10 minutes, 1000 per day | Failed sign-ins and invite-token checks per client address. |
| `codes_sent` | list of windows | 5 per 10 minutes, 20 per day | Codes and links sent per recipient and purpose. |
| `totp_failures` | list of windows | 5 per 10 minutes, 20 per day | Wrong TOTP codes per factor. |
| `passkey_login_starts` | list of windows | 300 per 10 minutes, 5000 per day | Passkey logins started per client address. |

```styx
rate_limits {
    identifier ({window_seconds 600, limit 10} {window_seconds 86400, limit 50})
}
```

### `database`

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `host` | string | required | PostgreSQL 18 host, with `pg_jsonschema` installed. |
| `port` | integer | required | |
| `name` | string | required | Database name. |
| `user` | string | required | |
| `password` | string, **secret** | required | |
| `max_connections` | integer | 10 | Pool size per instance. |

### `telemetry` (optional)

Logs go to standard error. Exporting traces, metrics and logs over OTLP is off
unless enabled per signal. Settings left out fall back to the standard
`OTEL_EXPORTER_OTLP_*` environment variables.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `service_name` | string | `konklav` | The `service.name` resource attribute. |
| `resource` | list of `{key, value}` | empty | More resource attributes, such as `deployment.environment`. `OTEL_RESOURCE_ATTRIBUTES` is read as well. |
| `otlp.endpoint` | URL | none | The collector's base URL, such as `http://collector:4318`. Over HTTP the signal's path is appended. |
| `otlp.protocol` | `http_protobuf` or `grpc` | `http_protobuf` | |
| `otlp.headers` | map, **secret** | empty | Headers sent with every export, such as an API key. |
| `otlp.timeout_seconds` | integer | 10 | How long an export may take. |
| `metrics.enabled` | bool | false | Export metrics. |
| `metrics.endpoint` | URL | none | Full URL for metrics, overriding `otlp.endpoint`. |
| `metrics.interval_seconds` | integer | 30 | |
| `traces.enabled` | bool | false | Export traces. |
| `traces.endpoint` | URL | none | Full URL for traces, overriding `otlp.endpoint`. |
| `traces.sample_ratio` | number 0–1 | 1.0 | Share of traces sampled. Requests whose caller sampled them are traced either way. |
| `logs.level` | string | `info` | `tracing` filter directives, such as `info,konklav_server=debug`. `RUST_LOG` overrides it. |
| `logs.format` | `text` or `json` | `text` | `json` writes one object per line, with trace and span ids. |
| `logs.export` | bool | false | Export logs over OTLP too. |
| `logs.endpoint` | URL | none | Full URL for logs, overriding `otlp.endpoint`. |

Commands that run once (`migrate`, `bootstrap`, `export`) log but export
nothing.

### `tokens`

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `issuer` | URL | required | The `iss` claim, usually Konklav's public base URL. Must be `https` outside development. |
| `audience` | string | required | The `aud` claim relying systems expect. |
| `access_ttl_seconds` | integer | 900 | Access-token lifetime. |
| `session_lifetime_seconds` | integer | 2592000 (30 days) | Absolute session lifetime; refreshing never extends it. |
| `signing_key_file` | path | required | PKCS#8 PEM file with the Ed25519 key that signs new access tokens. |
| `published_key_files` | list of paths | empty | More Ed25519 keys published in JWKS without signing, such as the next key ahead of a rotation. Each file is a PEM public key (SPKI) or PKCS#8 private key; the public key is enough. See [rotating signing keys](../guides/key-rotation.md). |
| `dpop_urls` | list of URLs | see meaning | Base URLs clients address the surfaces at, which a DPoP proof's `htu` must start with. Defaults to the issuer and each `browser.allowed_origins`, with and without the console's `/control` prefix. List every prefix a reverse proxy mounts a surface under, and a control plane on its own base URL. |

### `oidc_provider` (optional)

Konklav as an OpenID provider. Without it, `/v1/oauth2/*` and discovery answer
404.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `id_token_key_file` | path | required | PKCS#8 PEM file with the P-256 key that signs `ES256` ID tokens. |
| `rsa_key_file` | path | none | PKCS#8 PEM file with an RSA key of at least 2048 bits for `RS256` ID tokens. Clients can't be registered for RS256 without it. |
| `published_key_files` | list of paths | empty | More P-256 or RSA keys published in JWKS without signing ID tokens: the next key ahead of a rotation, or the previous one after it. Each file is a PEM public key (SPKI) or PKCS#8 private key; the public key is enough. See [rotating signing keys](../guides/key-rotation.md). |
| `login_url` | URL | the login page | Where authorization requests send people to sign in, unless the client registered its own. Required unless `login_page` is on. |
| `jwks_uri` | URL | `{issuer}/.well-known/jwks.json` | |
| `dpop_max_age_seconds` | integer | 60 | How old a DPoP proof may be. |
| `require_dpop` | `none`, `public_clients` or `all` | `none` | Which clients must send a DPoP proof with every grant, on top of those registered with `require_dpop`. |
| `backchannel_logout_private_addresses` | bool | false | Allow back-channel logout tokens to loopback, private and link-local addresses, for clients on Konklav's own network. |
| `claims_hook.url` | URL | required in the hook | Where userinfo `POST`s a signed claims request for profile claims Konklav doesn't hold. Must be `https` outside development. |
| `claims_hook.scopes` | map of scope to claims | required in the hook | The scopes the hook serves, such as `profile (name given_name family_name)`. |
| `claims_hook.timeout_ms` | integer | 1500 | |
| `claims_hook.on_failure` | `omit` or `fail` | `omit` | `omit` serves userinfo without the hook's claims; `fail` answers `CLAIMS_HOOK_UNAVAILABLE` (503). |
| `claims_hook.cache_ttl_seconds` | integer | 0 | How long answers are cached; 0 turns caching off. An answer's `Cache-Control` can only shorten it. |
| `claims_hook.cache_entries` | integer | 10000 | The most answers cached at once. |

See [OIDC and federation](../architecture/oidc-and-federation.md).

### `pacing` (optional)

How long authentication endpoints take at least, so response times don't
reveal which login identifiers exist.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `floor_ms` | integer | 1500 | |
| `jitter_ms` | integer | 250 | Each response waits the floor plus or minus up to this much. |

### `browser` (optional)

Browser clients using the refresh cookie. Without it, browser logins are
refused, and `login_page`, `native_handoff` and identity-provider sign-in are
unavailable.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `allowed_origins` | list of origins | required | Origins allowed to use cookie-based endpoints, such as `https://app.example`. |
| `secure_cookies` | bool | true | Set to `false` only for local development over plain HTTP. Doing so makes the configuration a development one. |
| `require_dpop` | bool | false | Refuse browser logins and federated sign-ins that bring no DPoP key, so every browser session is bound. |

### `passkeys` (optional)

Passkey login and registration. Without it, the passkey endpoints answer 404.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `rp_id` | domain | required | The relying party ID passkeys are scoped to, such as `example.com`. WebAuthn doesn't allow IP addresses. |
| `rp_name` | string | required | The name browsers show when a passkey is created. |
| `origins` | list of origins | `browser.allowed_origins` | Pages that may use passkeys; each must be the relying party ID or a subdomain of it. |

### `login_page` (optional)

The login page built into the server, served at `{issuer}/login/`. Needs
`browser`. Turn it on with `login_page { enabled true }`; an empty section
reads as no section. See [`items/login`](../../items/login/README.md).

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | true | |
| `title` | string | `Sign in` | The page's heading and title. |
| `password_reset` | bool | false | Offer password reset links on the page. Turn it on only where a relying system delivers `reset_password` challenges, linking to `{issuer}/login/#reset=<token>`. |
| `email_link` | bool | false | Offer sign-in with an emailed link. Turn it on only where a relying system delivers `email_link` challenges, linking to `{issuer}/login/#email-link=<token>`. |
| `phone_code` | bool | false | Offer sign-in with a code sent by SMS. Turn it on only where a relying system delivers `phone_code` challenges. |
| `email_factors` | bool | false | Offer setting up email-code MFA factors on the page. Turn it on only where a relying system delivers `mfa_email_code` challenges. |
| `logo_file` | path | none | An SVG, PNG or WebP file of at most 512 KiB, shown above the page's title. Read at startup. |
| `favicon_file` | path | none | An SVG, PNG or ICO file of at most 512 KiB for the page's tab icon. Read at startup. |
| `accent_color` | string | the page's blue | The colour of buttons and links, as `#rrggbb`. Text on buttons is black or white, whichever reads better on it. |

### `native_handoff` (optional)

The native login hand-off: native apps such as the operator CLI sign in
through the login application in the browser. Needs `browser`. Turn it on with
`native_handoff { enabled true }`.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | true | |
| `login_url` | URL | the login page, then `oidc_provider.login_url` | Where hand-offs send people to sign in; one of them is required. |
| `apps` | list of strings | `konklav-cli` | Names apps may give, which the login application shows when it asks to confirm. |
| `session_lifetime_seconds` | integer | 43200 (12 hours) | A native session's absolute lifetime, at most `tokens.session_lifetime_seconds`. |

### `identity_providers` (optional)

A list of OpenID providers, or GitHub, that browser clients can sign in
through. Each entry:

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `id` | string | required | Lowercase; used in URLs and credential identifiers. |
| `name` | string | the id | What the login page calls the provider. |
| `kind` | `oidc` or `github` | `oidc` | `github` covers GitHub and GitHub Enterprise, over plain OAuth 2.0 and their REST API. |
| `issuer` | URL | required | The provider's issuer, for discovery. For `github`, `https://github.com` or a GitHub Enterprise address. |
| `client_id` | string | required | |
| `redirect_uri` | URL | required | This instance's `/v1/login/oidc/{provider}/callback` URL, as registered at the provider. |
| `scopes` | list | `openid email` | |
| `return_urls` | list of URLs | required | Pages a login may return to; the first is the default. |
| `methods` | list of `{from, to}` | empty | Provider `amr` or `acr` values credited as Konklav authentication methods. |
| `require_acr` | string | none | Required `acr`, requested as `acr_values`. |
| `max_age_seconds` | integer | none | Required authentication recency, requested as `max_age`. |
| `session_lifetime_seconds` | integer | none | Caps sessions started through this provider. |
| `provisioning` | `link` or `create` | `link` | What happens when an account nobody linked signs in: `link` refuses it, `create` creates a subject. |
| `local_mfa_factors` | integer | required | MFA factors a subject must prove after signing in through this provider. `0` trusts the provider alone. |
| `pinned_jwks_file` | path | none | A JWKS file used instead of the keys discovery names. |
| `peering` | bool | false | Follow the provider's peer feed (a Konklav upstream) to end sessions of subjects it disables and re-apply claim mapping. |
| `workloads` | bool | false | Accept the provider's tokens for local service principals with the JWT bearer grant. |
| `link_verified_email_domains` | list | empty | Email domains whose verified addresses may link an account to the subject with that login identifier. |
| `pass_claims` | map of scope to claims | empty | Provider claims passed on to Konklav's own OIDC clients, such as `profile (name locale)`. Kept only while the session lasts. |
| `grants` | list | empty | Claim mapping; see below. |

Each `grants` rule tests one `claim` with `equals` (the claim is this string)
or `contains` (the claim is a list holding it), and grants a `global_role`, or
a membership in `tenant` (created if missing) with `roles` there.

### `identity_provider_secrets` (optional, **secret**)

A list of `{provider, client_secret}`, one per entry of `identity_providers`
that needs a client secret.

### `control` (optional)

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `bootstrap_token` | string, **secret** | none | Accepted on the control plane for every capability. At least 32 characters. Use it to create the first operator, then remove it. |
| `bootstrap_token_expires_at` | RFC 3339 time | none | When the bootstrap token stops working, such as `2026-11-01T00:00:00Z`. |
| `require_dpop` | bool | false | Refuse access tokens that aren't DPoP-bound on the control plane. The bootstrap token is still accepted. |
| `batch_max_operations` | integer | 100 | Operations a batch may hold. |
| `batch_key_seconds` | integer | 600 | How long a batch's idempotency key is remembered unless the batch asks for longer. |
| `batch_key_max_seconds` | integer | 3600 | The longest a batch may ask for. |
| `metadata_max_bytes` | integer | 16384 | The largest an object's metadata may be, as compact JSON. `bootstrap` enforces it too. |

### `access_requests` (optional)

Signed-in people may ask for a membership in these tenants, and operators
decide on the control plane. Without it, nobody can ask.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `tenants` | list of tenant ids, keys or `root` | empty | Tenants that take access requests. |
| `all_tenants` | bool | false | Every active tenant takes requests. Asking then tells whoever is signed in which tenant ids exist. |
| `retry_after_denial_hours` | integer | 168 | How long after a denial the subject may ask the same tenant again. |

One of `tenants` or `all_tenants` must name something.

### `feed` (optional)

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `retention_hours` | integer | 168 | How long events stay in the outbox. A relying system further behind gets a reset. |
| `poll_interval_ms` | integer | 2000 | How often streams poll when no notification arrives. |
| `max_streams` | integer | 1000 | Streams open at once; more are refused with `OVERLOADED`. |

See [change-feed events](events.md).

### `retention` (optional)

What the sweeper deletes. One instance at a time sweeps.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `sessions_days` | integer | 30 | Days a session is kept after it expired or was revoked. |
| `sweep_interval_seconds` | integer | 300 | How often the sweeper runs. |
| `batch_size` | integer | 1000 | The most rows one delete removes. |
| `audit_days` | integer | 365 | Days an audit record is kept. |

### `audit` (optional)

The audit log of control-plane changes (see `GET /v1/audit`).

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `events` | bool | false | Also put each record on the change feed as an `audit.recorded` event, for shipping to a SIEM. |

### `history` (optional)

Versions of the rows authorization reads, kept so decisions can be explained
as of a past time. Applied at startup, so every instance on a database must
agree.

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | false | Turning it off discards what was recorded. |
| `retention_days` | integer | 90 | Days a version is kept after it stopped being current. |

### `mfa` (optional)

| Setting | Type | Default | Meaning |
|---|---|---|---|
| `totp_keys` | list of `{id, key}`, **secret** | none | Keys that encrypt TOTP seeds; `key` is 32 bytes, base64. New seeds use the first key and every key decrypts, so rotate by prepending a new one. Without them, TOTP seeds can't be stored, so TOTP can't be enrolled or imported. |

## Secrets at a glance

These go in the secrets file:

- `database.password`
- `telemetry.otlp.headers`
- `identity_provider_secrets`
- `control.bootstrap_token`
- `mfa.totp_keys`

Key files named by `tokens.signing_key_file`,
`oidc_provider.id_token_key_file` and `oidc_provider.rsa_key_file` are read
from disk; keep them as private as the secrets file. Files named by the
`published_key_files` settings can hold public keys only.
