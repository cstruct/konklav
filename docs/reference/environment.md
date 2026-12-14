# Environment variables

Every environment variable Konklav's programs read. Variables used only by
the repository's own tests and tooling aren't listed; see
[`CONTRIBUTING.md`](../../CONTRIBUTING.md) for working on Konklav.

## `konklav-server`

| Variable | Meaning |
|---|---|
| `KONKLAV_CONFIG` | The config file, instead of `--config`. The container image sets it to `/etc/konklav/config.styx`. |
| `KONKLAV_SECRETS` | The secrets file, instead of `--secrets`. The container image sets it to `/etc/konklav/secrets.styx`. |
| `KONKLAV__<SECTION>__<KEY>` | Overrides one configuration setting, such as `KONKLAV__LISTEN__SUBJECT=0.0.0.0:8080` or `KONKLAV__TELEMETRY__LOGS__LEVEL=debug`. It wins over both files. Only single values can be set this way, not lists or sections, and secret settings can't be set at all. See [configuration](configuration.md#sources). |
| `RUST_LOG` | Overrides `telemetry.logs.level`. |
| `OTEL_EXPORTER_OTLP_*` | The standard OpenTelemetry exporter settings, used for whatever `telemetry.otlp` and the per-signal `endpoint`s leave out. |
| `OTEL_RESOURCE_ATTRIBUTES` | More resource attributes, next to `telemetry.resource`. |

In the container image, the working directory is `/etc/konklav`, so relative
key-file paths in the config are relative to it.

### Building the server

| Variable | Meaning |
|---|---|
| `KONKLAV_LOGIN_PAGE_DIST` | Where the built login page is, instead of `items/login/dist`. |
| `KONKLAV_REQUIRE_LOGIN_PAGE` | `1` or `true` makes a missing login-page build an error instead of embedding a placeholder. Release builds and the container image set it. |

## `konklav` (operator CLI)

| Variable | Meaning |
|---|---|
| `KONKLAV_PROFILE` | The profile to use when `--profile` isn't given. |
| `KONKLAV_CONFIG_DIR` | The directory holding the CLI's `config.styx`, instead of the platform's configuration directory. |
| `KONKLAV_SECRET_KEY` | The secret of the key named by `konklav login --secret-key KEY_ID`. Without it, the secret is read from the first line of standard input. |
| `KONKLAV_URL` | The issuer `konklav login` saves in the profile when `--url` isn't given, for CI. |
| `KONKLAV_CONTROL_URL` | The control plane's base URL `konklav login` saves when `--control-url` isn't given. |
| `KONKLAV_OUTPUT` | `json` prints every result as JSON, as `--json` does; `table` or empty leaves output as tables. Anything else is a usage error. |

See [`items/cli`](../../items/cli/README.md).

## The example delivery worker

`cargo run -p konklav-examples --bin delivery-worker`, described in
[`examples/`](../../examples/README.md#the-delivery-worker).

| Variable | Default | Meaning |
|---|---|---|
| `KONKLAV_SUBJECT_URL` | required | Konklav's subject-facing surface, for the worker's sign-in. |
| `KONKLAV_RELYING_URL` | required | Konklav's relying surface, for the change feed. |
| `KONKLAV_DELIVERY_KEY` | required | `key_id.secret` of a service principal holding `konklav.delivery`. |
| `KONKLAV_DELIVERY_AFTER` | 0 | The feed cursor to start after. |
| `SMTP_HOST` | required | |
| `SMTP_PORT` | 587 | |
| `SMTP_TLS` | `starttls` | `starttls`, `implicit` or `none`. |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | none | Sign-in to the SMTP server, when both are set. |
| `MAIL_FROM` | required | The `From` address. |
| `LINK_BASE` | required | The app's base URL that email links point under. |
