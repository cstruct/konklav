# Operator CLI

`konklav-cli` is the operator CLI for Konklav. Its binary is `konklav`. Operators use it to sign in to a Konklav deployment and work on its control plane from a terminal or a script: tenants, subjects, invites, roles, assignments, sessions, decision explanations, batches, and any other control-plane call through `konklav api`.

Every session it starts is bound to a DPoP key it makes on the operator's computer. Its tokens are useless without that key.

## Responsibilities

- Signing in:
  - `konklav login`: through the browser, with the native login hand-off (the default)
  - `konklav login --password`: at the terminal, with MFA
  - `konklav login --secret-key KEY_ID`: as a service principal, for CI
- Binding every session to a P-256 DPoP key, and sending a proof with every request (`item.cli.dpop-every-request`).
- Keeping each profile's key and tokens in the operating system's credential store, or with `--credential-store file`, in a file only the user can read (`item.cli.secrets-in-keyring`).
- Refreshing tokens one command at a time per profile, under a lock file. Two commands that rotated the same refresh token would look like token theft to Konklav, which would end the session.
- Correcting for clock skew once, from the `Date` of a refused proof.
- Typed control-plane commands over `konklav-api` types, with tables for people and `--json` for scripts.
- Signing out: revoking the session at Konklav, then deleting the local key and tokens even if that failed (`item.cli.logout`).

Out of scope:

- Anything that bypasses the HTTP surfaces: the CLI never reaches the database. The server's own CLI, `konklav-server`, handles migrations, bootstrap and export.
- Hardware-backed DPoP keys (Secure Enclave, TPM).
- Sign-in on a machine with no browser that can reach its loopback port. Use `--password` or `--secret-key` there.

## Public interface

- Global options: `--profile NAME` (or `KONKLAV_PROFILE`), and `--json`, which prints the result as JSON on standard output and nothing else there.
- Sessions: `login`, `logout`, `whoami`.
- Typed commands:
  - `tenants list|get|create|suspend|activate`
  - `subjects list|get|create|disable|enable`
  - `audit list`: the audit log of control-plane changes
  - `invites list|get|create|revoke`; a link-only invite is printed as its link to the login page when the server serves it (`item.cli.invite-link`)
  - `roles list|get|put|delete`
  - `assignments list|add|remove`
  - `sessions list|get|revoke`
  - `explain SUBJECT ACTION [--tenant T]`
  - `batch apply FILE [--idempotency-key KEY]`
- Raw calls: `konklav api METHOD PATH [--data JSON|@file|@-] [--subject]` sends one request to the control plane, or with `--subject`, to the subject-facing surface. It prints the response body and nothing else.
- Exit codes (`item.cli.exit-codes`):
  - 0 on success
  - 1 when Konklav refused, with its error on standard error
  - 2 for a usage error
  - 3 when not signed in, or the session has ended
  - 4 when Konklav can't be reached
- Configuration: `config.styx` in `KONKLAV_CONFIG_DIR`, or `konklav` in the platform's configuration directory (`~/Library/Application Support/konklav` on macOS, `~/.config/konklav` on Linux). It names profiles, each with:
  - `url`, the issuer
  - an optional `control_url`
  - `credential_store`

  The file holds no secrets.
- The library (`src/lib.rs`): `Context`, `Session` with the typed calls of `control`, `BrowserLogin`, and the password and secret-key logins. The binary is built from it, and the server's tests drive it.

### Flag reference

This matches `konklav <command> --help`. A `TENANT` is an id, a key or `root`, except that `explain --tenant` takes an id or a key and `sessions revoke` takes only ids.

Global flags, accepted by every command:

| Flag | Default | Meaning |
|---|---|---|
| `--profile NAME` | `KONKLAV_PROFILE`, else the default profile | The profile to use |
| `--json` | off | Print the result as JSON, and nothing else, on standard output |
| `-h`, `--help` | | Print help |
| `-V`, `--version` | | Print the version (top level only) |

`konklav login`:

| Flag | Default | Meaning |
|---|---|---|
| `--url URL` | the profile's | The issuer. Saves the profile; needed the first time |
| `--control-url URL` | the issuer | The control plane's base URL, when it isn't the issuer |
| `--credential-store keyring\|file` | `keyring` | Where the key and tokens are kept; `file` is readable only by you |
| `--password` | off | Sign in with a password at the terminal instead of the browser. Conflicts with `--secret-key` |
| `--identifier ID` | asked for | The login identifier. Needs `--password` |
| `--password-stdin` | off | Read the password from the first line of standard input. Needs `--password` |
| `--secret-key KEY_ID` | | Sign in a service principal. The secret comes from `KONKLAV_SECRET_KEY` or the first line of standard input |
| `--no-browser` | off | Print the sign-in URL instead of opening a browser. Conflicts with `--password` and `--secret-key` |

`logout` and `whoami` take only the global flags.

`konklav api METHOD PATH`, with `PATH` starting with `/v1`:

| Flag | Default | Meaning |
|---|---|---|
| `-d`, `--data JSON` | no body | The JSON body: inline, `@file`, or `@-` for standard input |
| `--subject` | off | Send the request to the subject-facing surface instead of the control plane |

Every `list` that pages takes `--before ID` (continue after this id, the `next` of the previous page) and `--limit N` (at most this many). Both default to the server's.

| Command | Arguments and flags |
|---|---|
| `tenants list` | `--parent TENANT` (only its children), `--before`, `--limit` |
| `tenants get\|suspend\|activate` | `TENANT` |
| `tenants create` | `--parent TENANT` (default `root`), `--key KEY`, `--facts JSON` (an object), `--template KEY` (repeat for more) |
| `subjects list` | `--kind human\|service`, `--identifier ID` (only the subject with this login identifier), `--before`, `--limit` |
| `subjects get\|disable\|enable` | `SUBJECT` |
| `subjects set-mfa` | `CREDENTIAL` (a password credential's id), `--mfa-factors N` (required; `0` for none), `--mfa-setup` (its person sets up an authenticator app when next signing in) |
| `subjects create` | `--kind human\|service` (required) |
| `invites list` | `--tenant TENANT` (only invites to it), `--state STATE`, `--email ADDRESS`, `--before`, `--limit` |
| `audit list` | `--actor SUBJECT`, `--target ID` (records naming it), `--operation "PUT /v1/subjects/{id}"`, `--since TIME`, `--until TIME`, `--before`, `--limit` |
| `invites get\|revoke` | `INVITE` |
| `invites create` | `--email ADDRESS`, or `--link` (the default without `--email`) for a link-only invite whose link to the login page, or token when the server serves none, is printed once; `--sign-up` (a newcomer may sign up with the link), `--mfa-factors N` (with `--sign-up`: the newcomer's account requires N MFA factors, and they set up an authenticator app while signing up), `--public-metadata JSON`, `--metadata JSON`, `--tenant TENANT`, `--role KEY` (in `--tenant`; repeat for more), `--global-role KEY` (a role of `root`, assigned globally; repeat for more; needs no tenant), `--expires-in-hours N` (default `72`) |
| `roles list` | `TENANT` |
| `roles get\|delete` | `TENANT KEY` |
| `roles put` | `TENANT KEY`, `-d`, `--data JSON` (required: inline, `@file` or `@-`) |
| `assignments list` | `SUBJECT` (its global assignments) |
| `assignments add` | `--subject SUBJECT` (globally) or `--membership MEMBERSHIP`, one of them required; `--role KEY` (required); `--scope JSON` |
| `assignments remove` | `ASSIGNMENT` |
| `sessions list` | `--subject SUBJECT`, `--active` (only sessions that haven't ended), `--before`, `--limit` |
| `sessions get` | `SESSION` |
| `sessions revoke` | `--session`, `--subject`, `--credential`, `--tenant`, `--membership` (each an id), `--reason TEXT` (recorded with the revocation) |
| `explain` | `SUBJECT ACTION`, `--tenant TENANT` (an id or a key) |
| `batch apply` | `FILE` (`@-` for standard input), `--idempotency-key KEY` (made unless given here or in the file) |

Environment variables: `--profile` reads `KONKLAV_PROFILE`, and the flag wins when both are set. `login --secret-key` reads its secret from `KONKLAV_SECRET_KEY`. `KONKLAV_CONFIG_DIR` moves the configuration directory.

## Relationships

### Dependency summary

| Software item | Relationship |
| --- | --- |
| `konklav-token` | Signs DPoP proofs, with its `sign` feature (`ProofSigner`) |
| `konklav-api` | The control plane's request and response types |
| `konklav-core` | Identifier types in those requests |
| `konklav-server` | Over HTTP only: the subject-facing surface (login, refresh, the native login hand-off, sign-out) and the control plane |
| `konklav-login` | The login page, or a deployment's own login application, where browser sign-in happens |

### Dependent summary

| Software item | Relationship |
| --- | --- |
| `konklav-server` (tests) | `tests/cli.rs` drives the library against a real server |

## Usage

Sign in through the browser, then work on the control plane:

```sh
konklav login --url https://id.example
konklav whoami
konklav tenants create --key acme-north
konklav invites create --email ada@example.com --tenant acme-north --role member
konklav invites create --link --sign-up --tenant acme-north --role member
konklav invites create --link --sign-up --mfa-factors 1 --global-role grafana-viewer
konklav explain 0193a2f1-7c1e-7000-8000-000000000000 docs:read --tenant acme-north
konklav api GET /v1/catalog
```

A session that gives a subject a global role and checks it. A global role belongs to the root tenant:

```sh
konklav login --url https://id.example --password --identifier ops@example.com
konklav tenants create --key acme-north --facts '{"region": "eu"}'
konklav roles put root reader --data '{"policies": [{"action": "docs:read", "effect": "allow"}]}'
konklav assignments add --subject 0193a2f1-7c1e-7000-8000-000000000000 --role reader
konklav explain 0193a2f1-7c1e-7000-8000-000000000000 docs:read --tenant acme-north
```

When the control plane has a base URL of its own, give it at login. That URL must be one of the server's `tokens.dpop_urls`, since proofs name it:

```sh
konklav login --url https://id.example --control-url https://admin.example/control
```

To sign in a service principal in CI, without a browser or keyring:

```sh
KONKLAV_SECRET_KEY=... konklav login --url https://id.example \
  --secret-key 0193a2f1-... --credential-store file
```

Browser sign-in needs the server's `native_handoff` section, next to `browser`, turned on. Without it, `konklav login` says so and suggests `--password`. `--no-browser` prints the sign-in URL instead of opening it, for a browser elsewhere on the same machine.

## Running

Install a release binary from the GitHub release (x86_64 and aarch64 Linux, aarch64 macOS, x86_64 Windows), or build from crates.io:

```sh
cargo install konklav-cli
```

From this repository:

```sh
cargo run -p konklav-cli -- login --url http://127.0.0.1:8080 --control-url http://127.0.0.1:8082
```

The dev configuration (`config/dev.styx`) turns on the login page and the native login hand-off, and lists the dev control plane's own port in `tokens.dpop_urls`.

## Testing

```sh
cargo test -p konklav-cli                  # profiles, credential files, the loopback listener, tables
cargo test -p konklav-server --test cli    # the library against a real server
```

- Direct coverage:
  - the configuration round trip and profile names
  - the private credential file
  - the loopback listener: other paths, other `state`s, and the one callback it waits for
  - path and query encoding
  - table layout
- Indirect coverage (`items/server/tests/cli.rs`):
  - password, MFA, secret-key and browser sign-in, each ending in a bound session
  - tokens refused without the key
  - refresh rotation, and concurrent commands sharing one refresh
  - sign-out
  - each typed command group

## Behavior notes

- The access token is kept in the credential store next to the refresh token, so commands run one after another don't each rotate the refresh token. It is as useless without the key as the refresh token is.
- `konklav login` ends the profile's earlier session first.
- `sessions revoke` keeps the CLI's own session.
- `batch apply` makes an idempotency key unless one is given, so a retried call applies the batch once.
- Before it opens the browser, `konklav login` checks that the server offers the native login hand-off. That probe starts nothing.

## Traceability and related docs

- `konklav <command> --help` lists every flag, and [environment variables](../../docs/reference/environment.md#konklav-operator-cli) lists what the CLI reads from the environment
- [Operator CLI spec](../../docs/spec/software-items/cli.md)
- [Native login hand-off](../../docs/spec/authentication.md#native-login-hand-off) and [DPoP on Konklav's own surfaces](../../docs/architecture/proof-of-possession.md)
- [Traceability guidance](../../docs/traceability-guidance.md)
- [Nomenclature](../../docs/nomenclature.md)
