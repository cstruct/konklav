# Operator CLI

`konklav-cli` is the operator CLI for Konklav. Its binary is `konklav`. Operators use it to sign in to a Konklav deployment and work on its control plane from a terminal or a script, with a typed command for every common task and `konklav api` for the rest.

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

- Global options:
  - `--profile NAME` (or `KONKLAV_PROFILE`)
  - `--json`, which prints the result as JSON on standard output and nothing else there (or `KONKLAV_OUTPUT=json`)
  - `--yes` (`-y`), which answers yes to every confirmation
- Sessions and profiles: `login`, `logout`, `whoami`, `profiles list|use|show|delete`.
- Typed commands for every common control-plane task: tenants, memberships, subjects, credentials, invites, access requests, roles, assignments, templates, the catalog, entitlements, OIDC clients, signing keys, metadata, sessions, the audit log and batches. The [command reference](#command-reference) lists each one.
- Raw calls: `konklav api METHOD PATH [--data JSON|@file|@-] [--subject]` sends one request to the control plane, or with `--subject`, to the subject-facing surface. It prints the response body and nothing else. Shares, registered scopes and imports are reached this way.
- Shell completions: `konklav completions bash|zsh|fish|powershell` prints a completion script.
- Confirmations: a command that removes, revokes, ends or replaces something asks first on the terminal. `--yes` skips the question. Without a terminal and without `--yes`, such a command does nothing and exits with 2, so a script never hangs on a question. `subjects erase` asks for the subject's id to be typed back.
- Exit codes (`item.cli.exit-codes`):
  - 0 on success
  - 1 when Konklav refused, with its error and any details (such as a failed batch's `operation`) on standard error, or when a confirmation was declined
  - 2 for a usage error
  - 3 when not signed in, or the session has ended, whatever the command
  - 4 when Konklav can't be reached
  - 5 when something on this computer failed: the credential store, the configuration directory or a file
- Configuration: `config.styx` in `KONKLAV_CONFIG_DIR`, or `konklav` in the platform's configuration directory (`~/Library/Application Support/konklav` on macOS, `~/.config/konklav` on Linux). It names profiles, each with:
  - `url`, the issuer
  - an optional `control_url`
  - `credential_store`

  The file holds no secrets.
- The library (`src/lib.rs`): `Context`, `Session` with the typed calls of `control`, `BrowserLogin`, and the password and secret-key logins. The binary is built from it, and the server's tests drive it.

### Conventions

- The object a command acts on is positional. What scopes it is a flag: `roles get reader --tenant acme-north`, `memberships list --tenant acme-north`.
- A `TENANT` is an id, a key or `root`. Filters that the server takes only as ids, such as `sessions revoke --tenant`, look the key up first.
- Output is a table, or with `--json` the value Konklav answered with.
- A list that pages shows one page and, under it, the `--after` that continues it. `--all` follows every page; with `--json` it prints one array. `--jsonl` prints each row as one line of JSON.
- Durations are a number and a unit: `90m`, `48h`, `7d`, `2w`. Times are RFC 3339, such as `2026-12-01T00:00:00Z`.
- JSON arguments are inline, `@file`, or `@-` for standard input.
- Secrets the server makes, such as a secret key, a client secret, a generated password or an invite's link, are printed once.

Deprecated forms still work until the next major release, with a note on standard error:

| Deprecated | Use instead |
|---|---|
| `roles list TENANT` | `roles list --tenant TENANT` |
| `roles get\|put\|delete TENANT KEY` | `roles get\|put\|delete KEY --tenant TENANT` |
| `assignments list SUBJECT` | `assignments list --subject SUBJECT` |
| `subjects set-mfa` | `credentials set-mfa` |
| `--before ID` | `--after ID` |
| `invites create --expires-in-hours N` | `invites create --expires-in DURATION` |

### Command reference

This matches `konklav <command> --help`, and a test checks that every subcommand is here. Every `list` marked *paged* also takes `--after ID`, `--limit N`, `--all` and `--jsonl`. Commands marked *asks* ask before they act.

Global flags, accepted by every command:

| Flag | Default | Meaning |
|---|---|---|
| `--profile NAME` | `KONKLAV_PROFILE`, else the default profile | The profile to use |
| `--json` | off, or `KONKLAV_OUTPUT=json` | Print the result as JSON, and nothing else, on standard output |
| `-y`, `--yes` | off | Answer yes to every confirmation |
| `-h`, `--help` | | Print help |
| `-V`, `--version` | | Print the version (top level only) |

`konklav login`:

| Flag | Default | Meaning |
|---|---|---|
| `--url URL` | `KONKLAV_URL`, else the profile's | The issuer. Saves the profile; needed the first time |
| `--control-url URL` | `KONKLAV_CONTROL_URL`, else the issuer | The control plane's base URL, when it isn't the issuer |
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

| Command | Arguments and flags |
|---|---|
| `profiles list` | Lists profiles, marking the default and those signed in on this computer |
| `profiles use` | `NAME`: makes it the default |
| `profiles show` | `[NAME]`: the default profile, or `--profile`, when left out |
| `profiles delete` | `NAME`: signs out and forgets it. *Asks* |
| `tenants list` | `--parent TENANT` (only its children). *Paged* |
| `tenants get\|activate` | `TENANT` |
| `tenants suspend` | `TENANT`. *Asks* |
| `tenants create` | `--parent TENANT` (default `root`), `--key KEY`, `--facts JSON` (an object), `--template KEY` (repeat for more), `--metadata JSON` |
| `tenants set-facts` | `TENANT`, `--facts JSON` (required; replaces them all) |
| `tenants set-key` | `TENANT KEY`: a tenant without a key gets one, for good |
| `memberships list` | `--tenant TENANT` (required), `--active` (only those that haven't ended) |
| `memberships get` | `MEMBERSHIP`: with its assignments and their role keys |
| `memberships create` | `--tenant TENANT`, `--subject SUBJECT` (both required), `--facts JSON`, `--metadata JSON` |
| `memberships end` | `MEMBERSHIP`. *Asks* |
| `memberships set-facts` | `MEMBERSHIP`, `--facts JSON` (required; replaces them all) |
| `subjects list` | `--kind human\|service`, `--identifier ID` (only the subject with this login identifier). *Paged* |
| `subjects get\|enable` | `SUBJECT` |
| `subjects disable` | `SUBJECT`: its sessions end and it can't sign in. *Asks* |
| `subjects create` | `--kind human\|service` (required), `--metadata JSON` |
| `subjects erase` | `SUBJECT`: deletes its personal data and ends its sessions, for good. *Asks*, for the id typed back |
| `subjects personal-data` | `SUBJECT`: a summary of what Konklav holds about it; `--json` for the whole report |
| `credentials list` | `--subject SUBJECT` (required) |
| `credentials add` | `SUBJECT`, `--kind password\|secret-key\|email-link\|phone-otp\|federated` (required); `--identifier ID` (for `password`, `email-link` and `phone-otp`); for `password`, `--password-stdin` or `--generate-password` (otherwise asked for twice) and `--mfa-factors N`; for `secret-key`, `--expires-at TIME`; for `federated`, `--provider ID` and `--provider-subject SUB`; `--metadata JSON`. A secret key's two secrets, or a generated password, are printed once |
| `credentials revoke` | `CREDENTIAL`, `--reason TEXT`. *Asks* |
| `credentials replace` | `CREDENTIAL` (a password credential), `--password-stdin` or `--generate-password`: a new credential with a new password; sessions started with the old one end |
| `credentials rotate` | `CREDENTIAL` (a secret key), `--slot a\|b` (required), `--expires-at TIME`: the slot's new secret is printed once. *Asks* |
| `credentials set-expiry` | `CREDENTIAL` (a secret key), `--slot a\|b`, `--at TIME\|never` (both required) |
| `credentials set-mfa` | `CREDENTIAL` (a password credential), `--mfa-factors N` (required; `0` for none), `--mfa-setup` (its person sets up an authenticator app when next signing in) |
| `invites list` | `--tenant TENANT` (only invites to it), `--state pending\|redeemed\|revoked\|expired`, `--email ADDRESS`. *Paged* |
| `invites get` | `INVITE` |
| `invites revoke` | `INVITE`. *Asks* |
| `invites create` | `--email ADDRESS`, or `--link` (the default without `--email`) for a link-only invite whose link to the login page, or token when the server serves none, is printed once; `--sign-up` (a newcomer may sign up with the link), `--mfa-factors N` (with `--sign-up`: the newcomer's account requires N MFA factors, and they set up an authenticator app while signing up), `--public-metadata JSON`, `--metadata JSON`, `--tenant TENANT`, `--role KEY` (in `--tenant`; repeat for more), `--global-role KEY` (a role of `root`, assigned globally; repeat for more; needs no tenant), `--expires-in DURATION` (whole hours, default `72h`) |
| `access-requests list` | `--tenant TENANT`, `--subject SUBJECT`, `--state pending\|approved\|denied\|withdrawn`. *Paged* |
| `access-requests get` | `REQUEST` |
| `access-requests approve` | `REQUEST`, `--role KEY` (a role of the tenant for the new membership; repeat for more), `--facts JSON`, `--metadata JSON` |
| `access-requests deny` | `REQUEST`. *Asks* |
| `roles list` | `--tenant TENANT` (required; `root` for global roles) |
| `roles get` | `KEY`, `--tenant TENANT` (required): the role and a table of its policies |
| `roles put` | `KEY`, `--tenant TENANT`, `-d`, `--data JSON` (all required) |
| `roles delete` | `KEY`, `--tenant TENANT` (required). *Asks* |
| `assignments list` | `--subject SUBJECT` (its global assignments) or `--membership MEMBERSHIP`, one of them required; the table shows each role's key |
| `assignments add` | `--subject SUBJECT` (globally) or `--membership MEMBERSHIP`, one of them required; `--role KEY` (required); `--scope JSON` |
| `assignments remove` | `ASSIGNMENT`: says whether there was one. *Asks* |
| `templates list` | Lists role templates |
| `templates get` | `KEY`: the template and a table of its policies |
| `templates put` | `KEY`, `-d`, `--data JSON` (required) |
| `catalog get` | The actions, and how many groups, scope kinds, facts and session flags; `--json` for the whole document |
| `catalog put` | `-d`, `--data JSON` (required; the whole catalog). *Asks* |
| `entitlements` | `SUBJECT`, `--tenant TENANT` (global entitlements only without it), `--action ACTION` (explain that action instead, as `explain` does) |
| `explain` | `SUBJECT ACTION`, `--tenant TENANT` (an id or a key) |
| `clients list` | Lists OIDC clients |
| `clients get` | `CLIENT` |
| `clients put` | `CLIENT`, `-d`, `--data JSON` (required; the client's definition) |
| `clients disable` | `CLIENT`: its sessions end and it can't get tokens. *Asks* |
| `clients secret` | `CLIENT`: a new secret, printed once; the old one stops working. *Asks* |
| `signing-keys list` | Lists the access-token signing keys, without key material |
| `signing-keys revoke` | `KID`: tokens it signed stop verifying. *Asks* |
| `metadata patch` | `subject\|credential\|tenant\|membership\|role\|template\|share\|invite\|client ID`, `-d`, `--data JSON` (required; an RFC 7396 merge patch), `--tenant TENANT` (for a role), `--if-match ETAG` (only if the metadata's `metadata_etag` is still this) |
| `sessions list` | `--subject SUBJECT`, `--credential CREDENTIAL`, `--active` (only sessions that haven't ended). *Paged* |
| `sessions get` | `SESSION` |
| `sessions revoke` | `--session`, `--subject`, `--credential`, `--membership` (each an id), `--tenant TENANT`; given several, sessions matching all of them; `--reason TEXT` (recorded with the revocation). It names what it will end, and for `--subject` or `--credential` how many sessions. *Asks* |
| `audit list` | `--actor SUBJECT`, `--target ID` (records naming it), `--operation "PUT /v1/subjects/{id}"`, `--since TIME`, `--until TIME`. *Paged* |
| `batch apply` | `FILE` (`@-` for standard input), `--idempotency-key KEY` (made unless given here or in the file) |
| `completions` | `bash\|zsh\|fish\|powershell` |

Environment variables:

- `--profile` reads `KONKLAV_PROFILE`, and the flag wins when both are set.
- `login --url` and `--control-url` read `KONKLAV_URL` and `KONKLAV_CONTROL_URL`, for CI.
- `KONKLAV_OUTPUT=json` turns `--json` on; `table` (or empty) leaves it off.
- `login --secret-key` reads its secret from `KONKLAV_SECRET_KEY`.
- `KONKLAV_CONFIG_DIR` moves the configuration directory.

### Shell completions

Install the completion script for your shell once:

```sh
konklav completions bash > ~/.local/share/bash-completion/completions/konklav
konklav completions zsh > "${fpath[1]}/_konklav"   # then restart zsh
konklav completions fish > ~/.config/fish/completions/konklav.fish
konklav completions powershell >> $PROFILE
```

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
konklav catalog get --json > catalog.json
```

A session that gives a subject a global role and checks it. A global role belongs to the root tenant:

```sh
konklav login --url https://id.example --password --identifier ops@example.com
konklav tenants create --key acme-north --facts '{"region": "eu"}'
konklav roles put reader --tenant root --data '{"policies": [{"action": "docs:read", "effect": "allow"}]}'
konklav assignments add --subject 0193a2f1-7c1e-7000-8000-000000000000 --role reader
konklav explain 0193a2f1-7c1e-7000-8000-000000000000 docs:read --tenant acme-north
```

A service principal with a secret key, its second slot rotated later. The secrets are printed once:

```sh
konklav subjects create --kind service --metadata '{"team": "ci"}'
konklav credentials add 0193a2f1-... --kind secret-key
konklav credentials rotate 0193a2f2-... --slot b
```

In a script, every list in one array, and a destructive command confirmed up front:

```sh
konklav subjects list --kind service --all --json | jq -r '.[].id'
konklav sessions revoke --subject 0193a2f1-... --reason offboarded --yes
```

When the control plane has a base URL of its own, give it at login. That URL must be one of the server's `tokens.dpop_urls`, since proofs name it:

```sh
konklav login --url https://id.example --control-url https://admin.example/control
```

To sign in a service principal in CI, without a browser or keyring:

```sh
export KONKLAV_URL=https://id.example KONKLAV_OUTPUT=json
KONKLAV_SECRET_KEY=... konklav login --secret-key 0193a2f1-... --credential-store file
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
cargo test -p konklav-cli                  # profiles, the loopback listener, tables, the command reference
cargo test -p konklav-server --test cli    # the library against a real server
```

- Direct coverage:
  - the configuration round trip and profile names
  - the private credential file
  - the loopback listener: other paths, other `state`s, and the one callback it waits for
  - path and query encoding
  - table layout, durations and exit codes
  - confirmations: refused without a terminal unless `--yes` is given
  - the binary (`tests/binary.rs`): this README's command reference against `--help`, a destructive command refused without a terminal, deprecated forms, completions and `KONKLAV_OUTPUT`
- Indirect coverage (`items/server/tests/cli.rs`):
  - password, MFA, secret-key and browser sign-in, each ending in a bound session
  - tokens refused without the key
  - refresh rotation, and concurrent commands sharing one refresh
  - sign-out, and a revoked session reported as not signed in
  - each typed command group: tenants, memberships, subjects, credentials, invites, access requests, roles, assignments, templates, the catalog, entitlements, OIDC clients, signing keys, metadata, sessions, erasure and paging

## Behavior notes

- The access token is kept in the credential store next to the refresh token, so commands run one after another don't each rotate the refresh token. It is as useless without the key as the refresh token is.
- `konklav login` ends the profile's earlier session first.
- `sessions revoke` keeps the CLI's own session, and doesn't count it among those it will end.
- A token refused even after a refresh means the session has ended: every command then exits with 3.
- `profiles delete` signs out first, as `logout` does, then forgets the profile.
- `batch apply` makes an idempotency key unless one is given, so a retried call applies the batch once.
- Before it opens the browser, `konklav login` checks that the server offers the native login hand-off. That probe starts nothing.

## Traceability and related docs

- `konklav <command> --help` lists every flag, and [environment variables](../../docs/reference/environment.md#konklav-operator-cli) lists what the CLI reads from the environment
- [Operator CLI spec](../../docs/spec/software-items/cli.md)
- [Native login hand-off](../../docs/spec/authentication.md#native-login-hand-off) and [DPoP on Konklav's own surfaces](../../docs/architecture/proof-of-possession.md)
- [Traceability guidance](../../docs/traceability-guidance.md)
- [Nomenclature](../../docs/nomenclature.md)
