# konklav-examples

Runnable examples of Konklav deployments: one complete app, and scenarios that each show one feature.

## The notes app

[`notes-app/`](notes-app/README.md) is the showcase: one complete app in Docker Compose, in two versions, Python and Rust. Konklav signs people in once to a notes app, a browser page with its API, and to an admin page that manages people, roles and sessions. Every token is DPoP-bound, and none is stored in `localStorage` or `sessionStorage`. Both rate limit writes through Valkey, with `konklav-fastapi` in Python and `konklav-axum` in Rust; in Python the API also runs as two replicas behind a load balancer.

```sh
docker compose -f examples/notes-app/python/compose.yaml up --build
```

![The browser's login, app and admin pages, the services on the Compose network and Konklav's three surfaces](notes-app/diagrams/topology.svg)

It leaves out what the scenarios below show: [federation](#federation), [bootstrap sets](#scenarios), [email delivery](#smtp-delivery), and [DPoP](#dpop) on its own, without a browser.

## A deployment to start from

[`deployment/`](deployment/README.md) runs the published image with PostgreSQL in Docker Compose: a configuration with the lines to change for production marked, a script that makes fresh secrets, and how to create the first operator. It needs no Rust or Node.js.

## Scenarios

Each scenario starts real `konklav-server` processes, every one on a fresh database and its own free ports, and drives them over HTTP the way an app, a browser or an operator would. The tests run the same scenarios, so the examples stay true.

| Example | What it shows |
|---|---|
| `smtp-delivery` | Email-link sign-in. The reference delivery worker follows the change feed as a service principal holding `konklav.delivery` and sends the link over SMTP; the app completes the sign-in with the token from the email, and the link doesn't work twice. |
| `federation` | One Konklav signing people in to another. The upstream is an OpenID provider; the downstream creates the subject on first sign-in and grants a local role from the upstream's `groups` claim. The upstream gets names from a claims hook; the downstream passes them on as an OpenID provider itself, and a tool signing in through it reads the name from userinfo. The scenario plays the browser, both login pages, the hook and the tool, so every redirect is printed. |
| `dpop` | Sender-constrained tokens for a browser app. A public client that requires DPoP binds its code to its key (`dpop_jkt`) and gets `DPoP` tokens; a relying system using the Rust relying client allows a request with a fresh proof and refuses a replayed proof and the token sent as a bearer token; the refresh token works only with the app's key. |
| `bootstrap` | Seeding a new deployment from `bootstrap/nested`: a dry run, applying, re-applying without changes, then signing in with an imported password hash. |

Run one with:

```sh
mise run example smtp-delivery
```

That starts the development Postgres, builds `konklav-server` and runs the scenario, printing each step. Set `KONKLAV_SERVER_BIN` to run another build of the server.

### `smtp-delivery`

![The app starts an email link; the delivery worker reads delivery.requested from the feed and sends the email; the app completes the sign-in once](diagrams/smtp-delivery.svg)

### `federation`

![A tool signs in at the downstream Konklav, whose app signs the person in through the upstream Konklav and its login page; the first sign-in maps the groups claim to a role, and the name comes from the upstream's claims hook](diagrams/federation.svg)

### `dpop`

![A browser app gets DPoP tokens with a proof; the relying system allows a fresh proof and refuses a replay and a bearer token; refresh works only with the app's key](diagrams/dpop.svg)

## Python

[`python/read_your_writes.py`](python/read_your_writes.py) uses both Python packages: `konklav-control-plane` assigns a role, and `konklav-relying` waits for that write's cursor with `await_cursor` and then allows what the role grants. Neither package imports the other; the cursor, an `int`, is all they share. `mise run example:python` runs it against a server on a fresh database, as `mise run test` does. `examples/python` is its own uv project, installing both packages from their source trees.

![An operator's tool writes through the control plane and hands the cursor to a relying system, which waits for it on the change feed and then allows what the role grants](diagrams/read-your-writes.svg)

## The delivery worker

Konklav never sends messages: it emits `delivery.requested` events with the code or link token to send. [`src/delivery.rs`](src/delivery.rs) is the smallest worker that turns them into email, and `delivery-worker` runs it against any Konklav:

```sh
KONKLAV_SUBJECT_URL=https://auth.example KONKLAV_RELYING_URL=https://auth-relying.example \
KONKLAV_DELIVERY_KEY=<key_id.secret> SMTP_HOST=smtp.example SMTP_USERNAME=... SMTP_PASSWORD=... \
MAIL_FROM='Example <no-reply@example.com>' LINK_BASE=https://app.example \
cargo run -p konklav-examples --bin delivery-worker
```

- **Service principal:** the key is a secret key of a service principal holding the `konklav.delivery` global role.
- **Links:** they point to `{LINK_BASE}/{email-link,reset-password,invite}?token=...`, pages of the app that complete the flow with Konklav.
- **Codes:** MFA email codes are sent as text.
- **Other channels:** phone requests are left to another worker.
- **Restarts:** the worker keeps its feed cursor in memory, so a restart reads the feed again from `KONKLAV_DELIVERY_AFTER`. Requests whose challenge has expired carry no material and are skipped.
- **Failures:** a request that can never be sent (a recipient that is no address or that the SMTP server refuses for good, a purpose the worker doesn't know) is logged and skipped, so it can't hold up the mail after it. Anything else, such as an SMTP server that can't be reached or refuses the worker's sign-in, is retried from the same request.
- **Production:** keep the cursor durable.

To see its mail by hand, point it at a local catcher such as Mailpit with `SMTP_TLS=none`.

## OpenID conformance

`conformance` sets Konklav up for the [OpenID conformance suite](https://gitlab.com/openid/conformance-suite)'s Basic OP and Config OP plans. It:
- starts Konklav as an OpenID provider
- registers two static clients, one with RS256 and one with ES256 ID tokens
- serves a login page that the suite's browser can drive
- writes the plan configuration, including the overrides that upload screenshots for the tests a reviewer checks by eye

To run it against the suite's prebuilt images:

1. **Start the suite.** Use its `docker-compose-prebuilt.yml`, with `IMAGE_TAG=release-v5.3.4`. Give MongoDB a named volume if the compose directory is somewhere it can't write, as under `/tmp` on macOS.
2. **Start Konklav behind TLS.** The suite requires an HTTPS issuer.

   ```sh
   CONFORMANCE_ISSUER=https://host.docker.internal:9443 cargo run -p konklav-examples --bin conformance
   ```

   Then proxy port 9443 to the subject-facing port it prints:

   ```sh
   docker run -d -p 9443:9443 caddy:2.10.2 caddy reverse-proxy --internal-certs \
     --from https://host.docker.internal:9443 --to http://host.docker.internal:<port>
   ```
3. **Run the plans.** Use the suite's `scripts/run-test-plan.py` with `CONFORMANCE_DEV_MODE=1` and the written `conformance.json`:
   - `oidcc-config-certification-test-plan`
   - `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`

Last run with suite release v5.3.4, both plans had no failures, and the Basic OP plan no warnings.

- **Warning:** Konklav's `konklav_peer_*` discovery fields are reported as unexpected by the Config OP plan.
- **Profile claims** come from the example's claims hook, so the profile test runs.
- **Skipped:** the address and all-scopes tests, and request objects. Konklav doesn't support these.
- **Review:** the second sign-in and error-page screenshots, as for any provider.

## Layout

- `src/harness.rs`: starts servers. It writes config, secrets and keys to a temporary directory, creates a database, waits for readiness, and stops everything on drop.
- `src/scenario/`: the scenarios. The binaries in `src/bin/` and `items/server/tests/examples.rs` both call them.
- `src/smtp_sink.rs`: a minimal SMTP server that keeps what it receives, for the tests.
- `src/bin/test-server.rs`: starts one server for another language's tests, such as the Python control-plane client's integration tests. It prints the surfaces' URLs and the bootstrap token as one JSON line, and stops when its stdin closes.
- `bootstrap/`: the example bootstrap sets, nested and flat, and under `bootstrap/formats/<version>/` the sets of each bootstrap format: a released one's are frozen and must keep reading and applying unchanged, and the pending one's grow with it until a release ships it.
- `diagrams/`: the diagrams in this README.
- `deployment/`: the published image with PostgreSQL in Docker Compose, as a deployment to start from.
- `notes-app/`: the showcase app in Docker Compose, with its own [README](notes-app/README.md). Its Rust services are the `konklav-sso-example` crate. CI's Examples workflow starts its Python version and runs `notes-app/python/smoke.sh` against it.

## Testing

```sh
mise run db:up
cargo test -p konklav-server --test examples
```

The tests live in the server's package, since only there does Cargo provide the path of the `konklav-server` binary it built.
