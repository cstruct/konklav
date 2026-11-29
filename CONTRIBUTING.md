# Contributing to Konklav

This guide is for working on Konklav itself. To try it or run it, start
with the [README](README.md).

## Before you change things

- **Vocabulary:** read [`docs/nomenclature.md`](docs/nomenclature.md)
  before changing specs, API surfaces, auth models or documentation, and
  use its terms in code, tests and docs. A new project term goes there
  first.
- **Specs first:** requirements live in [`docs/spec/`](docs/spec/README.md)
  as Tracey rules (`r[...]`). Code and tests reference them as
  `r[impl ...]` and `r[verify ...]`; see
  [traceability guidance](docs/traceability-guidance.md).
- **Software items:** each item under `items/` has a README written to
  [this standard](docs/software-item-readmes.md). Keep it current when the
  item changes.
- **Reference and changelog:** a new setting, endpoint, error code, event
  kind or environment variable goes into its page in
  [`docs/reference/`](docs/reference/README.md), and a user-visible change
  into the Unreleased section of [`CHANGELOG.md`](CHANGELOG.md), which
  `release:bump` turns into the release's notes.
  `items/server/tests/reference_docs.rs` fails when a setting, route, error
  code or event kind is missing from the reference.
- **Larger work:** for complex features, substantial refactors or
  migrations, write a plan file following
  [`.agents/plans/PLANS.md`](.agents/plans/PLANS.md) before implementing.

## Repository layout

- `docs/nomenclature.md`: the shared vocabulary.
- `docs/spec/`: normative, Tracey-managed requirements.
- `docs/architecture/`: rationale and design notes, starting with
  [`overview.md`](docs/architecture/overview.md).
- `docs/reference/`: lookup pages for users: settings, endpoints, events,
  errors and environment variables.
- `docs/guides/`: walkthroughs for users.
- `items/`: software items:
  - `core`: identifiers
  - `api`: transport types of the HTTP surfaces
  - `token`: claims, JWS, JWKS
  - `authn`: hashing, refresh tokens
  - `authz`: entitlement compilation and evaluation
  - `bootstrap`: reading bootstrap sets (CSV tables and Styx documents)
  - `store`: Postgres, migrations, repositories
  - `server`: the binary
  - `relying`: the sans-I/O relying core
  - `relying-client`: the native Rust host
  - `axum`: route policies and rate limits for axum
  - `py`: the Python binding (maturin)
  - `py-control-plane`: the Python control-plane client (pure Python)
  - `py-fastapi`: route policies for FastAPI (pure Python)
  - `console`: the operators' web UI (Leptos, WASM)
  - `login`: the login page the server embeds (Svelte)
  - `test-support`: shared test helpers
- `config/`: development configuration.
- `examples/`: runnable examples that start real servers and that the tests
  also run, and the notes app in Docker Compose, which CI's Examples
  workflow starts (see [`examples/README.md`](examples/README.md)).
- `dev/`: local services for development.
- `.agents/`: agent skills and the planning standard.

## Development environment

[mise](https://mise.jdx.dev) manages the toolchain, the environment and the
local services. It covers Rust, Node (for the login page), Tracey, Trunk, uv, Hydra and Diesel's CLI
(which bundles libpq, so no system Postgres client is needed). You also
need Docker for the local Postgres and the OpenSSL headers (for example
`brew install openssl@3`).

```sh
mise trust && mise install
mise run db:up      # Postgres 18 with pg_jsonschema on localhost:15432, Valkey on localhost:16379
```

mise sets `DATABASE_URL`, `REDIS_URL`, `KONKLAV_CONFIG` and
`KONKLAV_SECRETS` for the local setup. Valkey, which speaks Redis'
protocol, is the relying SDK's rate-limit store; only its tests use it. Everyday tasks:

- `mise run serve` starts Postgres, migrates it, creates an untracked
  development signing key if needed, and serves on ports 8080 to 8082.
- `mise run login:build` builds the login page the server embeds, and
  `login:dev` serves it with hot reloading on <http://localhost:5174>. See
  [`items/login`](items/login/README.md).
- `mise run console:serve` serves the operators' console on
  <http://127.0.0.1:8083> against that server. `console:build` makes a
  release build. See [`items/console`](items/console/README.md).
- `mise run test` runs every test, each database test in its own database
  and each rate-limit store test under rate-limit names of its own.
  OIDC interoperability tests run against independent implementations:
  - Ory Hydra as an identity provider for Konklav
    (`items/server/tests/hydra.rs`; skipped if `hydra` isn't on the PATH)
  - the `openidconnect` client library against Konklav as an OpenID
    provider (`items/server/tests/openidconnect.rs`)
- `mise run example <name>` runs one of the examples in `examples/`, such as
  `smtp-delivery`, against servers it starts on fresh databases.
- `mise run hydra` runs Hydra in memory (public `:4444`, admin `:4445`) for
  trying identity-provider logins by hand.
- `mise run lint` checks formatting, clippy (warnings are errors, including
  for the console's WASM target), Tracey validation and the GitHub Actions
  workflows (actionlint).
- `mise run migrate` applies migrations; `mise run db:schema` regenerates the
  Diesel schema.

Other database tasks:

- `db:down` stops Postgres and Valkey and keeps Postgres' data.
- `db:reset` stops them and deletes Postgres' data.
- `db:status` shows its status.
- `db:logs` follows its logs.
- `db:psql` opens psql inside the container.

To use other ports, set `KONKLAV_DEV_PG_PORT` or `KONKLAV_DEV_VALKEY_PORT`, for example in an untracked
`mise.local.toml`.

## Pull requests

Run `mise run lint` and `mise run test` before opening one. GitHub Actions
runs both on every push to `main` and every pull request
(`.github/workflows/ci.yml`), and checks that the container image builds
and that the Python packages' wheels and sdists build and pass their tests
(`.github/workflows/python.yml`).

## Releases

Every release has one version, shared by the server, the console, the
Docker image, the Python packages (`konklav-relying`, the control-plane
client `konklav-control-plane` and the FastAPI integration
`konklav-fastapi`, all on PyPI) and the Rust crates on crates.io, and is made from one
`v<version>` tag. Konklav's clients are supported only against a server of
the same version. With a clean working tree, run
`mise run release:bump <version>`. It refuses to run with uncommitted
changes, or when [`CHANGELOG.md`](CHANGELOG.md) has nothing under
`## [Unreleased]`, then:

1. Sets `version` under `[workspace.package]` in `Cargo.toml`, in
   `items/py/Cargo.toml` (which maturin also uses for the Python package)
   and in `items/py-control-plane/pyproject.toml` and
   `items/py-fastapi/pyproject.toml` (with its exact requirement on
   `konklav-relying`),
   and the published crates' exact requirements on each other under
   `[workspace.dependencies]`, refreshes the lockfiles and regenerates the
   API documents in `items/server/openapi/`, which record the version.
2. Turns the changelog's Unreleased notes into the release's: they go under
   `## [<version>] - <today>`, below a new, empty `## [Unreleased]`, and the
   links at the bottom gain the release's tag, with Unreleased comparing from
   it.
3. Commits that as "Release <version>". On `main` it first pulls `main` and
   commits on a new `release/v<version>` branch, then pushes the branch,
   opens a pull request for it and switches back to `main`. On any other
   branch it commits there and pushes nothing, so the bump is released with
   the rest of that branch's pull request.

`release:bump` also stamps every pending bootstrap format under
`examples/bootstrap/formats/` with `released in <version>`, which freezes
it, as [the bootstrap crate's README](items/bootstrap/README.md#changing-the-format)
describes. The bootstrap format version is not the release version.

Once the pull request with the bump is merged, run `mise run release:tag` on `main` with a
clean working tree. It pulls `main`, reads the version from `Cargo.toml`,
refuses if that version is already tagged (as it is until the pull request
is merged), then tags the commit `v<version>` with an annotated tag
("Konklav <version>") and pushes the tag.

The release workflow then:

1. Checks the tag against the four manifests, the crates' requirements on
   each other and the FastAPI integration's on `konklav-relying`, and runs
   CI again.
2. Builds `konklav-server` and the operator CLI `konklav` for x86_64 and
   aarch64 Linux and aarch64 macOS, `konklav` also for x86_64 Windows, and
   the console as a static bundle.
3. Builds the Python wheels (abi3, for Python 3.12 and later) for x86_64 and
   aarch64 Linux (manylinux_2_28 and musllinux_1_2) and aarch64 macOS, and
   an sdist, and runs the binding's tests against each, the musllinux ones
   on Alpine. Builds the control-plane client's and the FastAPI
   integration's wheels (pure Python) and sdists and runs their tests
   against each, the FastAPI integration's against the lowest and highest
   FastAPI it supports.
4. Pushes a linux/amd64 and linux/arm64 image to Docker Hub. The repository is
   the `DOCKERHUB_IMAGE` variable; the `deploy` environment holds
   `DOCKERHUB_USERNAME` and the `DOCKERHUB_TOKEN` secret.
5. Once everything has built, publishes `konklav-relying`,
   `konklav-control-plane` and `konklav-fastapi` to PyPI through
   trusted publishing from the `pypi` environment, so no PyPI token is
   stored.
6. Publishes the crates with `publish = true` to crates.io, also through
   trusted publishing, from the `crates-io` environment. These are
   `konklav-core`, `konklav-token`, `konklav-authz`, `konklav-relying`,
   `konklav-relying-client`, `konklav-axum`, `konklav-api` and
   `konklav-cli` (so `cargo install konklav-cli` installs `konklav`);
   every other crate inherits
   `publish = false`.
   Crates already on crates.io at that version are skipped, so a failed
   release can be rerun.
7. Publishes a GitHub release with the archives (`konklav-server-…` and
   `konklav-…` per target, a `.zip` for Windows), the Python packages and
   `SHA256SUMS`.

A version with a pre-release part, such as `0.2.0-rc.1`, makes a
pre-release: its image gets only that exact tag, and the Python package is
published as the PEP 440 equivalent (`0.2.0rc1`), which pip installs only
with `--pre`.

Never move or delete a pushed release tag. Neither PyPI nor crates.io
accepts the same version twice, even after deleting or yanking it, so a
broken release is fixed by releasing the next patch version.

Trusted publishing can only be set up for a crate that already exists on
crates.io. To publish a new crate, set `publish = true` in its manifest
and give its entry under `[workspace.dependencies]` the exact release
version, as the others have. Then publish its first version by hand with
`cargo publish -p <crate>` and a crates.io token, and add a trusted
publisher for it on crates.io (repository `cstruct/konklav`, workflow
`release.yml`, environment `crates-io`). CI packages every published
crate and builds it from its packaged sources, so packaging problems show
up before a release.

A new PyPI project is published through a pending trusted publisher
registered for it on PyPI (repository `cstruct/konklav`, workflow
`release.yml`, environment `pypi`); `konklav-control-plane` was set up
that way, and `konklav-fastapi` needs one before the first release that
includes it.

`mise run py:build` builds the sdist and a wheel for this machine into
`items/py/dist` to check the packaging locally, and `mise run
py-control-plane:build` and `mise run py-fastapi:build` do the same for the
control-plane client and the FastAPI integration in their `dist`
directories. Pull requests build and test
every wheel and the sdist (`.github/workflows/python.yml`).
