# Reference

Lookup pages for people who run Konklav or integrate a relying system. They
describe what the code does today. The normative rules are the specs in
[`docs/spec/`](../spec/README.md), and the reasons behind the design are in
[`docs/architecture/`](../architecture/overview.md).

| Page | What you look up there |
|---|---|
| [Configuration](configuration.md) | Every `konklav-server` setting: type, default, whether it is secret, and which commands read it |
| [HTTP endpoints](http-endpoints.md) | Every endpoint of each surface, how it is authenticated and what configuration enables it |
| [Change-feed events](events.md) | Every event kind, its payload, who may read it, and how the stream behaves |
| [Errors](errors.md) | Konklav's error codes and their HTTP statuses, the login rate limits, and the OAuth 2.0 errors |
| [Metrics](metrics.md) | Every metric Konklav exports: kind, unit, attributes, and its name in Prometheus |
| [Environment variables](environment.md) | What the server, the operator CLI and the example delivery worker read from the environment |
| [Changelog](../../CHANGELOG.md) | What each release added, changed and deprecated, and what to do when upgrading |

`items/server/tests/reference_docs.rs` keeps these pages honest: it fails
when a configuration setting, route, error code, event kind or metric in the
code is missing here, or a documented route isn't served.

Elsewhere:

- The API documents (OpenAPI) have every request and response schema, one
  per surface: the [control plane's](../../items/server/openapi/control-plane.json),
  with each operation's control-plane capability, the
  [relying surface's](../../items/server/openapi/relying.json), for
  generating a relying client in a language without a Konklav SDK, and the
  [subject-facing surface's](../../items/server/openapi/subject.json), for
  login applications.
- [Bootstrap sets](../../items/bootstrap/README.md): the nested and CSV
  formats and their format versions.
- The [operator CLI](../../items/cli/README.md): commands, profiles and exit
  codes. `konklav <command> --help` lists every flag.
- The relying SDK: the [Python binding](../../items/py/README.md),
  [`konklav-fastapi`](../../items/py-fastapi/README.md), the
  [native Rust client](../../items/relying-client/README.md) and
  [`konklav-axum`](../../items/axum/README.md).
- [Nomenclature](../nomenclature.md): what each term means.
