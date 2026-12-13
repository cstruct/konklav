# Metrics

Konklav records these metrics when `telemetry.metrics.enabled` is on, and
exports them over OTLP every `telemetry.metrics.interval_seconds` (see
[configuration](configuration.md#telemetry-optional)). Every metric carries
the `service.name` resource attribute and any `telemetry.resource`
attributes.

Attributes are low-cardinality on purpose: route templates, methods, status
and error codes, kinds and outcomes. No metric carries an identifier, id or
address.

The **Prometheus** column is the name a Prometheus exporter, such as the
[collector config](../../examples/deployment/otel-collector.yaml) in
`examples/deployment`, gives the series: dots become underscores, a unit
suffix is added, counters end in `_total`, and up-down counters become
gauges. Each series also gets `job` (the service name) and `instance`
labels; attribute names become labels the same way, `http.route` as
`http_route`.

Duration histograms are in seconds, with bucket boundaries 0.005, 0.01,
0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5 and 10.

## Requests

| Metric | Prometheus | Kind | Unit | Attributes |
|---|---|---|---|---|
| `http.server.request.duration` | `http_server_request_duration_seconds` | histogram | s | `http.request.method`; `http.route`, the route template (such as `/v1/subjects/{id}`) or `unmatched`; `http.response.status_code`; `konklav.surfaces`, the surfaces of the listener (such as `subject,relying,control`); `error.type`, the [error code](errors.md) of an error response |
| `konklav.http.refused` | `konklav_http_refused_total` | counter | | `konklav.reason`: `too_many` (at `limits.max_concurrent_requests`) or `timeout` (past `limits.request_timeout_seconds`) |
| `http.client.request.duration` | `http_client_request_duration_seconds` | histogram | s | `konklav.operation`: `idp_discovery`, `idp_jwks`, `idp_token`, `idp_userinfo`, `idp_github_api`, `peer`, `claims_hook` or `backchannel_logout`; `konklav.outcome`: `ok`, `error_status` or `failed` (no answer) |

## Authentication

| Metric | Prometheus | Kind | Unit | Attributes |
|---|---|---|---|---|
| `konklav.hashing.wait` | `konklav_hashing_wait_seconds` | histogram | s | none. How long a password hash waited for a slot; a rising tail means hashing is the bottleneck. |
| `konklav.hashing.busy` | `konklav_hashing_busy` | up-down counter | | none. Password-hashing slots in use. |
| `konklav.tokens.issued` | `konklav_tokens_issued_total` | counter | | `konklav.token.kind`: `partial`, `identity` or `tenant` |

## Change feed and delivery

| Metric | Prometheus | Kind | Unit | Attributes |
|---|---|---|---|---|
| `konklav.feed.streams` | `konklav_feed_streams` | up-down counter | | none. Open change-feed streams; refused past `feed.max_streams`. |
| `konklav.backchannel_logout.deliveries` | `konklav_backchannel_logout_deliveries_total` | counter | | `konklav.outcome`: `delivered`, `retried` or `abandoned` |

## Database and retention

| Metric | Prometheus | Kind | Unit | Attributes |
|---|---|---|---|---|
| `konklav.db.pool.connections` | `konklav_db_pool_connections` | gauge | | `konklav.state`: `in_use` or `idle`. Their sum is the pool's size, up to `database.max_connections`. |
| `konklav.retention.deleted` | `konklav_retention_deleted_total` | counter | | `konklav.kind`: `challenge`, `login_attempt`, `client_assertion`, `bearer_assertion`, `dpop_proof`, `session`, `delivery_material`, `session_identity_claims`, `row_version`, `event`, `batch_result` or `audit_record` |
