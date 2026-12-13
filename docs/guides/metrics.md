# Collecting metrics

Konklav sends its metrics, traces and logs over OTLP, the OpenTelemetry
protocol, to a collector or to a backend that accepts OTLP. It serves no
`/metrics` endpoint. To use Prometheus, put an OpenTelemetry Collector in
between: Konklav pushes to it, and Prometheus scrapes it.

The [metrics reference](../reference/metrics.md) lists every metric with
its attributes and Prometheus name.

## Turning metrics on

In the `telemetry` section of the configuration:

```styx
telemetry {
    service_name konklav
    resource ({key deployment.environment, value production})
    otlp { endpoint "http://collector:4318" }
    metrics { enabled true }
}
```

Konklav exports every 30 seconds (`metrics.interval_seconds`) to
`{endpoint}/v1/metrics`. `otlp.protocol grpc` sends to port 4317 instead,
and `otlp.headers`, in the secrets file, carries an API key for a hosted
backend. [Configuration](../reference/configuration.md#telemetry-optional)
has every setting; the standard `OTEL_EXPORTER_OTLP_*` environment variables
fill in what the file leaves out.

Each instance exports its own metrics. Give instances distinct
`service.instance.id` resource attributes (for example through
`OTEL_RESOURCE_ATTRIBUTES`) if your backend doesn't tell them apart by
connection.

## Prometheus through a collector

[`examples/deployment/otel-collector.yaml`](../../examples/deployment/otel-collector.yaml)
is a complete collector configuration: an OTLP receiver on ports 4317 and
4318, and a Prometheus exporter on port 8889. The deployment example's
README shows how to run it next to Konklav with Docker Compose
(`--profile metrics`). Elsewhere, run the `otel/opentelemetry-collector-contrib`
image with that file, point Konklav's `otlp.endpoint` at it, and add a
scrape job:

```yaml
scrape_configs:
  - job_name: konklav-collector
    honor_labels: true
    static_configs:
      - targets: ["collector:8889"]
```

`honor_labels` keeps the `job` and `instance` labels the collector sets
from Konklav's resource attributes, so series from different instances stay
apart.

## What to watch

Request latency and errors, by route:

```promql
histogram_quantile(0.99,
  sum by (le, http_route) (rate(http_server_request_duration_seconds_bucket[5m])))

sum by (error_type) (rate(http_server_request_duration_seconds_count{error_type!=""}[5m]))
```

Signs of trouble worth an alert:

- **Requests refused** (`konklav_http_refused_total`): a listener is at
  `limits.max_concurrent_requests` or requests outlive
  `limits.request_timeout_seconds`. Anything above zero for long means more
  instances or a slow dependency.
- **`RATE_LIMITED` answers** (`error_type="RATE_LIMITED"`): a few are normal;
  a surge is password guessing, or limits too tight for many people behind
  one address (see `rate_limits` in the configuration).
- **Password-hashing wait** (`konklav_hashing_wait_seconds`): a p99 near a
  second means logins queue for CPU. Add CPU or instances.
- **Database pool** (`konklav_db_pool_connections{konklav_state="in_use"}`)
  close to `database.max_connections`: requests wait for connections.
- **`SIGNING_KEY_UNAVAILABLE` or `DATABASE_UNAVAILABLE`** errors: no tokens
  can be issued; act at once.
- **Outbound failures** (`http_client_request_duration_seconds_count` with
  `konklav_outcome` other than `ok`): an identity provider, peer, claims hook
  or back-channel logout endpoint is failing.
- **Abandoned logout deliveries**
  (`konklav_backchannel_logout_deliveries_total{konklav_outcome="abandoned"}`):
  a client stopped hearing about sign-outs.
- **No sweeping** (`konklav_retention_deleted_total` flat for days on a busy
  deployment): one instance at a time sweeps; check its logs.
