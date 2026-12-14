# Running Konklav from its container image

A starting point for a deployment: the `cstruct/konklav` image and
PostgreSQL in Docker Compose, with configuration you can grow into a real
one. Unlike the [quickstart](../../README.md#quickstart), it needs no Rust or
Node.js, only Docker and OpenSSL.

| File | What it is |
|---|---|
| [`compose.yaml`](compose.yaml) | PostgreSQL 18 with `pg_jsonschema`, a one-off `migrate`, and `konklav` serving the three surfaces on `127.0.0.1:8080`–`8082` |
| [`config.styx`](config.styx) | The server's configuration, with the lines to change for a real deployment marked `Deployment:` |
| [`otel-collector.yaml`](otel-collector.yaml) | An OpenTelemetry Collector that serves Konklav's metrics for Prometheus, started with `--profile metrics` |
| [`init.sh`](init.sh) | Makes `secrets/`: the token-signing and ID-token keys, the database password and the TOTP encryption key, all new and random |

`secrets/` is ignored by git. Nothing secret is committed here, so none of it
is one of the published development secrets the server refuses.

## Try it

```sh
cd examples/deployment
./init.sh
docker compose up -d --wait
curl http://127.0.0.1:8080/readyz
```

`KONKLAV_VERSION` picks the image tag, `latest` by default:
`KONKLAV_VERSION=1.11.1 docker compose up -d --wait`.

### The first operator

Write a [bootstrap set](../../items/bootstrap/README.md) for yourself, say
`first-operator.styx`, outside the repository:

```styx
format 1.2
subjects ({
    email you@example.com
    password "a long passphrase only you know"
    global_roles (konklav.admin)
})
```

Apply it with the server's own CLI, in a one-off container:

```sh
docker compose run --rm -v ./first-operator.styx:/tmp/first-operator.styx:ro \
  konklav bootstrap --allow-plaintext-passwords /tmp/first-operator.styx
rm first-operator.styx
```

A bootstrap set can carry an Argon2id `password_hash` instead of a
`password`, which needs no `--allow-plaintext-passwords`.

Then sign in with the [operator CLI](../../items/cli/README.md):

```sh
konklav login --url http://localhost:8080 --control-url http://localhost:8082 --password
konklav tenants list
```

From here, [your first relying system](../../docs/guides/first-integration.md)
works the same against this deployment, with `audience example` in the
relying client.

### Metrics

Konklav exports metrics over OTLP, not on a `/metrics` endpoint. To scrape
them with Prometheus, run the collector in `otel-collector.yaml`, which
receives them and serves them in Prometheus' format:

1. Uncomment the two `otlp` and `metrics` lines in `config.styx`'s
   `telemetry` section.
2. Start everything with the `metrics` profile:

   ```sh
   docker compose --profile metrics up -d --wait
   curl -s http://127.0.0.1:8889/metrics | grep konklav
   ```

Point Prometheus at port 8889. The [metrics guide](../../docs/guides/metrics.md)
says what to watch, and the [metrics reference](../../docs/reference/metrics.md)
lists every metric.

## Making it a real deployment

Change the lines marked `Deployment:` in `config.styx`, and:

- **TLS and the issuer:** set `tokens.issuer` to Konklav's public `https`
  URL and serve the subject-facing surface behind a reverse proxy that
  terminates TLS. Outside a loopback `http` issuer, the server refuses plain
  HTTP and the secrets published in this repository. List the proxies in
  `listen.trusted_proxies`.
- **The other surfaces:** keep the relying surface (port 8081) and the
  control plane (8082) on your internal network. List the URLs clients use
  for them in `tokens.dpop_urls`.
- **The image:** pin `KONKLAV_VERSION`, and run `docker compose run --rm
  migrate` before starting a new version. Read the
  [changelog](../../CHANGELOG.md)'s Upgrading notes first.
- **Secrets:** keep `secrets/` out of backups that others can read, and on
  Linux hand it to the container's user (`init.sh` says how). Rotate the
  signing keys as [rotating signing keys](../../docs/guides/key-rotation.md)
  describes, and TOTP keys by prepending a new one to `mfa.totp_keys`.
- **PostgreSQL:** any PostgreSQL 18 with `pg_jsonschema` works; point
  `database` at it and drop the `postgres` service.
- **Features:** browser sign-in, the login page, the OpenID provider and
  identity providers each need a section; `config.styx` lists them, and the
  [configuration reference](../../docs/reference/configuration.md)
  describes every setting.
- **Health:** `/healthz` and `/readyz` answer on every port. The image has
  no shell, so check them from outside the container.
