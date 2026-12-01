# konklav-relying-client

Native Rust host binding for the relying core, on tokio and reqwest.

## Responsibilities

- Logging in as a service principal with a secret key and renewing the token.
- Following `/v1/events` (SSE), resuming with `Last-Event-ID`, and reporting heartbeats, events and disconnects to the core.
- Running the core's background work: JWKS and entitlement refreshes.
- `decide`:
  1. Asks the core.
  2. Fetches whatever it needs and asks again.
  3. Asks `/v1/check` when the core says the caches can't be trusted.

  Errors mean deny. `decide_request` takes a `Presented` (the request's raw `Authorization` and `DPoP` headers and the public URL it addressed) so sender-constrained tokens work too; `decide` takes a bearer token.
- `decide_for_subject(subject: SubjectId, tenant: TenantId, requirements: &Requirements) -> Result<Decision, Error>` decides for a subject in a tenant without a token (`relying.decision.subject`), such as whether to list someone as able to approve something. It uses the entitlement set the client fetches and caches for that subject and tenant, the same one their tokens are decided from, through the same evaluator. Anything only a token carries is unmet: it decides as for a `tenant` token whose session has no flags and no authentication, so a required session flag is denied as `MissingFlag` and a required step-up as `DenyReason::NoToken`. It fails closed: `Error::Untrusted` while the caches can't be trusted (there is no check API to fall back to, since it decides for tokens only), and the fetch's error when the set can't be fetched. It only answers whether the subject may; it acts for no one, and token exchange stays deferred.

  ```rust
  // Fails closed: an error is a deny.
  let may_approve = matches!(
      client.decide_for_subject(subject, tenant, &requirements).await,
      Ok(Decision::Allow { .. })
  );
  ```
- `accept_request`, `decide_accepted`, `release_accepted` and `verify_request`, for hosts that need a request's verified claims before they can state its requirements, or that decide more than once per request (`relying.verify.accepted-presentation`): `accept_request` verifies the token, its session and its DPoP proof once and returns the claims with a handle; `decide_accepted` decides for the handle, as often as the request needs, without checking the proof again, and its `route` flag marks the route decision, whose vouches the request's later decisions are made with, locally or through `/v1/check` (`relying.verify.route-authority`); `release_accepted` ends the handle once the request is answered; `verify_request` verifies without deciding. Each falls back to `/v1/check` like `decide`, and returns `Verified::{Valid, Invalid, InvalidProof}`.
- `await_cursor` for read-your-writes after a Konklav write.
- `role_holders(tenant, role)` lists the subject ids that hold one of a tenant's roles now, from `/v1/role-holders/{tenant}/{role}`, reading every page (`authz.api.role-holders`). The service principal needs the tenant capability `konklav:tenant:holders` in that tenant, or globally.
- Erasure, for relying systems that keep data about subjects ([erasure](../../docs/architecture/erasure.md#through-the-relying-sdk)):
  - `erasures()` returns a channel of `ErasureNotice`: `Erased` for each subject Konklav erases, and `Missed` when some may have been missed, which includes every start. Ask for it before `start()`.
  - `erased_subjects(since)` reads every subject erased at or after a time from `/v1/erased-subjects`, for catching up.

  ```rust
  let mut erasures = client.erasures();
  let _tasks = client.start();
  while let Some(notice) = erasures.recv().await {
      match notice {
          ErasureNotice::Erased(erased) => delete_everything_about(erased.subject).await,
          ErasureNotice::Missed { .. } => {
              for erased in client.erased_subjects(stored_watermark().await).await? {
                  delete_everything_about(erased.subject).await;
              }
          }
      }
  }
  ```
- `pacing` and `fake_ids`, so a relying system's own endpoints don't show, through their timing or their ids, whether a record exists:
  - `paced(Pacing::new(floor, jitter), work)` runs the work and a wait drawn from `floor ± jitter` together, and returns once both are done, an `Err` included. Dropping it drops the wait; a panic isn't paced. Tests use `Pacing::NONE`.
  - `fake_uuid7()` makes a UUIDv7 claiming now, for something the request would have just created; `fake_uuid7_within(window)` claims a millisecond from a past window, for something that would already exist. `claimed_ms` reads back the time a UUIDv7 claims.
- `rate_limit::RateLimit`: `add(key)` counts an event or returns `RateLimited`. With the `redis` feature, `RateLimit::with_redis` shares the limit through Valkey or Redis (a `ConnectionManager` the application owns, and a secret every process shares), giving up on the store after a timeout (100 ms by default) and answering from memory while it fails.

## Relationships

| Software item | Relationship |
|---|---|
| `konklav-relying` | All decision and cache rules |
| `konklav-server` | The relying and subject-facing surfaces it talks to |
| `konklav-axum` | Builds route policies for axum on it |

## Usage

Construct a `RelyingClient` from a `ClientConfig`, then start it inside a tokio runtime. The core's `Config` comes from `konklav-relying`, which this crate doesn't re-export:

```rust
use konklav_relying::Config;
use konklav_relying_client::{ClientConfig, RelyingClient};

let client = RelyingClient::new(ClientConfig {
    relying_url: "https://konklav.internal:8081".into(),
    subject_url: "https://id.example".into(),
    key_id: "0193a2f1-7c1e-7000-8000-000000000000".into(),
    secret: std::env::var("KONKLAV_SECRET").unwrap_or_default(),
    core: Config {
        issuer: "https://id.example".into(),
        audiences: vec!["docs-api".into()],
        ..Config::default()
    },
});
// The tasks run until their handles are aborted.
let _tasks = client.start();
```

The same example is a doctest on `ClientConfig`.

`ClientConfig` has no defaults; every field is required:

| Field | Meaning |
|---|---|
| `relying_url` | Base URL of the relying surface, such as `https://konklav:8081`: the feed, entitlements, JWKS and `/v1/check` |
| `subject_url` | Base URL of the subject-facing surface, where the service principal logs in |
| `key_id` | The service principal's secret-key credential id |
| `secret` | That key's secret. `Debug` prints it as `[redacted]` |
| `core` | The relying core's `konklav_relying::Config`: `issuer` and `audiences` must be set; the rest have defaults (`Config::default()`) |

The core's tuning options and their defaults, such as cache lifetimes, heartbeats and DPoP limits, are documented in [`konklav-relying`](../relying/README.md).

Connecting, and every request but the feed, time out after 10 seconds. The feed may stay silent for `heartbeat_ms` times `missed_heartbeats` of the core's `Config` before the client gives up on it. The client never follows a redirect.

## Running

This is a library; construct a `RelyingClient` as in [Usage](#usage) and call `start()`.

## Testing

```sh
mise run db:up
cargo test -p konklav-relying-client
cargo test -p konklav-relying-client --features redis
```

- Direct coverage: a scripted Konklav (`tests/client.rs`) for refusals, failures, stalls and redirects, including deciding for a subject before the feed connects without asking Konklav anything; and end to end against a real server on ephemeral ports:
  - check-API fallback before the feed connects, then local decisions
  - revocation through the feed
  - erasure: the notice at start, the live notice, and reading the list
  - read-your-writes after removing an assignment
  - accepting a request once and deciding for it once
  - deciding for a subject without a token: allowing, missing actions, a scope-bound grant, step-up denied as `NoToken`, failing before the feed connects and when Konklav refuses the fetch, and answering from the cached set meanwhile
- Rate limits against the development Valkey (`REDIS_URL`): one limit shared by two clients, refusals that don't count, hashed and expiring keys, and falling back to memory and recovering when a proxy cuts the connection.
- Pacing and fake ids (`tests/pacing.rs` and the modules' own tests): the work and the wait together, errors waiting and cancellation and panics not, the delay's range, and the layout and claimed time of fake ids.

## Traceability and related docs

- [Native relying host spec](../../docs/spec/software-items/relying-client.md) (`item.relying-client.*`)
- [Relying systems spec](../../docs/spec/relying-systems.md)
- [Relying SDK](../../docs/architecture/relying-sdk.md)
