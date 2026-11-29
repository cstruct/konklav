# konklav-relying

The relying core: a sans-I/O library with everything a relying system needs to decide locally. It is shared by every host binding.

## Responsibilities

- Verifying access tokens offline against cached JWKS. Unknown key ids trigger a JWKS refresh, rate-limited.
- Tracking session states from `session.changed` events, which apply immediately, and rejecting revoked or superseded sessions.
- Caching entitlement sets:
  - with a TTL (15 min)
  - honouring a removed grant for at most the debounce window (500 ms)
  - refreshing busy entries in the background
  - sweeping wildcard invalidations in batches
- Caching registered scopes' records, fetched the first time a decision needs one (`Need::RegisteredScope`):
  - bounded, least recently used first (100 000 by default), with the entitlement TTL
  - scopes Konklav doesn't know are remembered for 5 s, and forgotten as soon as `scope.changed` names them
  - `scope.changed` marks a record stale with the same debounce bound as entitlement sets
- Following the change feed's state: cursor, heartbeats, `position`, `reset`. When it lags (three missed heartbeats), while a resumed stream is still catching up, or after the signing keys changed until the JWKS is fetched again, the core answers `Need::Check`, so hosts ask `/v1/check`.
- Erasure: on `subject.erased` the core drops the subject's cached sessions and entitlement sets and returns `ErasureNotice::Erased` for the host to pass on. On a `reset`, and when a stream starts without a position of the core's own, it returns `ErasureNotice::Missed` with the time it applied its last event, if any, so the relying system reads the erased subjects from Konklav.
- Rate limits (`rate_limit`): named limits of several windows per key, enforced with the generic cell rate algorithm (GCRA):
  - local state for a bounded number of keys (100 000 by default; the key that drains soonest makes room for a new one, never a key that is being refused), dropped once drained, with an optional local divisor
  - for a rate-limit store (Valkey, or Redis 6.2 or later), the script to run with its keys and arguments, keys hashed under a configured secret (HMAC-SHA-256)
  - the store's backoff while it fails (1 s, doubling to 30 s), so the host answers from local state
- Route policies (`policy`): an operation's requirements with scope ids unresolved, for Rust hosts and framework integrations (such as `konklav-axum`) to declare per route or router:
  - merged outermost first: actions accumulate, allowed sets intersect, the strictest step-up wins; overrides replace the fields they set; public policies admit anyone
  - refused when they contradict (tenant facts) or would deny every request (no token kind, no step-up method)
  - resolved per request into `Requirements` with each scope kind's id, and optionally its decision kind and owner tenant
- Read-your-writes: `await_cursor` is ready once the feed has passed the cursor and every entry it invalidated has been refreshed.
- Sender-constrained (DPoP) tokens: from a request's raw `Authorization` and `DPoP` headers and its request descriptor (the method and the public URL the client addressed):
  - a token with `cnf` needs the `DPoP` scheme and a valid proof; under `Bearer`, or without a request descriptor, it is denied with `invalid_dpop_proof`
  - the proof is checked before anything else, including before a hand-off to the check API, which never sees it
  - accepted proofs are remembered for the freshness window (60 s), bounded (100 000 by default; when full of fresh proofs, new ones are refused), and only once the core has answered, so a host's fetch-and-retry isn't a replay

The core never makes network calls, reads clocks, spawns tasks or sleeps. Hosts pass the time (Unix ms) and the data in, and ask `decide` and `poll_work`.

## Public interface

- `Relying::decide_for_subject(subject, tenant, requirements, now)` decides for a subject in a tenant without a token, from the cached entitlement set for `Key { subject, tenant: Some(tenant) }`, through `konklav_authz::evaluate_for` with `Caller::without_token`: as a `tenant` token whose session has no flags and no authentication, with a step-up it would need turned into `DenyReason::NoToken`. It needs the feed's trust only, not the JWKS; `Need::Check` means the host must fail (`relying.decision.subject`).
- `Relying::decide` returns `Outcome::Decided` or `Outcome::Need { needs }`. `decide_presented` and `verify_presented` take a `Presented` (raw headers and a `RequestDescriptor`) for DPoP; `decide` and `verify` take a bearer token. `accept_presented` verifies a `Presented` once and holds it under a `PresentationId` for `decide_accepted`, which doesn't check the proof again, until `release_accepted`.
- `decide_accepted`'s `route` flag marks the route decision (`relying.verify.route-authority`): what its allow vouches for is kept with the presentation, and every other decision of the request is decided with it. When a decision is handed to the check API, `route_authority` gives the `route_authority` to send with it, and `on_check_accepted` records the answer, keeping a route decision's vouches as a local one's are.
- `Verification::InvalidProof` and `DenyReason::InvalidDpopProof` mean the relying system should answer with a `WWW-Authenticate: DPoP` challenge.
- `Relying::poll_work` returns the fetches due and when to poll next.
- `on_jwks`, `on_session`, `on_session_unknown`, `on_entitlements`, `on_registered_scope`, `on_registered_scope_unknown`, `on_fetch_failed`, `on_feed_connected`, `on_feed_activity`, `on_feed_lost`, `on_feed_event` (which returns an `ErasureNotice` when the relying system must hear of an erasure), `await_cursor`.
- `Config` holds the issuer, the audiences a token may carry (`audiences`, also read from `audience` as one or a list) and tuning. A verified token's `AccessClaims::aud` says which audience it carried.
- `policy::Policy`: a builder (`tenant_actions`, `scope_actions`, `token_kinds`, `admit_flags`, `step_up`, `tenant_fact`, ...), `Policy::public`, `Policy::overriding`, `Policy::merge`, `check` and `requirements` with `ResolvedScope`s. It follows the Python binding's `konklav_relying.policy.Policy`.
- `rate_limit::RateLimiter`: `begin` counts an event locally and returns `Attempt::Decided` or `Attempt::Store { call, local }`; `on_store_answer` and `on_store_failed` take the store's answer or failure. `STORE_SCRIPT` is the script both hosts run.

### Config tuning

Besides `issuer` and `audiences`, `Config` takes these tuning keys. Every
key is optional and the defaults suit most hosts. Hosts pass them through
by the same names (`konklav-py` as keyword arguments to `RelyingClient`).

| Key | Default | Meaning |
|---|---|---|
| `leeway_seconds` | `30` | Clock skew tolerated when checking token times. |
| `entitlement_ttl_ms` | `900000` (15 min) | How long an entitlement set or registered scope record may be used without a refresh. An entry unused for this long is forgotten. |
| `debounce_ms` | `500` | How long an invalidated entry may still be used while its refresh is debounced. |
| `refresh_margin_ms` | `60000` | Refresh an entry in use this long before it expires. |
| `heartbeat_ms` | `10000` | The feed's heartbeat interval. Konklav sends one every 10 s. |
| `missed_heartbeats` | `3` | How many heartbeat intervals of silence make the feed untrusted, so decisions fall back to the check API. |
| `jwks_min_refresh_ms` | `30000` | The least time between JWKS refreshes caused by unknown key ids. |
| `sweep_batch` | `50` | How many entries one `poll_work` hands out, so a wildcard invalidation becomes a rate-limited sweep. |
| `registered_capacity` | `100000` | The most registered scope records kept; the least recently used go first. |
| `unknown_scope_ttl_ms` | `5000` | How long a registered scope Konklav doesn't know is remembered as unknown. |
| `dpop_max_age_seconds` | `60` | How old a DPoP proof may be. |
| `dpop_replay_capacity` | `100000` | The most DPoP proofs remembered to refuse replays. One key's proofs take at most a hundredth of it; when it is full of fresh proofs, new ones are refused. |

## Relationships

| Software item | Relationship |
|---|---|
| `konklav-token` | Token verification and JWKS |
| `konklav-authz` | `evaluate`, `Requirements`, `EntitlementSet` |
| `konklav-core` | Ids, cursors, feed wire types (without id generation, so it builds for wasm) |
| `konklav-relying-client` | Native Rust host |
| `konklav-axum` | Route policies for axum, built on `policy` |
| `konklav-py` | Python host |

## Running

This is a library and can't run on its own.

## Testing

```sh
cargo test -p konklav-relying
cargo build -p konklav-relying --target wasm32-unknown-unknown
```

- Direct coverage: deterministic tests with injected time, covering:
  - warm and cold decisions, fallback when lagging
  - session revocation, the debounce bound, TTL, reset
  - erasure: dropped caches, the notice, and the notices for a reset and a fresh start
  - JWKS refresh limits, await-cursor, sweeps, tenant-scoped invalidation
  - registered scopes: lazy fetches, unknown scopes, moves within the debounce window, the size bound
  - DPoP: schemes, proofs checked before the check API, replays, the bounded replay set
  - route policies: merging, overrides, public policies, contradictions, requirements
  - deciding for a subject without a token (`tests/subject.rs`): allowing, missing actions, scope-bound grants, token-only requirements denied, tenant facts from the set, untrusted caches, and the set fetched once and reused until it expires
  - rate limits: bursts and intervals, several windows, refusals that don't count, the local divisor, the key bound and expiry, store calls and backoff
- Indirect coverage: the native client's end-to-end tests against a real server, the Python tests, and both hosts' rate-limit tests against a real Valkey, which run `STORE_SCRIPT`.

## Traceability and related docs

- [Relying systems spec](../../docs/spec/relying-systems.md) and [item spec](../../docs/spec/software-items/relying.md)
- [Relying SDK](../../docs/architecture/relying-sdk.md)
- [Nomenclature](../../docs/nomenclature.md)
