# konklav-axum

The axum integration of the native Rust host binding, published on
crates.io as `konklav-axum`. It lets a relying system served by axum
declare route policies on its routes and rate limits on them, and decides
each request with the relying core through `konklav-relying-client`.

It is the Rust counterpart of [`konklav-fastapi`](../py-fastapi/README.md):
the same evaluation, the same answers (statuses, bodies, `WWW-Authenticate`
challenges), the same extractors for the verified token and the same
rate-limit key templates, in axum's terms (layers, extractors,
`IntoResponse`).

## Responsibilities

- `RouterPolicy` and `RoutePolicy`: the route policies of the routers around
  a route, nested outermost first, and the layer each route carries with
  its complete, merged route policy. Merging is
  `konklav_relying::policy::Policy::merge`; only the route's own route
  policy can admit restrictive flags.
- `Konklav`: the application's configuration, installed once on the router
  (`.layer(konklav.layer())`). It holds the relying host (a started
  `RelyingClient`), a scope resolver per scope kind, an optional
  route-tenant resolver, hooks run on every verified token, an optional
  cookie hook, the public origin DPoP proofs are checked against, trusted
  proxies and an
  optional answer for every `Denied`.
- Evaluation, once per request, before the handler:
  1. Take the token from the `Authorization` header, the cookie hook or, for
     websocket upgrades, the `token` query parameter.
  2. Accept the presentation once (`RelyingClient::accept_request`), which
     verifies the token, its session and its DPoP proof against the public
     URL, then run the hooks.
  3. Deny a route tenant that isn't the token's, and resolve the scopes from
     resolvers or path parameters.
  4. Make one `decide_accepted` call for the route's requirements, marked
     as the request's route decision (`route: true`).
  5. Hand the handler a `RequestDecider` for further decisions with the
     same presentation, made with the route decision's route authority,
     and release the presentation once the handler has answered.
- Outcomes as `Denied`, an `IntoResponse` error: `Unauthenticated` (401),
  `Forbidden` (403), `StepUpRequired` (401, RFC 9470), `Unavailable` (503)
  and `RateLimited` (429).
- Extractors: `CurrentToken`, `OptionalToken`, `IdentityToken`,
  `TenantToken`, `RequestDecider` (`item.axum.request-decider`), and
  `ClientAddress`. On a public route `OptionalToken` gives the token of a
  signed-in subject (`identity` or `tenant`) and `None` for any other valid
  token, such as a `partial` one from before the second factor;
  `OptionalTokenOfAnyKind` gives those too.
- `RoutePacing`: a layer pacing the answers it wraps
  (`konklav_relying_client::pacing`, re-exported as `Pacing` and `paced`).
- Rate limits: `RouteRateLimit(limit, key)` over
  `konklav_relying_client::rate_limit::RateLimit`, with a key template or a
  key function, attached to a `RoutePolicy` or as a layer of its own.
- `RelyingHost`: the trait it decides through, implemented for
  `RelyingClient`, so tests and applications can stand in for the client.

Out of scope:

- Deciding anything: the relying core decides, through `RelyingClient`.
- The meaning of a relying system's resources: scope resolvers map them to
  scopes.
- OpenAPI: axum has none of its own. `RoutePolicy::describe()` gives what
  `konklav-fastapi` publishes as `x-konklav-policy`, for an application
  that publishes OpenAPI itself.

## Relationships

| Software item | Relationship |
|---|---|
| `konklav-relying` | Required at exactly this crate's version; provides `policy::Policy` (merging, requirements) and every decision rule |
| `konklav-relying-client` | Required at exactly this crate's version; `RelyingClient` (`accept_request`, `decide_accepted`, `verify_request`) and `rate_limit::RateLimit` |
| `konklav-authz`, `konklav-token`, `konklav-core` | Requirements, decisions, claims and ids |
| `konklav-server` | Used by the end-to-end test only; decides through the relying client, and only the same version is supported |
| `konklav-py-fastapi` | Its Python counterpart: answers alike and renders the same rate-limit keys |

## Usage

```rust
use std::net::SocketAddr;

use axum::{Router, routing::{get, post}};
use axum::http::request::Parts;
use konklav_axum::{
    Konklav, Policy, ResolvedScope, RoutePolicy, RouteRateLimit, RouterPolicy, TenantToken,
    path_param,
};
use konklav_relying_client::RelyingClient;
use konklav_relying_client::rate_limit::{RateLimit, RateLimitConfig, RateLimitWindow};

async fn read_document(token: TenantToken) -> String {
    token.sub.to_string()
}

fn app(client: RelyingClient) -> Result<Router, Box<dyn std::error::Error>> {
    let konklav = Konklav::builder(client)
        // A document is a `project_document` or a `personal_document`; only
        // the application knows which, so the resolver names the kind.
        .scope_resolver("document", |parts: &Parts, _token| {
            let document = path_param(parts, "document").unwrap_or_default().to_owned();
            async move { Ok(ResolvedScope::new(document).of_kind("project_document")) }
        })
        .trusted_proxies(["10.0.0.0/8"])
        .build()?;

    let projects = RouterPolicy::new(Policy::new().tenant_actions(["project:read"]));
    let login = RateLimit::new(RateLimitConfig::new(
        "login",
        vec![RateLimitWindow { size: 5, period_ms: 60_000 }],
    ))?;

    Ok(Router::new()
        .route(
            "/projects/{project}/documents/{document}",
            get(read_document).route_layer(projects.route(
                &Policy::new()
                    .scope_actions("document", ["document:read"])
                    .admit_flags(["personal_only"]),
            )?),
        )
        .route(
            "/login",
            post(|| async { "..." }).route_layer(
                RoutePolicy::public().rate_limit(RouteRateLimit::new(login, "{client:address}")?)?,
            ),
        )
        .layer(konklav.layer()))
}

// Serve with connect info, so client addresses are known:
// axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
```

`RelyingClient` must be started (`client.start()`) before serving. [`konklav-relying-client`](../relying-client/README.md#usage) shows how to construct one from a `ClientConfig`.

### Merging

A route's route policy is the merge of `RouterPolicy::new(...)`, each
`.nest(...)` from the outermost in, and the route's own, given to
`.route(...)`. Actions accumulate, allowed sets intersect and the strictest
step-up wins. `Policy::overriding()` replaces only the fields it sets, and
`RoutePolicy::public()` (or `Policy::override_public()` inside routers)
admits anyone without reading a token. `.route(...)` refuses a router
policy that sets `admit_flags`, so a router can never admit a restrictive
flag for every route under it.

Router policies are values rather than layers on a `Router`: an axum layer
can't tell whether a layer inside it will evaluate, so stacked router
layers would either decide before the route's own policy is known or let a
handler run with nothing evaluated. Each route instead carries one
`RoutePolicy`, merged when it is built.

### What is checked when

axum doesn't let a layer see its route, nor list an application's routes,
so:

- Building a `RoutePolicy` (at startup) refuses what its route policies
  show: a public policy merged with constraints, contradicting tenant facts,
  `admit_flags` outside the route's own policy, an empty allowed set, and
  attached rate-limit templates the policy can't render (a token claim on a
  public route, `tid` where other token kinds are admitted).
- Each request refuses, with 500 and an error log, what depends on the
  matched route or the configuration: no `Konklav` installed, a second
  `RoutePolicy` on one route, a scope kind with neither a resolver nor a
  path parameter of its name, a template naming a missing path parameter or
  a token no policy verified, an extractor that doesn't match its route's
  policy (or a route without one), and a request without a peer address for
  `{client:address}`.

These fail closed, before the handler, the first time a request reaches the
route; test each route once to find them.

**A route without a `RoutePolicy` layer is open.** Nothing in this crate
sees a route it wasn't applied to, so its requests are evaluated by no one
and served to anyone; `konklav-fastapi` refuses to start with such a route,
and this crate can't. Only the extractors fail closed there, for a handler
that takes one. A layer around the whole router can't close the gap: it
runs before the route's own layers and can't tell whether one of them is a
`RoutePolicy`, and after the handler it is too late. So:

- Give every route a `RoutePolicy`, and the ones anyone may use
  `RoutePolicy::public()`, so that a route without one is a mistake to
  look for rather than a choice.
- Add routes through one function of the application's that takes the
  policy as an argument, instead of calling `Router::route` with a bare
  handler.
- Have handlers of routes that aren't public take an extractor
  (`CurrentToken`, `TenantToken`, `RequestDecider`): it answers 500 on a
  route without a policy.
- Test each route once without a token and expect 401.

### Verification and DPoP

The relying core answers each DPoP proof once and refuses it as a replay
afterwards. So evaluation accepts the request once
(`RelyingClient::accept_request`), which returns the verified claims with a
handle; hooks, the route tenant and the scope resolvers only ever see those
claims, and one `decide_accepted` call decides for the handle
(`relying.verify.accepted-presentation`). A handler that decides more, such
as a GraphQL server per field, extracts `RequestDecider` and decides with
the same handle, without the proof again; the layer releases the handle
once the handler has answered, after which it decides nothing.

The layer's decision is the request's route decision, and the
`RequestDecider`'s are made with its route authority
(`relying.verify.route-authority`): when the catalog says
`user:manage_data` vouches for `user:write`, a route requiring
`user:manage_data` lets the handler's `user:write` decision allow, while a
route requiring `user:write` still forbids a subject who doesn't hold it.
The handler's decisions vouch for nothing further. `RelyingHost`
implementations take the flag as `decide_accepted`'s `route` argument.

A DPoP proof names the URL it was made for, and is checked against the URL
this application is configured with, never against the request's `Host`
header, which the client chooses: a proof made for another server that
takes the same tokens would pass here whenever the client could reach this
one under that server's name. So set `public_origin` to the origin clients
address, such as `https://api.example` (call it again for each further
origin; the request's `Host` then only chooses among them). The proof is
checked against that origin and the path the client addressed, which on a
route of a nested router includes the prefix it is nested at. `public_url`
is a hook for what an origin can't say, such as a proxy that rewrites
paths; it must not read the origin from the request either, and inside a
nested router it finds the whole path in `axum::extract::OriginalUri`, not
in `parts.uri`.

Without `public_origin` or `public_url`, every DPoP proof is refused
(`invalid_dpop_proof`) and an error is logged; bearer tokens are unaffected.
`trust_host_header` brings back the request's own scheme and authority, or
`http://` and its `Host` header: use it only in tests, or behind a proxy
that refuses every `Host` but the application's own.

### Cookie tokens

The `cookie` hook lets a browser application keep its token in a cookie:
a request without an `Authorization` header is evaluated with the token
the hook reads. A browser attaches cookies to requests other sites make it
send, so **an application that sets the cookie hook must protect itself
against cross-site request forgery; this crate does not.** A token from the
cookie is accepted on every method and on websocket upgrades, whatever the
request's `Origin`, and no CSRF token or custom header is asked for.

What the application has to do, before the route's policy or in an
`on_verified` hook:

- Set the cookie `SameSite=Lax` or `Strict` (and `Secure`, `HttpOnly`), and
  change no state on `GET`.
- On every request that changes state, check that `Origin` is one of the
  origins the application's pages are served from, or require a header a
  cross-site form can't set, such as `X-Requested-With`, and refuse
  cross-origin requests in CORS.
- On websocket upgrades always check `Origin`: browsers send cookies with
  them to any site, with no preflight and no same-origin policy.

The origins set with `public_origin` are where this application is
addressed, for DPoP proofs. They aren't the origins its pages may call it
from, so nothing is checked against them here. A token presented in
`Authorization` needs none of this: another site can't make a browser send
that header.

### Answers

`Denied` answers as `konklav-fastapi` does: `{"error": {"code": ...}}` with
the deny reason (`forbidden`) or the step-up requirement (`step_up`), and
`WWW-Authenticate` challenges in the token's scheme. Replace every answer
with `KonklavBuilder::respond_with`. Websocket upgrade requests that are
denied or rate limited are answered with the HTTP status, refusing the
upgrade: the layer runs before it, so there is no socket to close.

### Rate limits

A key template is literal text and fields, with `{{` and `}}` for literal
braces:

| Field | Value |
|---|---|
| `{path:<name>}` | The path parameter `<name>` |
| `{token:sub}`, `{token:sid}`, `{token:knd}` | A claim of the token the route's policy verified |
| `{token:tid}` | The tenant, on routes that admit only tenant tokens |
| `{client:address}` | `Konklav::client_address` |

The parts are encoded as a JSON array, so that different values never
render the same key, and exactly as `konklav-fastapi` encodes them, so a
Rust and a Python service sharing a rate-limit store share the limit.

Attach a limit to a route's policy with `RoutePolicy::rate_limit` to count
the requests the policy allows, with its verified token. A `RouteRateLimit`
is also a layer of its own; applied with `route_layer` after the
`RoutePolicy` it runs before it, which suits keys without a token such as
`{client:address}`. `RouteRateLimit::keyed` takes an async function of the
request's parts and the verified token instead. In a handler, call
`limit.add(key).await?` and return `Denied`.

To share limits through a rate-limit store, depend on
`konklav-relying-client` with its `redis` feature and build the limit with
`RateLimit::with_redis`; this crate takes any `RateLimit`.

Behind a load balancer, set `trusted_proxies` (addresses or CIDR networks).
Otherwise `{client:address}` is the proxy's address, and every client
shares one limit. `X-Forwarded-For` is read only from trusted proxies, last
untrusted hop first, as the Konklav server does.

### Pacing

An endpoint whose answer could reveal whether a record exists, such as
inviting an address or starting a password reset, often does more work for
a known record than for an unknown one. `RoutePacing::new(pacing)` answers
no sooner than a wait drawn from `floor ± jitter`, run together with the
route, so its response time is the floor (plus jitter) unless the work
takes longer:

```rust
use std::time::Duration;

use axum::{Router, routing::post};
use konklav_axum::{Pacing, Policy, RoutePacing, RouterPolicy};
use konklav_relying_client::fake_ids::fake_uuid7;

fn invites(api: &RouterPolicy) -> Result<Router, Box<dyn std::error::Error>> {
    let pacing = Pacing::new(Duration::from_millis(800), Duration::from_millis(200));
    Ok(Router::new().route(
        "/invites",
        // A known address gets the new invite's id; an unknown one gets a
        // fake id, just as fresh, and an answer just as late.
        post(|| async { fake_uuid7().to_string() })
            .route_layer(api.route(&Policy::new().tenant_actions(["member:invite"]))?)
            .route_layer(RoutePacing::new(pacing)),
    ))
}
```

A layer wraps its route's whole answer, so the wait also holds back every
`Denied`, rate limit, handler error and extractor rejection (an unparsable
body's 400 or 422). Applied to a `Router` with `.layer`, a `RoutePacing`
paces its 404 and 405 answers too, which `konklav-fastapi` needs
`PacingMiddleware` for. Each `RoutePacing` waits on its own, so a route
under several waits for the longest.

- Apply it with `route_layer` after the route's `RoutePolicy`, so it wraps
  the policy. Inside the policy it would start after the decision, and a
  denial would answer sooner than an allow; it answers 500 there instead.
- Cancellation isn't paced: when the client goes away, the wait is dropped
  with the request. A panic isn't paced either, unless a panic-catching
  layer inside the `RoutePacing` turns it into a 500.
- Websocket upgrade requests aren't paced.
- In tests, use `Pacing::NONE`.

To pace part of a handler, call `paced(pacing, work).await`. Answer with a
fake id (`konklav_relying_client::fake_ids`) where the real answer would
carry an id that wasn't created: `fake_uuid7()` claims now, and
`fake_uuid7_within(window)` claims a millisecond from a past window, for
something that would already exist. A fake id helps only in an answer that
is also paced.

## Testing

```sh
mise run db:up
cargo test -p konklav-axum
```

- Unit tests (`tests/routes.rs`, `tests/rate_limits.rs`, `tests/pacing.rs`
  and the crate's own) use a fake `RelyingHost`: merging and its refusals, every outcome,
  token extraction, hooks, route tenants, scope resolvers, extractors and
  their kinds, misconfigurations, rate limits, key templates, client
  addresses and pacing.
- The end-to-end test (`tests/end_to_end.rs`) serves an axum application
  deciding through a real `RelyingClient` against a Konklav server on a
  fresh database, so it needs the development Postgres.

## Traceability

- Spec: [`docs/spec/software-items/axum.md`](../../docs/spec/software-items/axum.md)
  (`item.axum.*`), building on `item.relying.policy.*` in
  [`relying.md`](../../docs/spec/software-items/relying.md).
