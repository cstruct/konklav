# Errors

The error responses of Konklav's HTTP surfaces. This page is a lookup
reference; the rules are in [the platform spec](../spec/platform.md#errors),
and the codes are defined in
[`items/api/src/error.rs`](../../items/api/src/error.rs).

## Konklav's error envelope

Every surface answers errors, including unknown endpoints and methods, with:

```json
{"error": {"code": "INVALID_REQUEST", "message": "..."}}
```

- `code` is stable: rely on it. Codes are never renamed; new ones may be
  added, so treat an unknown code by its HTTP status.
- `message` is for people and may change between releases.
- `operation` is present only when a [batch](../nomenclature.md#systems-and-boundaries)
  fails: the failing operation's position, from zero.

Each code always comes with the same HTTP status.

| Code | Status | Meaning |
|---|---|---|
| `INVALID_REQUEST` | 400 | The request is malformed or names something it may not, such as a reserved role key. |
| `METADATA_TOO_LARGE` | 400 | The write would leave an object's metadata over `control.metadata_max_bytes`. |
| `UNAUTHENTICATED` | 401 | No usable credentials: the token is missing, invalid or expired, or its DPoP proof is wrong. Endpoints that take access tokens add a `WWW-Authenticate` challenge. |
| `INVALID_CREDENTIALS` | 401 | The login identifier, secret or credential is wrong. Deliberately says nothing about which, or whether the subject exists. |
| `SESSION_ENDED` | 401 | The session behind a token or refresh token has ended. Sign in again. |
| `FORBIDDEN` | 403 | Authenticated, but missing the capability or entitlement the operation needs. |
| `NOT_FOUND` | 404 | No such object or endpoint. Most endpoints whose configuration section is absent answer it too; see [HTTP endpoints](http-endpoints.md). |
| `METHOD_NOT_ALLOWED` | 405 | The endpoint exists but not with this method. |
| `CONFLICT` | 409 | The write conflicts with existing state, such as a create whose id already exists with different content. An identical repeat succeeds instead. |
| `SUBJECT_ERASED` | 409 | The request would change an erased subject or attach something to it. Erasure is final, so retrying can't succeed. |
| `PRECONDITION_FAILED` | 412 | An `If-Match` precondition didn't hold: the object changed since its entity tag was read. Read it again and retry. |
| `RATE_LIMITED` | 429 | Too many attempts. `Retry-After` gives the seconds to wait: 60 plus up to 30 of random jitter. |
| `INTERNAL` | 500 | A bug or an unexpected database error. The server logs the cause. |
| `OVERLOADED` | 503 | The listener is at `limits.max_concurrent_requests`, the request took longer than `limits.request_timeout_seconds`, or `feed.max_streams` streams are open. Retry later. |
| `SIGNING_KEY_UNAVAILABLE` | 503 | No active signing key matches `tokens.signing_key_file`, so no token can be issued. |
| `CLAIMS_HOOK_UNAVAILABLE` | 503 | The claims hook failed and `oidc_provider.claims_hook.on_failure` is `fail`. |
| `DATABASE_UNAVAILABLE` | 503 | The database can't be reached. Also answered by `/readyz`. |
| `MIGRATIONS_PENDING` | 503 | Answered by `/readyz` while migrations are pending: run `konklav-server migrate`. |

## Login rate limits

Failed sign-in attempts are counted, and once a limit is passed further
attempts answer `RATE_LIMITED` until enough failures fall out of the window.
An attempt counts as a failure while it is being checked, so a burst of
concurrent attempts can't all get through. Each limit has several windows,
and every window applies. The defaults are below; each limit can be set in
the [`rate_limits` section](configuration.md#rate_limits-optional) of the
configuration.

`rate_limits.identifier`: failures per login identifier and credential kind,
counting password logins (and the password checks of step-up and password
change), secret-key, passkey and phone-code logins, and invite redemptions
with an existing account:

| Window | Failures allowed |
|---|---|
| 10 minutes | 30 |
| 1 hour | 60 |
| 24 hours | 120 |

`rate_limits.address`: failures per client address, across identifiers,
counting invite-token checks too:

| Window | Failures allowed |
|---|---|
| 10 minutes | 100 |
| 24 hours | 1000 |

`rate_limits.codes_sent`: codes and links sent per recipient and purpose
(email links, phone codes, password resets, emailed MFA codes):

| Window | Sends allowed |
|---|---|
| 10 minutes | 5 |
| 24 hours | 20 |

`rate_limits.totp_failures`: wrong TOTP codes per factor:

| Window | Failures allowed |
|---|---|
| 10 minutes | 5 |
| 24 hours | 20 |

`rate_limits.passkey_login_starts`: passkey logins started per client
address, whether they then succeed or not:

| Window | Starts allowed |
|---|---|
| 10 minutes | 300 |
| 24 hours | 5000 |

The client address is the connection's or, when the connection comes from
one of `listen.trusted_proxies`, the last address in `X-Forwarded-For` that
isn't a trusted proxy. Relying systems rate limit their own operations with
the relying SDK's rate limits.

## OAuth 2.0 errors

The OpenID provider's endpoints under `/v1/oauth2/` (token, authorization,
revocation and the like) answer in the OAuth 2.0 form instead, as standard
clients expect:

```json
{"error": "invalid_grant", "error_description": "..."}
```

The `error` values are the standard ones: `invalid_request`,
`invalid_client`, `invalid_grant`, `invalid_scope`, `unauthorized_client`,
`unsupported_grant_type`, `unsupported_response_type`, `access_denied`,
`login_required` and `interaction_required`, plus `invalid_dpop_proof`
(RFC 9449) for a token request whose DPoP proof is refused. Errors at the
authorization endpoint go back to the client's redirect URI as query
parameters when the redirect URI is known.

A resource request with a bad DPoP proof gets `UNAUTHENTICATED` in Konklav's
envelope, with `WWW-Authenticate: DPoP error="invalid_dpop_proof"`.

## In the client libraries

- `konklav-control-plane` (Python) raises `KonklavError` or a subclass grouping related codes; see
  [its errors section](../../items/py-control-plane/README.md#errors).
- The operator CLI prints Konklav's error on standard error and exits with 1;
  see [its exit codes](../../items/cli/README.md#public-interface).
