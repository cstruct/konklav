# Change-feed events

A lookup reference for relying-system developers: every event kind on the
change feed, what its payload holds, who may read it, and how the feed is
served. The [change-feed spec](../spec/change-feed.md) is normative; where
this page and the spec disagree, the spec wins. For the reasons behind the
design, see [the change-feed architecture note](../architecture/change-feed.md).

## Reading the feed

Only service principals can read the change feed (`r[feed.authorization]`).
A service principal sees every kind below, with two limits:

- `delivery.requested` is only served to holders of `konklav:delivery:read`,
  which the built-in role `konklav.delivery` allows. `konklav:control:all`
  does not grant it, and `konklav.admin` doesn't either.
- The `metadata` field of `metadata.changed` and `invite.redeemed` is
  withheld from consumers that couldn't read the object's metadata on the
  control plane (`r[metadata.feed]`). They still see the event. See
  [Metadata capabilities](#metadata-capabilities).

Every event, on both endpoints, has this shape:

| Field | Type | Meaning |
|---|---|---|
| `cursor` | integer | The event's position in the outbox. Strictly increasing, with gaps. |
| `kind` | string | The event kind, such as `session.changed`. |
| `payload` | object | The kind's payload, described below. |

Events carry no creation time. Times inside payloads are Unix seconds.

Konklav may add kinds and payload fields. Ignore kinds you don't know, and
fields you don't read. The relying core does the same.

## Event kinds

| Kind | Emitted when | Readable by |
|---|---|---|
| [`session.changed`](#sessionchanged) | A session is created or its state changes | Every service principal |
| [`entitlements.changed`](#entitlementschanged) | Something that compiled entitlement sets depend on changes | Every service principal |
| [`tenant.changed`](#tenantchanged) | A tenant is created, or its state, parent or key changes | Every service principal |
| [`share.changed`](#sharechanged) | A share is created or changed | Every service principal |
| [`scope.changed`](#scopechanged) | Registered scopes are recorded or removed | Every service principal |
| [`signing_keys.changed`](#signing_keyschanged) | Signing keys are published, activated, retired or revoked | Every service principal |
| [`delivery.requested`](#deliveryrequested) | A challenge or emailed invite needs delivering | `konklav:delivery:read` (`konklav.delivery`) |
| [`subject.erased`](#subjecterased) | A subject is erased | Every service principal |
| [`metadata.changed`](#metadatachanged) | An object's metadata changes | Every service principal; `metadata` needs a capability |
| [`invite.redeemed`](#inviteredeemed) | An invite is redeemed | Every service principal; `metadata` needs `konklav:invites:manage` |
| [`access_request.changed`](#access_requestchanged) | An access request is made or decided | Every service principal |
| [`subject.changed`](#subjectchanged) | A subject's state changes | Every service principal |
| [`break_glass.used`](#break_glassused) | A session starts with a break-glass credential | Every service principal |
| [`audit.recorded`](#auditrecorded) | A control-plane change succeeds, when `audit.events` is on | Every service principal |

These are the kinds `r[feed.kinds]` requires. `subject.changed` serves
federation peering, and `break_glass.used` is the audit trail
`r[federation.break-glass]` asks for.

### `session.changed`

Emitted when a session is created, refreshed, switches tenant, completes MFA,
steps up, or is revoked, including the revocations that erasure causes. The
payload is self-contained (`r[feed.self-contained-session]`), so a cache can
apply it without calling back. `GET /v1/session-states/{id}` returns the same
shape for a session a cache hasn't seen yet.

| Field | Type | Meaning |
|---|---|---|
| `session` | session id | The session. |
| `subject` | subject id | The session's subject. |
| `version` | integer | The session version after the change. |
| `revoked` | boolean | Whether the session is revoked. |
| `expires_at` | integer | When the session expires, Unix seconds. |

### `entitlements.changed`

Emitted when a change may alter compiled entitlement sets. It names either
some subjects or all of them, optionally within one tenant.

| Field | Type | Meaning |
|---|---|---|
| `subjects` | array of subject ids | The subjects whose entitlement sets may have changed. Absent when `all` is set. |
| `all` | boolean | Every subject's entitlement set may have changed. Absent when `subjects` is set. |
| `tenant` | tenant id or `null` | Only entitlement sets in this tenant are affected. Absent or `null` means every tenant. |

What emits which form:

| Change | Payload |
|---|---|
| A membership is created, ended or deleted, or its subject, tenant, state, facts or manager change | `subjects` with the member, and `tenant` |
| A role assignment is made, changed or removed | `subjects` with the assignee, and `tenant` (`null` for a global assignment) |
| A subject's state changes (disabled, re-enabled, erased) | `subjects` with the subject |
| A tenant's state or facts change | `all` and `tenant` |
| A share or one of its actions changes | `all` and the recipient `tenant` |
| The catalog's actions or vouches, or templates, roles or their policies, change | `all` |

### `tenant.changed`

Emitted when a tenant is created, and when its state, parent or key changes.

| Field | Type | Meaning |
|---|---|---|
| `tenant` | tenant id | The tenant. |
| `parent` | tenant id or `null` | Its parent tenant. |
| `state` | string | `active`, `suspended` or `deleted`. |
| `key` | string or `null` | The tenant's key, if it has one. A key is set once and never changes. |
| `created` | boolean | `true` when the tenant was just created. |

A change of state also emits `entitlements.changed` with `all` and the
tenant.

### `share.changed`

Emitted when a share is offered, and when its scopes, recipient, attributes,
validity or state change. Writing only a share's metadata emits
`metadata.changed` instead.

| Field | Type | Meaning |
|---|---|---|
| `share` | share id | The share. |
| `owner` | tenant id | The owner tenant. |
| `recipient` | tenant id | The recipient tenant. |
| `state` | string | `offered`, `accepted` or `revoked`. |

Each one is followed by `entitlements.changed` with `all` and the recipient
tenant.

### `scope.changed`

Emitted when registered scopes are recorded, changed or removed. There is one
event per transaction, however many scopes it wrote.

| Field | Type | Meaning |
|---|---|---|
| `scopes` | array | The registered scopes the transaction wrote, ordered by kind and id. |
| `scopes[].kind` | string | The registered scope kind. |
| `scopes[].id` | string | The scope id. |
| `scopes[].tenant` | tenant id | The scope's owner tenant. It never changes. |
| `scopes[].state` | string | `active` or `removed`. |

### `signing_keys.changed`

Emitted when configuration publishes, activates or retires signing keys, and
when an operator revokes one.

| Field | Type | Meaning |
|---|---|---|
| `kids` | array of strings | The key ids that changed. |

The relying core doesn't read `kids`: it re-fetches the JWKS on any
`signing_keys.changed`.

### `delivery.requested`

Konklav never sends messages itself. It emits this event for each challenge
it needs delivered, and for each emailed invite (`r[challenge.delivery.event]`,
`r[metadata.invites]`). Link-only invites deliver nothing.

Readable only with `konklav:delivery:read` (`r[challenge.delivery.no-replay]`).

| Field | Type | Meaning |
|---|---|---|
| `channel` | string | `email` or `sms`. |
| `recipient` | string | The address to send to. |
| `purpose` | string | `email_link`, `mfa_email_code`, `reset_password`, `phone_code` or `invite`. |
| `subject` | subject id or `null` | The subject the challenge is for. Always `null` for invites. |
| `material` | object | `{ "code": ... }` for a code to type, or `{ "token": ... }` for a link token. Withheld once expired. |
| `expires_at` | integer | When the challenge expires, Unix seconds. |
| `invite` | invite id | Invites only: the invite. |
| `metadata` | object | Invites only: the invite's metadata, for writing the message. Withheld once expired. |

Withheld and erased fields:

- Once `expires_at` has passed, the feed omits `material` and `metadata`, and
  the sweeper removes them from the stored event
  (`r[retention.delivery-material]`).
- An invite's `metadata` is not withheld by `r[metadata.feed]`: a delivery
  consumer always sees it while the invite is unexpired.
- Erasing a subject deletes the stored delivery requests that name it, and
  those that name no subject but were sent to one of its own addresses.

Delivery is at-least-once, so a delivery worker can see a request twice. See
[Delivery requests](../architecture/change-feed.md#delivery-requests).

### `subject.erased`

Emitted once per erasure, after the `session.changed` and
`entitlements.changed` events the erasure causes (`r[subject.erasure.event]`).
It carries nothing that identifies the person (`r[feed.subject-erased]`).

| Field | Type | Meaning |
|---|---|---|
| `subject` | subject id | The erased subject. |
| `erased_at` | integer | When it was erased, Unix seconds. |

A relying system should remove its own data about the subject. The relying
SDK drops the subject's cached sessions and entitlement sets, then hands the
event to the host (`r[relying.erasure.notify]`). `GET /v1/erased-subjects`
lists every erasure ever made, so a consumer that missed events can catch up.
See [Relying systems](../architecture/erasure.md#relying-systems) in the
erasure note.

### `metadata.changed`

Emitted when an object's metadata changes. Rows created with empty metadata,
and rows deleted with empty metadata, emit nothing.

| Field | Type | Meaning |
|---|---|---|
| `object` | string | The kind of object: `subject`, `credential`, `invite`, `tenant`, `membership`, `share`, `oidc_client`, `template` or `role`. |
| `id` | string | The object's id. |
| `metadata` | object or `null` | The new metadata. `null` once the object is deleted. Withheld without the capability for `object`. |

Withheld and erased fields:

- `metadata` is omitted for consumers without the capability for the object
  (see [Metadata capabilities](#metadata-capabilities)).
- Erasing a subject deletes the stored `metadata.changed` events about the
  subject, its credentials, its memberships and its invites
  (`r[subject.erasure.metadata]`). The erasure itself then emits new ones with
  empty or `null` metadata.

### `invite.redeemed`

Emitted in the transaction that redeems an invite, of either kind
(`r[authn.invite.redeemed-event]`).

| Field | Type | Meaning |
|---|---|---|
| `invite` | invite id | The redeemed invite. |
| `subject` | subject id | The subject that redeemed it. |
| `tenant` | tenant id or `null` | The tenant it joined, if any. |
| `membership` | membership id or `null` | The membership it activated, if any. |
| `metadata` | object | The invite's metadata. Withheld without `konklav:invites:manage`. |

Withheld and erased fields:

- `metadata` is omitted for consumers without `konklav:invites:manage` or
  `konklav:control:all`.
- Erasing the subject that redeemed the invite replaces the stored
  `metadata` with `{}`. The event keeps saying who redeemed which invite.

### `access_request.changed`

Emitted when an access request is made, approved, denied or withdrawn
(`r[membership.access-request.event]`). Erasing a subject withdraws its
pending requests, which emits this event too.

| Field | Type | Meaning |
|---|---|---|
| `access_request` | id | The access request. |
| `subject` | subject id | The subject asking for access. |
| `tenant` | tenant id | The tenant it asks to join. |
| `state` | string | `pending`, `approved`, `denied` or `withdrawn`. |
| `membership` | membership id or `null` | The membership it created, once approved. |

### `subject.changed`

Emitted when a subject is disabled, re-enabled or erased, alongside
`entitlements.changed`. Downstream Konklav instances read it through the peer
feed to end federated sessions; see
[OIDC and federation](../architecture/oidc-and-federation.md).

| Field | Type | Meaning |
|---|---|---|
| `subject` | subject id | The subject. |
| `state` | string | `active`, `disabled` or `erased`. |

### `break_glass.used`

Emitted when a session starts with a break-glass credential
(`r[federation.break-glass]`).

| Field | Type | Meaning |
|---|---|---|
| `subject` | subject id | The subject signed in. |
| `credential` | credential id | The break-glass credential used. |
| `kind` | string | The credential's kind. |
| `session` | session id | The session started. |

### `audit.recorded`

Emitted only when `audit.events` is on, with each audit record, in the
transaction of the change it records (`r[audit.event]`). It is the record
as `GET /v1/audit` lists it: for shipping the audit log to a SIEM.

| Field | Type | Meaning |
|---|---|---|
| `id` | uuid | The record's id. |
| `recorded_at` | RFC 3339 time | When the change committed. |
| `actor` | subject id or `null` | The operator; `null` for the bootstrap token. |
| `session` | session id or `null` | The operator's session. |
| `operation` | string | Method and route, such as `PUT /v1/subjects/{id}`. |
| `path` | string | The path called. |
| `targets` | object | The ids the path names, by parameter name. |
| `created` | string or `null` | The id of what the change created, when its answer named one. |
| `status` | integer | The answer's HTTP status. |
| `batch` | uuid or `null` | The batch the change was part of. |

### Metadata capabilities

A consumer sees the `metadata` of an event about an object if it holds
`konklav:control:all` or the capability that manages the object's kind:

| Object | Capability |
|---|---|
| `subject`, `credential` | `konklav:subjects:manage` |
| `tenant`, `membership` | `konklav:tenants:manage` |
| `template`, `role`, `share` | `konklav:authz:manage` |
| `invite` | `konklav:invites:manage` |
| `oidc_client` | `konklav:clients:manage` |

## Transport

### Endpoints

| Endpoint | Format | Use |
|---|---|---|
| `GET /v1/events` | Server-Sent Events | Long-lived consumers, such as the relying SDK. |
| `GET /v1/events/batch` | Paged JSON | Consumers that can't hold a stream open, such as a delivery worker. |

Both take a service principal's access token and these query parameters:

| Parameter | Endpoints | Meaning |
|---|---|---|
| `kinds` | both | Comma-separated kinds to receive. Every kind you may read when absent. |
| `after` | both | Resume after this cursor. On `/v1/events`, `Last-Event-ID` wins over it. |
| `limit` | batch | Events per page, 1 to 1000. 200 by default. |

### Cursors

Each consumer owns its cursor. Store the cursor of the last event you have
fully handled, and resume from it. Delivery is at-least-once
(`r[feed.at-least-once]`), so handlers must tolerate repeated events.
Cursors have gaps, so use them only to order and resume, never to count.

A write through the control plane returns the cursor of its last event. A
relying system that waits until it has applied events up to that cursor gets
read-your-writes.

### Server-Sent Events

Each SSE message has:

- `id`: the event's cursor
- `event`: the event's kind
- `data`: the event as JSON, with `cursor`, `kind` and `payload`

To resume, reconnect with `Last-Event-ID` set to the last cursor you handled,
or pass `?after=`. Without either, the stream starts at the head and replays
nothing.

Every stream begins with one event that carries the cursor it starts after
(`r[feed.sse.position]`), whatever `kinds` you asked for:

- `reset` if your cursor can't be resumed (see [Retention and reset](#retention-and-reset))
- `position` otherwise

Once the stream has sent everything up to the head, it says so once
(`r[feed.sse.caught-up]`): either the first event's payload is
`{ "caught_up": true }`, or a later `position` event with that payload
follows the last replayed event. Its cursor may be past the last event you
saw, since events you can't read or didn't ask for count as sent. Store it as
your cursor too.

While a stream is idle, Konklav sends a heartbeat every 10 seconds: an SSE
comment (`:heartbeat`), with no `id` or data. If neither an event nor a
heartbeat arrives for a while, treat the connection as dead and reconnect. A
heartbeat doesn't mean you have caught up.

### Paged JSON

`GET /v1/events/batch` returns:

| Field | Type | Meaning |
|---|---|---|
| `events` | array | Up to `limit` events after the cursor, oldest first, filtered by `kinds` and by what you may read. |
| `next` | cursor | Pass as `after` for the next page. It can advance past events filtered out. |
| `reset` | boolean | The requested cursor couldn't be resumed. Treat cached state as stale. |

Without `after`, the batch starts at cursor 0, so it replays every retained
event. Once anything has been pruned, that first page also reports `reset`.
A page with no events means you have caught up; poll again later from
`next`.

### Retention and reset

The outbox keeps events for `feed.retention_hours` hours, 168 (seven days) by
default (`r[feed.retention]`). Konklav records the highest cursor it has
pruned.

A cursor can't be resumed when it is below that pruned cursor, or ahead of
the newest event (for example after a database restore). Then the SSE stream
starts with a `reset` event whose cursor is the pruned cursor, and the batch
endpoint sets `reset: true`. Both continue from the pruned cursor
(`r[feed.reset]`).

On a reset, assume every cached state may be stale:

- drop cached session states, and re-fetch them when needed
- mark cached entitlement sets and registered scopes stale, and re-fetch them
- re-fetch the JWKS
- read `GET /v1/erased-subjects?since=<time>` from the time of the last event
  you applied, and remove your data about the subjects listed, since you may
  have missed `subject.erased` events (`r[relying.erasure.reset]`)
- continue from the reset's cursor

The relying SDK does all of this itself, and tells the host which erasures
it may have missed.
