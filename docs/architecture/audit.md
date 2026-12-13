# Audit log

Konklav answers "who changed what, when, and through which session" for the
control plane with an append-only audit log. The rules are in
[`docs/spec/platform.md`](../spec/platform.md#audit) (`r[audit.*]`).

## Where records are written

Control-plane handlers take their database connection from `Db`
(`items/server/src/db.rs`), which is how a batch already runs every
operation in one transaction. The audit layer
(`items/server/src/audit.rs`) is a route layer on every control-plane route
group, inside the capability guard, so it knows the operator:

- For a request that may change something (any method but `GET` and
  `HEAD`), it puts a *pending* connection in the request's extensions.
  `Db::get` checks a connection out and begins a transaction the first time
  a handler asks, so handlers still validate and hash before holding one.
- When the handler answers with a success, the layer writes the audit
  record on that connection and commits. Any other answer rolls back. A
  change and its record therefore commit together or not at all
  (`r[audit.record]`).
- Inside a batch, the batch's shared connection is already in the
  extensions. The layer writes the record on it and leaves committing to
  the batch, and the record names the batch.

Handlers need no change: a handler's own `transaction` becomes a savepoint
of the layer's transaction, as it does in a batch.

## What a record holds

The actor, the operation as method and route (`PUT /v1/subjects/{id}`), the
path called and the ids the path names (`{"id": "…"}`), the id of what was
created when the answer is `201 Created` and names one at its top level
(`id`, `invite_id`) or as `credential.id`, the answer's status, and the batch id. Never a body: bodies
hold passwords, secret keys and personal data.

So erasure has nothing to remove: a subject's id is kept by its tombstone
and is not personal data on its own (`r[audit.erasure]`).

## Append-only

A database trigger refuses every `UPDATE` of `audit_record`
(`r[audit.append-only]`). Only the sweeper deletes, once a record is older
than `retention.audit_days` (365 by default, `r[retention.audit]`).

## Reading and shipping

`GET /v1/audit` lists records newest first, filtered by actor, by an id the
record names, by operation, or by time, and needs `konklav:audit:read`
(`r[audit.read]`). `konklav audit list` and the console's Audit page read
it. For a SIEM, `audit.events` adds an `audit.recorded` event with each
record to the change feed, in the same transaction (`r[audit.event]`).
