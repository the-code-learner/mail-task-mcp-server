# V10 Generic Core after-commit event outbox (OSS, development-only)

This is the first **durable Core-owned extension event persistence**
primitive. It does NOT run a plugin, deliver/retry any queued event,
subscribe a guest, install ZIP files, send email, fetch URLs, touch a
production database or authorize a v10 deployment.

## Core/plugin boundary

SurfaceRegistry already declares immutable, versioned Core extension
points: events, filters, guards, service/provider imports and UI slots.
Before this change it held only in-memory metadata. The new
CoreGenericTransactionalEventOutboxV10 is provider-neutral and accepts
only a Core host-authenticated caller and a registered event surface.
A guest cannot mint an event, choose its tenant, supply a Core storage
path or directly access the append-only outbox.

append_under_domain_transaction(...) receives the **same SQLite
connection** that already holds the original Core domain write. The
caller must run BEGIN IMMEDIATE and then atomically apply its domain
mutation and append the event before COMMIT. If the domain transaction
rolls back, the event rolls back too; if the event insert fails the
trusted Core caller must abort the complete domain transaction, not
silently suppress the exception.

The implementation re-verifies:
- Original Core-owned absolute 0700 private directory and 0600 regular,
  single-link SQLite file, no symlinks, no root process or guest path.
- Exact SQLite main DB identity and active domain transaction;
  **per-connection** WAL with synchronous=FULL. SQLite journal
  mode alone is insufficient because synchronous may be weakened by an
  otherwise legitimate new Core connection.
- Host-only caller principal and tenant, strict bounded operation ID,
  opaque resource reference and a 64-hex digest of an independently
  typed, host-validated event payload. Neither plaintext resource ID
  nor untrusted message body is stored in this journal.
- Registered, visible SurfaceRegistry event surface of kind event,
  with **after_commit only** phase and original schema SHA. An on_failure
  event would be rolled back together with the failing transaction and
  therefore cannot use this mechanism; it needs a separate audited
  post-rollback transaction. Filter, guard, UI slot and service
  contributions likewise cannot be enqueued as events.
- HMAC metadata root marker, per-tenant operation idempotency, append
  sequence, previous MAC and final sealed count/tail. On restart a
  separate read-only WAL-aware audit verifies all rows and detects
  tampering, truncation or changed host key.

The public diagnostic receipt contains event count and explicit
plugin_executed=false, automatic_dispatch_or_retry_allowed=false,
production_ready=false, live_cutover_authorized=false. No query
returns user event payloads, recipient/subject, plugin secret, worker
queue or permission token.

## Why this is not event delivery

An event in the Core transaction guarantees **storage atomicity**, not
external delivery exactly once. The trusted post-commit dispatcher must
independently authenticate installation, generation, tenant and session,
check selected-resource Core ACL and WIT contract, and use the real
sandboxed Wasmtime Runner. A crash after an external side effect but
before acknowledgement is ambiguous: this development module exposes
no automatic retry, arbitrary ack update or guest access to the
SQLite table. The eventual dispatcher needs a separate idempotency and
no-replay policy, durable consent/ack state, quotas, dead-letter review,
ordering, event cancellation and verified source resurrection controls.

## Mandatory independent CI

Thirteen actual SQLite test cases verify:
- One Core record mutation + event inserted with the same BEGIN/COMMIT.
- Rollback undoes BOTH domain write and event, including after a
  synthetically successful in-memory event receipt.
- Idempotent same-tenant duplicate refuses a second event; distinct
  tenants can reuse independently authenticated operation IDs.
- Guard surfaces, plugin principals, untrusted tenant, invalid opaque
  resource, bad event digest and wrong SQLite file are refused.
- Writer using NORMAL or OFF synchronization cannot claim durable
  event storage, even with WAL enabled.
- HMAC tampering, wrong host key *on an empty ledger*, symlink and
  world-readable inode are refused on reopening.
- Read-only audit starts no guest transport, source runtime or message.

Workflow v10-core-generic-transactional-event-outbox-ci.yml runs all
13 cases with zero skips, alongside original extension surface tests.
It never uses v9 volumes, Portainer, real email, external plugin
repositories or user credentials.

## Remaining release blockers

The v10 Core still needs a production domain-event adapter, canonical
event payload typing and resource-handle resolver, safe authenticated
post-commit delivery under scoped permission broker, stable WIT
versioning, append/ack generation lifecycle and restart reconciliation,
plus fully enforced Linux process filesystem/network isolation.
This module is deliberately inert while those safety conditions
remain unmet. User DATA+CODE migration, rollback, v9 release feed
isolation and final OCI publisher require independent complete tests.
