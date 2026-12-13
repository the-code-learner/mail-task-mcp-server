# Fresh v10 native first-party event WAL — BOTH original domains

**DRAFT OSS preproduction only. No plugin guest execution, automatic mail,
SMTP/IMAP, production package, published OCI, Portainer or live v9 cutover.**

## What is actually integrated

The first-install Core now has true native first-party event emission in
BOTH databases, not a synthetic event fixture or out-of-transaction callback:

- Genuine postmaster KnowledgeStore._audit inserts one original Knowledge
  audit row in the same SQLite WAL transaction as Knowledge items, FTS5
  chunks, tags, revisions and content writes. The original method is
  reused rather than replicated or replaced. BEFORE its COMMIT, the fresh
  Core source subclass appends one knowledge.create, knowledge.update or
  knowledge.delete event with a unique event ID to its new HMAC-protected
  Core-owned table.
- Genuine postmaster SchedulerEngine._record inserts one source job_history
  row into the same SQLite WAL transaction that inserts the native
  SchedulerEngine reminder. The fresh Core source subclass appends one
  scheduler.reminder.created event before COMMIT. It enforces
  manual_only, once, reminder, no execution profile and payload {}.
- Event proof covers exact source audit/history row, original row id,
  signed RS256/Core session principal/tenant, resource identity, event
  name and sequence with a separate random source anchor and keyed HMAC
  predecessor chain. No original Knowledge content, email body, recipient,
  credential, tenant or owner ID is serialized into the event. Only hashes.
- Each domain retains an independent host-provided secret. Both keys must
  be different from the first-install signed generation HEAD key and must
  be kept by the trusted host across clean restart.
- audit_all() verifies every Core event HMAC and its corresponding
  original first-party audit/history row. It detects missing events,
  source audit row modification, unexpected extra Core event rows, broken
  sequence, malformed source key, changed HMAC or wrong host key.
- On ANY HMAC append failure, the SAME first-party SQL transaction fails.
  An original Knowledge insert cannot commit FTS/revision without its
  event. An original Scheduler job cannot commit its history without its
  event. The previous audit/event counts stay unchanged.
- The second fresh Core+source-built Rust+real signed TLS generation first
  verifies the independently pinned full SQLite/WAL/blob HEAD BEFORE any
  SQLite constructor, then reopens both HMAC native event journals with the
  same two keys. Its signed JWT SDK query sees the previously committed
  native Knowledge and manual reminder, with exactly one event per source
  mutation. It seals a second different clean generation HEAD.

The code does not install a subscriber, arbitrary guest, WIT import or
automatic callback. The after-commit event-to-guest delivery, per-plugin
grants, durable acknowledgement and no-replay crash accounting remain
issue #394. This event source is necessary but not sufficient for a
public extension system.

## Mandatory true first-install CI acceptance

tests/test_v10_actual_first_fresh_native_signed_core.py now has **six**
non-skipped, original signed developer-archive source-backed cases in the
networkless nonroot original CI. The added test directly injects a failure
at the original same-transaction Knowledge/Scheduler event append after
the real source row is written, then asserts all genuine FTS5/revisions,
job_history and job rows rolled back to zero. After restoring the real
native code, the same authorized Core JWT principal creates both objects,
which produce exactly one independently HMAC-verifiable committed native
source event per DB.

The real HTTPS/Rust generation 1→2 scenario also verifies that the two
native HMAC event chains survive the full independently anchored restart,
not merely metadata counters or mocked SQLite. The user production v9
machine and external providers are never touched.

## Still unsafe for production

The existing v9 upgrade path already supplies its own source-bound native
Knowledge and Scheduler atomic HMAC event journals and independent host
HEAD; new fresh mode never fabricates a v9 history. Both now share the
same Core tool router but distinct source-specific event journal
implementations. Neither is yet a production installer. The external
monotonic HEAD publisher, official signed runnable OCI image, complete
mail-account/analytics provisioning, plugin owner/grant/Wasmtime execution
and verified generic after-commit WIT ack are separate blocking releases.
