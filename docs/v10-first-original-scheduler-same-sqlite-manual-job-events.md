# v10 original SchedulerEngine: manual-only job source event IN its SQL COMMIT

**Development-only original v9→v10 offline migration, no live sender.**

After PR #460 introduced the first real original
`KnowledgeStore._audit` HMAC event in the same private knowledge.db
transaction, this change connects the **second original first-party
domain**: `SchedulerEngine.create_job` and its native
`SchedulerEngine._record` / `job_history` table.

Only original **manual reminder/action-required jobs** are admitted,
always with `approval_mode="manual_only"` and no SMTP profile,
worker or outbound transport. Historical v9 scheduled email
`sending`/`in_doubt` reconciliation remains a separate release
blocker, and NOTHING in this event flow authorizes email replay.

## Same SQLite transaction, no new source tables

A real Access JWT signed request for
`v10_core_projects_tasks(action="create_reminder")` first resolves
the same authenticated owner/project as the existing first-party Core.
The trusted Core host binds that identity and scope to the original
source-derived `_PrivateOriginalScheduler` request-local context.

The canonical `SchedulerEngine.create_job` inserts a real source
job row in the original **private candidate scheduler.db** (not
the original v9 source). Its original
`SchedulerEngine._record(conn,job_id,"created",result)` inserts
a row in the same original `job_history` transaction. Only then a
separately host-approved 32–64-byte HMAC key permits an additional
envelope in the exact existing `job_history.result_json` field:

- The source original v9 scheduler.db SHA256 and separately signed
  adoption HMAC marker under a reserved sentinel history-only ID.
- The actual unchanged native history row ID/job ID/occurred UTC
  and original JSON, verified actor, tenant, approved scope,
  source job item snapshot SHA256 and only hashes of identities,
  never the reminder title, payload, email text or credentials.
- Immutable event index, preceding HMAC and event HMAC, recomputed
  from native SQL source and all historical signed event ancestors.
- SQLite WAL **FULL** synchronous durability and unchanged original
  `SchedulerEngine` same-database COMMIT. The original job and
  HMAC event therefore **commit or roll back together**. No separate
  extension event database, external dispatcher or postcommit hook.
- Direct unauthenticated job creation, guest-provided identity, any
  non-manual action, fake approval, unknown export, altered envelope,
  changed host key or truncated signed history **fails closed**.
  Signed Core verifies the committed event count increments exactly
  once BEFORE returning a job to MCP.
- A live Core rechecks the full HMAC chain on all domains'
  signed ingress. Tampering revokes FileStore/Knowledge/Scheduler
  MCP, not only the scheduler UI.

A normal original signed `create_project` is still the canonical
`SchedulerEngine.create_project` write with its original SQL
semantics; it has no native `job_history` insertion, so this
milestone **does not claim project/owner creations are yet event
sources**. Similarly, no historical v9 email job is modified or
rescheduled.

## Real original offline acceptance

Three mandatory nonroot networkless original nine-service DATA+CODE
source-backed cases extend the previous 141 tests to **144
zero-skip original stage cases**:

1. Genuine signed RS256 Access MCP creates original project, then
   a manual-only reminder and verifies a real native source job row
   + matching job_history HMAC event, no provider payload or worker.
2. A direct unapproved SchedulerEngine manual job write runs through
   the actual original `_record` and is rolled back completely;
   subsequent tampering of a genuine signed event immediately denies
   all original Core grouped tools, while v9 DATA/rollback remain
   byte-for-byte unchanged.
3. Real original loopback TLS/ASGI/FastMCP authenticates original
   owner and creates a reminder, cleanly seals ALL 8 original
   private SQLite+blobs in an HMAC generation, then reopens a
   **new canonical original v10 Core** with the correct independently
   approved scheduler event host key. The source job, original audit
   and HMAC chain persist; a mismatched key refuses authentication.

All previous original source, restored StoredFile, Knowledge/FTS,
cached mailbox, Rust/Wasmtime kernel supervision, same-host-WIT
generic synthetic event, publisher isolation, SMTP in_doubt and
no-replay tests remain mandatory.

## What is NOT done

The independent *generic plugin event outbox / dispatcher* still
needs to ingest authorized native source events without creating
cross-database atomicity illusions or replaying effects. Original
Scheduler **owner/project mutations**, FileStore, Contacts and mail
transactions need their own source event producers and permissioned
consumer operations. A manual reminder in this table **does not**
execute its task.

External monotonic host HEAD, true OS power-loss recovery,
signed owner SMTP cross-DB reconciliation and a production
installer/Portainer migration stack remain blocking. No v9
production source or user volumes, no SMTP/IMAP/network, no
custom ZIP/third-party provider logic and no new MCP tool.
`production_ready=false`, `live_cutover_authorized=false`.
