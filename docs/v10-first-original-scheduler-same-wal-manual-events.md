# Original source-migrated Scheduler: manual reminder + HMAC event in ONE WAL

**Preproduction-only. Never start SMTP, scheduler workers or install into an
operating v9/Portainer stack.**

## From generic demo events to authentic original first-party transactions

Previously #458 proved a generic synthetic pure numeric WIT event into the
same real signed Core and exact kernel-child source-compiled Rust Runner.
#460 adds the **first actual first-party canonical v9→v10 KnowledgeStore**
signed event in the same original SQLite WAL transaction, without new
tables or provider effects. This milestone adds **SchedulerEngine**, with
the narrow and safe action **new manually approved reminder jobs**.

This uses the real `postmaster.scheduler_engine.SchedulerEngine` subclass
already operating over one of the original **eight SHA-pinned immutable
v9 SQLite→private v10 clones**. Source v9 DATA+CODE, historical job IDs,
mail-send states, every original SQLite table schema and independent
rollback remain immutable.

### Exact write guarantee

When a caller invokes the single original JWT/FastMCP/Core
`v10_core_projects_tasks(action="create_reminder")` endpoint:

1. Core authenticates the signed Access JWT, rechecks revoked session,
   host-approved principal→original v9 owner+tenant/project mapping,
   exclusive Linux source derivative flocks and original eight-DB
   SHA checks. Neither the model nor a plugin may submit an owner ID,
   SMTP profile, mail recipient or worker permission.
2. The trusted request-local `ContextVar` binds exactly that signed
   Core identity and original host-owned owner/project to the actual
   original private `_PrivateOriginalScheduler` constructor. No
   plugin-facing tool can create a signed event.
3. The canonical `SchedulerEngine.create_job` starts the original
   SQLite WAL transaction, inserts the original native `jobs` row
   and calls the original native `_record(...,"created",...)` which
   inserts a preexisting `job_history` row. **Before that same
   transaction commits**, its subclass wraps the native
   `job_history.result_json` with a namespaced host HMAC event.
4. The event metadata contain no title/description/payload/message
   text; they sign a random event ID, original source Scheduler SHA,
   sequence, last event MAC, exact native created history row,
   actual job snapshot SHA, HMAC-hashed JWT tenant/principal and
   host-approved owner/project/job resource.
5. The initial adoption anchor is a reserved `job_history` record
   with a synthetic non-existing job ID. The original history table
   does not use a job_id foreign key. This is **not a ninth DB, new
   SQL table, trigger, schema migration, or modification of v9 source**.
   All historical v9 history rows remain byte-for-byte unchanged.
6. In the same original SQL transaction the entire prior event chain
   and current staged envelope are verified. No independent commit is
   issued: native Core job, native job history and HMAC event either
   **all commit or all roll back**. After COMMIT the signed MCP host
   independently verifies the event count increased by exactly one
   before acknowledging the job.
7. Unauthorized direct Scheduler `create_job`, non-manual approval,
   historical job mutation, SMTP/worker invocation, missing event
   HMAC key or tampered native history => fail-closed. Every subsequent
   signed MCP operation in FileStore/Knowledge/Scheduler also verifies
   the complete original Scheduler HMAC chain; source tamper triggers
   HTTP 503 rather than silently ignoring a missing event.
8. The original clean-generation receipt hashes all eight private
   source-derivative DB files/blobs after actual SDK drain, and
   the independent host HMAC HEAD witness remains mandatory in the
   fully supervised #456/#459 recovery paths. The original source
   and v9 rollback remain untouched.

### Mandatory original nine-service OCI checks

Three newly required nonroot network-disabled source-backed tests:

- Real signed Access JWT/MCP create-project→manual-reminder, exact
  original `jobs + job_history` same transaction plus signed HMAC
  native metadata, confidential title excluded, no automatic worker.
- A direct unauthenticated canonical `SchedulerEngine.create_job`
  must roll back BOTH original native rows and event. Physical
  `job_history.result_json` tamper then revokes all signed
  FileStore/Knowledge/Scheduler MCP domains with HTTP 503.
- Real bound 127.0.0.1 TLS + JWT/MCP manual reminder, eight private
  source DB/blob clean HMAC generation, later a **new Core**
  constructor authorized by the exact generation SHA and same
  signed Scheduler host key. Wrong event HMAC key refused and
  original manual reminder preserved.

All previous original mandatory original source, Rust parent/pidfd,
HMAC host HEAD, Knowledge WAL event, isolated simulated SMTP no-replay
and full rollback CI remain enabled; **141→144 original zero-skip
source-backed acceptance tests**.

### Critical release limits remain

Only signed, newly created **manual reminders** produce Scheduler
events; original v9 historical email jobs remain entirely held, and
automatic/approval-required scheduled email is NOT enabled. There is
no plugin dispatcher, dynamic MCP service catalog, arbitrary plugin
ZIP/WASM API, provider network, IMAP sync, SMTP sender or automatic
event retry. The native new Scheduler HMAC records are **not yet
forwarded into the generic WIT handoff**; it will require a scoped
owner-authorized event adapter without cross-SQLite atomicity.

FileStore, MailboxCache/Contacts and permissions still need native
source-domain event work. Original v9 globally fenced writer
quiescence, external monotonic expected host HEAD, unsealed power-loss
recovery, original SMTP `sending`/`in_doubt` cross-db reconciliation,
independent signed v10 OCI publisher, fresh install and fully tested
operator-approved v9 migration/rollback are still release blockers.

`production_ready=false`, `live_cutover_authorized=false`.
