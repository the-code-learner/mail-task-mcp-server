# Original v10: lossless v9 ScheduledEmail migration into HMAC-sealed NO-SEND holds

**OSS PREPRODUCTION DRAFT / CI ONLY. This is intentionally NOT an SMTP
worker, auto-send scheduler, operator installer, Portainer operation or
live v9 data migration.** Stacked on fully green #374 private configs
and original encrypted state, #373 atomic full DATA+CODE upgrade/rollback,
#372 kernel Core-parent death, and #371–#365 real original Core/Runner/OCI.

## The original v9 problem

The real v9 `ScheduledEmailService.process_once()` invokes SMTP with
`idempotency_key="scheduled-"+job_id`. The user-composed message's
`payload["idempotency_key"]` is a DIFFERENT identity. Matching only
the composer key is insufficient to identify an already-attempted send.
The original scheduler also writes `email_send_claimed` before SMTP
and marks a job `sending` while the outcome may already be delivered,
but unconfirmed. Re-queuing any of these can **duplicate real email**.
An earlier unsubscribe may make a once-approved message unsafe to send.
The historical scheduler, analytics and reliability SQLite stores
must be read from the exact externally pinned, frozen v9 source.

## What was implemented

`scripts/v10_original_scheduled_mail_no_send_adapter.py` creates
a **real typed, physically separate v10 SQLite ledger** under
`candidate-v10/v10-mail-adapter/original-v9-mail-holds.sqlite3`.

Before writing any bytes it requires:

- Nonroot source-verified CI-only `/tmp/postmaster-v10-mail-adapter-ci-*`
  stage with no real `/data`, Docker socket, host SMTP/IMAP secret,
  provider network or live system state.
- Externally pinned full original **V3 v9 DATA+CODE** backup manifest;
  existing `_validate_backup` and `verify_upgrade_stage`
  protect every original file, SQLite row, secret, release preference,
  symlink, mode, empty folder and xattr. No data migration changes
  original `candidate-v10/data/` or the frozen backup.
- Both manifest-classified source SQLite inputs (original
  `scheduler.db` and `email-analytics.db`, with narrowly
  validated alternate original relative paths). Untrusted symlink,
  missing source schema or leftover `-wal/-shm/-journal` are refused.
- The existing original `audit_legacy_scheduled_mail_handoff`
  and *mandatory* `audit_original_smtp_replay_fence_v10`
  reconcile source scheduled-job statuses against original
  `job_history`, real original `scheduled-<job_id>` attempt
  identity, distinct original composer keys,
  `delivery_attempts` operation/key history, and ACTIVE
  `recipient_suppressions` across To/Cc/Bcc.
- In-doubt `sending`, previously claimed, attempted or
  now-suppressed `scheduled` job → refuse source promotion
  **BEFORE the new v10 ledger directory is even created**.
  This is a conservative safety decision, not lost data:
  full original stage and full v9 rollback remain untouched.

For EVERY source scheduled-email job the derived SQLite stores only
domain-separated HMAC-SHA256 of **original job ID, original runtime SMTP
dedupe key, composer dedupe key and opaque original payload**, plus a
source status, non-runnable disposition and authenticated row MAC.
No source account, sender, recipient, subject, body, bearer, raw
payload or unsalted hash appears in the destination.

The statuses are intentionally NON-RUNNABLE:

- Future one-off `scheduled`: `future_or_due_owner_review_hold`.
- Already past due `scheduled`: `past_due_owner_review_hold`.
- `paused`: `paused_owner_review_hold`.
- `waiting_approval`: `approval_missing_hold`.
- `completed`, `failed`, `cancelled`: `historical_closed`;
  present in the new ledger, never converted into new sends.
- `sending` or any unrecognized/unsafe schema: deny.

All original historical jobs, account keys, encrypted files, queued
message payloads and v9 code remain **byte-for-byte in the original
source-backed v10 stage** for future reviewed owner-driven adapter use.
The destination has NO send, lease, claim, retry, queue or worker API.

## Crash and authenticity invariants

The original host uses a separately supplied **32-byte private host
HMAC key**; this is not derived from mail passwords or the source
database, and is never returned in a receipt. A production credential
vault and durable anti-rollback witness are still REQUIRED before real
installation. Every imported row has its own HMAC binding original
source manifest, original cross-ledger replay proof and disposition.
The meta row binds source scheduler/reliability physical bytes, receipt
counts and original manifest pin. A readback with any different key,
source state, row, identity or metadata is denied.

Creation is one-use and crash-conservative: mode-0700 directory,
one-winner atomic `mkdir`, `O_CREAT|O_EXCL|O_NOFOLLOW` original
mode-0600 DB, SQLite `synchronous=FULL`, WAL,
`BEGIN IMMEDIATE`, commit+checkpoint, fsync dir; corrupted or
SIGKILL-interrupted imports are NEVER auto-resumed, deleted, retried
or reinterpreted as permission to send. Readback revalidates the
WHOLE externally pinned original v9 backup, source scheduler and
ReliabilityStore replay fence, then separately validates every row,
SQLite integrity and meta HMAC.

## Mandatory independent evidence

**23 actual original source-backed nonroot OCI tests, zero skips:**
real V3 frozen v9 DATA+CODE creation/staging and readback, preserved
encrypted keys and stored file bytes, safe future job held, actual
original runtime and composer HMAC identities, historical
completed/failed/cancelled, paused/waiting approval, past-due jobs
quarantined, real original submitted and sent SMTP attempts,
original claim event, in-doubt sending, late Bcc unsubscribe,
missing original job history, duplicate composer key, tampered
original stage, forged derived state, forged integrity key or manifest,
double create, **two independent Linux process writers** racing for
the same one-use ledger, real kernel **SIGKILL before the SQLite
commit** leaving quarantined state, SQLite symlinks/WAL sidecars,
missing dev authorization/provider secret refusal, and\nactual readback after simulated original UTC due-date rollover.\nThe latter proves the held ledger remains verifiable when a once-future\noriginal mail becomes past due; it is still never scheduled to send.

**Nine independent fast source gates** enforce both original first-party
audit functions, exact SMTP runtime dedupe identity, all no-send
dispositions, true HMAC-only schema, SQLite FULL WAL/fdatasync,
mandatory source readback, networkless host and zero-skip CI.
OCI is the existing signed/reimported original image: UID65532,
read-only root, `network=none`, zero host ports/volumes and
separate disposable `/tmp`. The original v9 SMTP no-replay,
Core/Runner/WIT, stateful Compose, full rollback and migration
regression suites remain mandatory.

## Remaining required work before actual machine tests

This is a **safe versioned data migration rehearsal, NOT production
resumption of scheduled mail**. Unknown older scheduler schemas
still require dedicated reviewed adapters. For every held original
pending mail, a future REAL Core must implement signed owner review
and actual permissions, fresh current suppression checks,
durable pretransport WAL, original SMTP operation replay fencing,
idempotency generation, conservative handling of late/uncertain
delivery, and state parity with UI/MCP. Even then the operator's
actual provider outcome requires reconciliation. Runtime installer,
external Access JWKS, provider egress, live service health checks,
deploy manifest, rollback and separately witnessed anti-rollback
all remain necessary. Receipts explicitly set
`automatic_delivery_allowed=false`,
`full_v10_daemon_operational=false`,
`production_ready=false`, `live_cutover_authorized=false`.

No code here may stop or change an existing v9 service.

Additional source-parity acceptance uses the **genuine original nine-service
fixture**, not merely narrow original SQLite examples: it creates a fresh
V3 backup of all **eight** real source-backed application SQLite stores,
**three** classified original secret containers, original full code tree,
actual scheduled job/recipient suppression/SMTP history, then verifies
`audit_strict_original_db_secret_inventory_v10` before importing
`scheduler.db` + original `analytics.db` into the HMAC no-send ledger.
A separate real nine-service case attempts to import an originally
approved job whose Bcc recipient is NOW actively unsubscribed; the
adapter refuses creation and keeps the original fully copied data intact.
