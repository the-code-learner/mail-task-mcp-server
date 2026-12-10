# Original v10: REAL v9 HMAC no-send holds → first-party Core durable SMTP WAL

**OSS PREPRODUCTION DRAFT / CI ONLY. NO deployment, SMTP transport,
Portainer, real user v9, or cutover.** This is a functional integration,
not a new parallel scheduler or a second duplicate-prone mail sender.

## What changes over #375

Previously #375 built a source-backed, HMAC-sealed, **non-runnable** v10
record of every original v9 scheduled/paused/failed/completed/cancelled
mail job. Source-backed original v9 DATA+CODE, all original eight
SQLite files, three key containers, original emails, metadata,
file modes, symlinks, tracking and v9 rollback remained intact.

This new stage connects the VERIFIED no-send migration result to
the EXISTING first-party
`postmaster.core_v10_smtp_handoff_journal.DurableSMTPHandoffJournalV10`,
the same original FULL synchronous SQLite WAL used by real
`ScheduledEmailService.process_once` and the signed owner's exact
revocable JWT/CSRF approval workflow. This is the first actual transfer
of eligible frozen v9 ScheduledEmail jobs into the original v10 Core
SMTP durable database.

`scripts/v10_original_scheduled_mail_core_wal_adoption.py`
exposes `adopt_original_v9_mail_holds_into_core_wal` and
`verify_original_v9_mail_core_wal_adoption`. The two APIs:

1. Validate externally authenticated original V3 full v9 DATA+CODE
   manifest and **every original staged source SQLite row and secret**;
   recompute ALL HMAC rows in the #375 no-send ledger.
2. Rerun original source `audit_original_smtp_replay_fence_v10`
   against v9 scheduler × ReliabilityStore (sent/submitted/claimed,
   Bcc/To/Cc suppressions). Reject any new ambiguous send
   or missing source.
3. Build grants using **the existing first-party**
   `grant_from_source_pinned_original_job` directly from the
   original frozen v9 `jobs`, never caller/plugin-provided identities.
   Bind original job id + exact distinct runtime `scheduled-<id>`
   /composer dedupe + original approved payload sha + full v9
   manifest + replay evidence + exact v10 generation.
4. Insert ONLY genuinely `scheduled` safe original jobs using
   **`DurableSMTPHandoffJournalV10.prepare(...)`**. Every Core row
   remains `held`, with exactly ZERO SMTP attempts. Historical
   completed/failed/cancelled and paused/unapproved jobs stay in
   the authenticated no-send ledger and original lossless archive
   and **are never requeued**.
5. The host claims `stage/v10-mail-core-wal-adoption` by one
   atomic 0700 `mkdir` per migration. Creates private nested
   original Core `original-core-smtp/` durable journal;
   all original `synchronous=FULL`, WAL, `BEGIN IMMEDIATE`,
   event-chain no-replay checks are REUSED without reimplementation.
6. Only once ALL original Core operations are source-verified
   and still held, writes a private 0600 `complete.v1.json`
   with **exclusive O_EXCL|O_NOFOLLOW**, HMAC signed with a SECOND
   independently supplied 32-byte host key; file + parent fsync.
   The witness authenticates exact original manifest, generation,
   replay evidence, HMAC no-send manifest, actual first-party
   Core WAL event-chain SHA/count and number of imported jobs.
7. For readback, verify **EVERY source byte/manifest/ledger and
   cross-ledger suppression/SMTP proof**, then independently reopen
   Core WAL, run `audit_all`, and for each genuine original pending
   source call `assert_prepared_original`. Require exact held/event
   count, NO `in_doubt`, `accepted` or `operator_review`,
   original exact approved payload and generation. Compare all
   HMAC-sealed witness fields. A file marker alone is never proof.
8. Any crash, tamper, incomplete copy, missing manifest, old key,
   changed generation, foreign state or second writer quarantines
   the one-use operation. **No code deletes, repairs, recovers,
   resumes or retries it**. Future recovery requires a NEW
   owner-authorized and fully reviewed source migration, not
   an automatic worker.

## Signed Core owner integration, not just another SQLite fixture

The real OCI integration builds genuine original nine-service fixture
and exact full source-backed DATA+CODE v3 backup, first creates the #375
no-send ledger, then creates the v10 original Core SMTP WAL.

An additional end-to-end test brings up actual
`CoreASGIBridgeTests` and source-backed
`SourcePinnedOriginalScheduledMailInventoryV10` over the new
adopted original Core journal with a
`AuthenticatedOriginalMailOwnerConsentV10` authenticated against
**actual signed RS256 JWT**. The first-party
`CoreV10SignedBrowserASGI` serves original source-backed
`/owner/v10/mail` for the mapped source owner with inert preview
and no raw email in the initial response; forged JWT is denied.
The job remains `held`, the owner remains **not approved**, and
**NO SMTP or worker exists in this migration**.

## Mandatory independent evidence

**15 zero-skip actual original source-backed nonroot OCI tests**:
real source-backed nine services, retained original secrets and
Full V3 DATA+CODE archive, first-party Core durable WAL rows,
original runtime/composer dedupe binding, confidential HMAC-only
state, owner permission not auto-granted, second attempt rejection,
wrong original manifest/key/generation denial, corrupted no-send
source, changed original staged scheduler, bogus pretransport
attempt, HMAC forged/permissions-invalid receipt, extra foreign
state, changed original Core WAL row, **two independent Linux
processes racing for the same Core adoption** (one winner), **real
SIGKILL immediately after original Core WAL prepare COMMIT**
(quarantined incomplete admission), actual signed RS256 Core owner
browser and wrong JWT denial, missing explicit nonroot/dev options.

Nine fast source gates demand reuse of the exact first-party
Core DurableSMTPHandoffJournal, original source grants, zero
transport/automatic send, HMAC + fsync/reopen, real signed owner,
no provider/host binding, mandatory 15 zero-skip tests. The
OCI image is built from original source, signed/reimported and
executes UID65532 with `network=none`, readonly root, zero host
mounts and published ports and ephemeral /tmp. All previous
Rust/Wasmtime, Core, user consent, original SMTP no-replay,
stateful Compose, full original v9 DATA/CODE upgrade/fresh and
rollback regressions remain mandatory.

## What remains before user machine tests

No actual signed owner actively releases imported mail in this stage;
there is **no mail transport or automatic job scheduler**. A future
operator must integrate the Core's real owner approval/revocation
with a **current** suppression check and the original broker's
same-WAL pretransport one-use fence, plus real provider egress
guards, configured secrets, controlled signed/runtime deployment,
complete plugin permissions and safe migration from a stopped v9.
This component does not declare migration safe by itself.

Every receipt retains `explicit_owner_consent_granted=false`,
`automatic_delivery_allowed=false`,
`full_v10_daemon_operational=false`,
`production_ready=false`, `live_cutover_authorized=false`.
No current v9 installation is touched.
