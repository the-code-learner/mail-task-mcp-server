# Native OSS v10: large original-v9 suppression history in sealed pages

**DRAFT archive only. This is NOT a per-recipient suppression import, SMTP
approval, installation or v9 cutover.** Stacked after original-v9 contact
preference preservation PR #267 and historical suppressions PR #266.

## Why this archive exists

The original v9 `ReliabilityStore` used an **instance-global** SQLite
`EMAIL_ANALYTICS_DB_PATH` with `recipient_suppressions` and
`suppression_events`. Some old installations may hold several thousand
or tens of thousands of original suppression and later unsuppress
events. The first native v10 active local opt-out registry deliberately
limits its encrypted per-sender document to 2,000 individually
authenticated pieces of evidence.

**It would be unsafe to solve that size limit by importing only the
first 2,000**, silently dropping the rest or returning a false claim of
"fully migrated" recipients. The previous all-or-nothing original-v9
per-sender import still DENIES oversized histories until a separately
audited full recipient-projection protocol exists.

This stage adds a separate complete, immutable, append-only ORIGINAL
source **ARCHIVE ONLY**, without altering active recipient policy.
It preserves the original old `unsuppress` events themselves, not just
a count, and never interprets them as a new v10 permission to send.

## Exact source and private journal

The existing signed v9 original DATA+CODE backup, copy-only v10 stage,
separately rehearsed v9 rollback and original environment path/UID
verification are still required. The source remains an instance-global
staged ORIGINAL SQLite file, read with `immutable=1` and
`query_only=ON`. The old mail runtime and ReliabilityStore are NOT
instantiated by the native archive reader. The exact staged analytics
file gets its own SHA-256 identity. Its physical bytes can differ from
the pre-backup original DB owing to SQLite snapshot page layout.

The operator-authorized reader inventories **ALL** original current
suppression rows and their active/inactive states, and ALL historical
suppression and unsuppression events. It refuses missing original
tables, invalid recipients/reasons/actions/fields, unexpected source
mutations, or more than 50,000 rows requiring a separately engineered
archive. Nothing is silently truncated.

In a **single SQLite `BEGIN IMMEDIATE` transaction**, the separate
native Core stores all validated rows in encrypted, 250-row source
pages with:
- Exact original v9 current-state/event fields and original ordering,
  including all historic suppress and unsuppress actions.
- Separate Fernet ciphertext and keyed HMAC per page binding original
  actor, project, source SHA, page index and snapshot generation.
- One immutable HMAC-bound source manifest recording exact page
  count, total original rows, active state count, suppression count,
  unsuppression count and ALL ordered per-page proof commitments.
- Strict CAS on original actor/project archive generation; no
  partial source import after process failure, stale retries or
  missing middle pages. Repeating the exact source SHA is idempotent.
  A genuinely different verified source creates a new immutable
  history record, not a destructive update.

The original v9 source DB/code, its encrypted mail credentials and
unexecuted jobs are never mutated. Original Core key and all page
HMACs are required for new Core boot AND independently authenticated
offline v10 private backup/restore. Missing original key cannot be
silently replaced if only historical pages survived.

## Two host-only modes

Pass all existing pinned-v9 upgrade + verified rollback + private
Core identity/UID arguments to the original native Core process.

**Read-only, counts-only audit**:

```text
--operator-mail-metadata
--host-audit-legacy-suppression-pages
```

**Immutable full historical archive only**:

```text
--operator-mail-metadata
--host-archive-legacy-suppression-pages
--operator-confirmed
--expected-history-generation 0
```

Neither mode is an MCP or WIT tool and neither can be combined with
stdio, IMAP, recipient-policy or opt-out source mutation modes.
No addresses, source action values, hidden Bcc lists, notes or
raw evidence are included in output; only counts, staged source SHA,
page count, generation and explicit safety limitation flags.

## Never confuse archival with active recipient suppression

The *active* local opt-out store
`v10_core_local_optouts` and its revision-fenced To/Cc/Bcc preflight
are intentionally **not changed** by this archive. The archived source
is not automatically account/project-specific; original v9 data
were instance-global, and an operator must separately reconcile
recipient scope and project grants.

Even if an archive contains tens of thousands of original opt-outs,
no user/agent/plugin may treat the archival result as permission to
send. The archive report always identifies itself as
`archive_does_not_activate_recipient_suppression=true` and returns
`authoritative_optout_ingestion_complete=false`,
`suppression_policy_verified=false`, `approved_to_send=false`,
`smtp_send_possible=false`, `live_cutover_authorized=false`.

The *next* phase is a separately fenced, policy-checked projection
of ALL these authenticated pages to active sender-specific
suppression policy, with any partial projection failing closed,
plus reconciliation of provider unsubscribes and the real WIT plugin
kernel #136. No production SMTP until those boundaries exist.

## Test evidence

Original v9 `ReliabilityStore` creates the source in disposable CI
data; thousands of original-shape suppress events are appended,
a fully pinned independent original v9 snapshot and v9 rollback
are made, and native Core then archives **2,255** original rows
across **10** encrypted pages via real host subprocess. Tests require
that the earlier <=2,000 active importer still fails safely, full
archive stores every original row, old v9 file hashes stay unchanged,
a separate restored v10 Core decrypts every page, missing original
key/missing middle page blocks both startup and backup, operator/IMAP
wrong modes never create a Core Broker, and SMTP stays disabled.
This native Docker test image is never pushed or released.
