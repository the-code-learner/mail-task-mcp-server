# Native OSS v10: original v9 global suppression history — verified host import

**DEVELOPMENT ONLY.** This does not turn on SMTP, a v9 daemon, WebGUI,
native plugin execution, remote Access or an installed v9/v10 upgrade.

## Actual legacy source, not a guessed contact list

Original v9 `ReliabilityStore` writes two **instance-global** SQLite
tables under the configured `EMAIL_ANALYTICS_DB_PATH` (normally
`/data/email_analytics.db`):

- `recipient_suppressions`: latest active/inactive state, reason, source,
  related delivery reference and creation/update timestamps.
- `suppression_events`: historic, individually numbered `suppress` and
  `unsuppress` events, with original reason, source and timestamps.

This source was not originally scoped by sender, actor or project. The
new host importer therefore REFUSES to infer scope automatically or
publish recipients to MCP. A nonroot original Core operator must
explicitly choose one verified original sender account, one caller
identity and its project, with exact current suppression CAS generation.
Another sending account requires a separate explicit host operation.
Those records must remain conservative across old unsuppress events.

The original v9 tracking and contacts tables are NOT consent. The
`contacts_v984` ignored contacts, provider opt-outs, third-party
subscription sources and unmapped accounts are **not** fully reconciled
by this phase. This fact remains visible in redacted receipts. A
complete outbound/consent authorization is neither inferred nor
granted, even for an empty original table.

## Original-store read-only and provenance

The native Core's existing v9→v10 origin gate requires a separate,
complete, offline, pinned original-v9 DATA+CODE snapshot, v9 rollback
rehearsal, verified copy-only candidate stage and original private
configuration. On top of that gate the importer:

- Uses the verified immutable/query-only SQLite reader, NEVER
  constructs the old `ReliabilityStore`, `MailBridge` or tracker.
- Independently SHA-256 fingerprints the exact **admitted staged**
  analytics SQLite inode; SQLite's consistent offline backup may
  repack physical database pages, so the digest is of the pinned
  **staged copy**, not necessarily byte-identical to the original live
  v9 SQLite file. The untouched original source is verified separately,
  and original-v9 suppression row counts are compared across both
  copies in the integration regression.
- Requires BOTH complete original source table schemas and refuses
  malformed recipient, unknown action, unexpected reason or truncated
  event inventory. An older v9 without these tables is UNKNOWN,
  not a fabricated empty opt-out history.
- Includes every original `suppress` event (even for an address
  later marked inactive) and every currently active suppression row.
  Old `unsuppress` event counts are preserved from the original
  full backup but NEVER become an automatic v10 re-subscription.
- Produces deterministic, separate SHA-256 evidence references tied
  to each original source row, its complete original fields and
  analytics file digest; plaintext email, reason and source remain
  in the original v9 snapshot and sealed native Core proof.
- Refuses sources needing more than 2,000 proofs in one operation
  instead of partially advancing the register or silently dropping
  events. A separate verified paginated import is required for
  very large historical datasets.

Each permitted import adds the full proposed event set **atomically**
to a private Fernet/HMAC-bound append-only v2 suppression document
under `BEGIN IMMEDIATE`, with exact caller/project/account and
monotonic generation CAS. Existing human/manual evidence is preserved,
even when the same address appears in original v9 history. Exact
retries do not create new revisions; any genuinely new proof changes
the revision and invalidates earlier human review receipts.
No old v9 file, key, WAL or scheduled job is written or re-executed.

## One-shot commands

Use the same already verified local Core process invocation and ALL
mandatory `--upgrade`, stage, original-v9 snapshot, environment,
manifest SHA-256, rollback, nonroot UID, actor, project and private
new Core Broker arguments.

**Audit counts only, without modifying original-v9 data or importing
recipient records:**

```text
--operator-mail-metadata
--host-audit-legacy-suppressions
--legacy-suppressions-account-id migration-mail-account
```

**Import the exact audited global source conservatively into the
original operator-selected sender scope:**

```text
--operator-mail-metadata
--host-import-legacy-suppressions
--operator-confirmed
--legacy-suppressions-account-id migration-mail-account
--expected-suppression-generation 0
```

These modes are disjoint from `--stdio`, mail recipient policy
import, manual opt-out JSON import and IMAP network opt-in. The
example sender name is synthetic test data. Recipient, evidence,
bounce/unsuppress metadata and original URLs never appear in tool
descriptions, CLI success/failure messages or ordinary logs.

The host receipt contains only global source counts, SHA-256,
expected account, new evidence counts and generation. It explicitly
states that original global suppression scope is ambiguous and that
`historical_ignored_contacts_not_yet_reconciled=true`. No bypass
of `approved_to_send=false`, `smtp_send_possible=false`,
`authoritative_optout_ingestion_complete=false`,
`suppression_policy_verified=false`, or
`live_cutover_authorized=false` is possible.

## No-loss proof / remaining blockers

The test suite generates a real v9 `ReliabilityStore` suppression
and later unsuppression against disposable ORIGINAL encrypted v9
account/tracking/scheduler stores, signs a new complete source backup,
performs copy-only v9→v10 stage and v9 rollback rehearsal, then
imports via actual host subprocess with no real network. It verifies
that an inactive original recipient with a previous opt-out remains
locally blocked, original DB SHA and source snapshot are unchanged,
private v10 backup independently restores every manual + historic
encrypted proof, and malformed or missing legacy source fails closed.
The nonroot OCI suite must still pass with no published image.

Before production v10 release, add audited pagination for >2,000
historical proofs, all original sender/project scope reconciliation,
ignored Contacts and imported opt-out source mapping, external provider
unsubscribe/complaint evidence and a separately authenticated
production permission/SMTP policy. Kernel plugin #136 and remote
Access identity are also outstanding. None of these can be silently
declared complete in this phase.
