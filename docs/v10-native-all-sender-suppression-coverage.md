# Native OSS v10: original global suppression coverage across ALL mail accounts

**Operator-only audit. Development DRAFT. No SMTP, no approval, no
provider-wide opt-out completion, no production upgrade.**

## Why a single-account source mapping is not enough

The installed original v9 `MailAccountStore` may retain several enabled
and disabled mail identities. The original `ReliabilityStore` records
`recipient_suppressions` and `suppression_events` in an
**instance-global** SQLite store. PR #269 permits a host operator to
bind the complete cryptographically authenticated historical source to
ONE real sender account, without truncating to 2,000 proofs.

But mapping that source for sender A must NOT be reported as proof that
sender B was covered; similarly an archived-only global source must
not be mistaken for an opt-out ingestion-complete state.

This PR adds an **entire original-account inventory and all-sources
coverage audit**, as a read-only local Core operator command. It
performs its work within the existing exact detached, staged,
SHA-pinned v9 full DATA+CODE backup and independent rollback. Nothing
opens SMTP, touches the original live v9 data, creates a new WIT
service, activates plugins or adds a remote endpoint.

## Usage (host process ONLY)

Use ALL existing original Core startup arguments: `--upgrade`,
`--stage`, `--candidate-env`, `--broker-db`, `--runtime-uid`,
`--principal`, `--tenant`, exact old v9 backup and its pinned
manifest, independent rollback, and original private environment.
Add:

```text
--operator-mail-metadata
--host-audit-all-sender-suppression-coverage
```

This is a non-mutating host command: do NOT supply
`--operator-confirmed`, `--stdio`, `--operator-imap-exact-host`,
`--legacy-suppressions-account-id`, private opt-out or policy
files or expected CAS revisions.

It emits ONLY counts, booleans and the SHA-256 of the *staged*
original global source, never account IDs, email addresses, source
row values, original recipient/track-link/message tokens or
credentials. The host may separately list the exact existing
account IDs via the already operator-authorized original
`mail_accounts_list`, then decide explicitly which source to
bind for each existing sender. There is deliberately no "bind all"
shortcut or bulk consent.

## Exhaustiveness and failure boundaries

The auditor:

- Reads the entire verified original `mail_accounts` table with
  **no implicit pagination**. Checks identity format, casefold
  collisions, enabled flags, address shape and exact row count.
  Refuses more than 10,000 accounts rather than pretending that a
  truncated list is complete; retained disabled records are
  separately counted and never deleted.
- Performs a FULL revalidation of the original instance-global
  analytics suppression schema and every original current
  suppression/event record (up to the separately audited 50,000
  source-row bound). An absent, unsupported, or oversized original
  source is explicitly **not verified** and never considered
  covered. Exact staged SQLite SHA is compared to the archived
  source identity. The physical SQLite snapshot can legitimately
  differ from the live old pre-backup DB page hash.
- In one read-only Core SQLite transaction verifies ALL original
  encrypted historical source pages and each manifest HMAC exactly
  once, including chronological `suppress` AND `unsuppress`
  history. It verifies all source→sender bindings, independent
  HMACs, actor/project/account scope and gapless append-only
  generations. A source archived under another original project
  is NOT counted as belonging to this project.
- Computes coverage of **every enabled original sender** against
  **every authenticated source** for this original actor/project.
  It flags missing complete mappings, partially mapped accounts,
  disabled account mappings, impossible/orphaned sender bindings,
  and local opt-out registry entries whose original accounts
  no longer exist. Validates every local independent opt-out
  registry HMAC as part of the read-only scan.
- Never returns the boolean
  `all_enabled_sender_history_mapped=true` unless the original
  v9 account index is present, complete, nonempty, free of
  ambiguous enabled sender addresses, every original source is
  structurally verified and exactly SHA-matched, every enabled
  sender has every independent source HMAC-binding, and there
  are no orphaned archived bindings or local opt-out entries.

This report is a *narrow historical-account-mapping status*.
Even when all original registered sender IDs are mapped,
`external_provider_optouts_reconciled=false`,
`authoritative_optout_ingestion_complete=false`,
`suppression_policy_verified=false`,
`all_sending_accounts_imported=false`,
`recipient_authorization_complete=false`,
`approved_to_send=false`, `smtp_send_possible=false`
and `live_cutover_authorized=false`. Missing external source
evidence, unverified provider complaints, newsletter opt-outs,
real SMTP consent, plugin grants and rollout remain blockers.
In particular, contact `ignored` state alone is NOT
a proven opt-out.

Any original v9 backup with a different old scheduled-mail
manifest is still refused by the existing immutable original
SMTP quarantine and needs a separately reviewed transition.
This audit introduces NO unsafe backup re-pinning shortcut.

## Acceptance tests

Genuine old v9 encrypted `MailAccountStore` and
`ReliabilityStore` are constructed in isolated disposable
directories. A pinned original-v9 DATA+CODE backup and separate
rollback include 2,255 historical suppression/event rows.
Tests validate no-source and archive-only states never count
as complete; one source binding covers precisely one enabled
account; with two enabled accounts and one preserved disabled
account, the first mapping leaves one incomplete sender, and
two independently operator-confirmed bindings are needed.
Private local manual opt-outs coexist and survive a distinct
native Core backup/restore. Foreign actor/project audit cannot
reuse the original mapping. Wrong operator, IMAP and mutating
flags are denied before Core Broker creation. Original v9
account encryption key bytes and full v9 rollback are
independently verified unchanged. No real network/SMTP
transaction or v9 update is made.

These tests run under both the normal original-v9
fresh/upgrade lossless CI and the native OCI nonroot UID10001
no-network MCP SDK boot workflow.
