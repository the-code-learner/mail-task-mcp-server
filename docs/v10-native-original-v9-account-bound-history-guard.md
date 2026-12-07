# Native OSS v10 — original v9 global suppression history as sender-specific deny guard

**Staged development only. No SMTP, production cutover, plugin execution or
remote identity is enabled.** This implementation builds on the complete
original-v9 history archive in PR #268 and the lossless local v10 evidence
registry in #265.

## What changes — and what never changes

The old v9 `ReliabilityStore` used an **instance-global** SQLite store.
It recorded current active/inactive suppression status and independent
historical `suppress`/`unsuppress` events. Large original sources are
preserved in a separate authenticated 250-row-per-page Fernet archive
with manifest HMAC and full original v9 data+code backup and rollback.

**A complete historical archive by itself is not a mapped account
suppression policy.** It is not safe to silently claim that the original
instance-global source belonged to an arbitrary project or sender.

This phase introduces an explicit nonroot local-operator mapping from ONE
fully SHA-pinned archived source to ONE existing original sender account,
within the exact trusted original Core actor/project group. Mapping
requires the original archived source SHA-256, full HMAC and page
integrity, explicit confirmation and compare-and-swap revision.
It never infers recipients or sender ownership from Sent mail,
ContactBook labels or `ignored` candidate preferences.

The **mapping does not copy or truncate 2,000-proof local opt-outs**.
Instead, every original current active suppression row and every
historical `suppress` event (including those later marked inactive)
is re-verified from ALL original encrypted pages and projected into
an in-process *deny overlay*. Old `unsuppress` events never become
consent or automatic recipient removal. A recipient may be excluded
both by original history and a separate explicit local proof.

The active native `postmaster_mail_suppression_check` now evaluates
To, Cc **and Bcc** against the **union** of:
1. original Fernet/HMAC protected local v10 append-only opt-outs;
2. every independently authenticated original-v9 archived source
   recorded for the caller/project and mapped to the sender.

The live evaluation uses one SQLite transaction with the frozen
original draft/revision and human-review receipt. It always reports
only blocked counts, source counts and mapped/unmapped status;
it never returns the old recipient/email/evidence contents.

## Fail closed and monotonic review fencing

Mappings are in a distinct new append-only table
`v10_core_original_suppression_bindings`: one immutable record per
original actor, project, sender account and original archive SHA.
Every row binds the source manifest HMAC and archived generation to
the sender with its own HMAC domain. A monotonically increasing
sender-specific generation is required; identical replays with the
current CAS are idempotent and do not rewrite old ciphertext.

If any sealed original source exists for the actor/project but is not
mapped to this sender, **`historical_archive_mapped_to_sender=false`
and `local_suppression_clear=false`**, even when no old source
recipient matches the draft. The Core checks all old source manifests
and pages before computing any local clearance. If a separately audited
future transition admits an additional original source, the previous
sender mapping becomes incomplete until the new SHA is explicitly
bound. **The current Core does not allow such in-place source changes**:
its original SMTP quarantine is pinned to the FULL v9 backup manifest.
A new historical v9 backup with a different source manifest is refused
before any new source or mapping is written, pending a separately
engineered safe original-state transition and rollback protocol.
Old mappings and old global historical snapshots remain intact.

A mapping, an additional source archive, a new local manual proof, or
an amended original sender mapping changes the private composite
suppression review HMAC. Previously prepared immutable no-send human
review receipts become stale, even if the draft body/recipients and
the local <=2,000 evidence database did not change. There is NO
approval, reactivation or SMTP action.

## Original host command

First audit and archive the complete original-v9 source by running
the original verified Core host command described in
`docs/v10-native-large-v9-suppression-pages-archive.md`:

```text
--operator-mail-metadata
--host-archive-legacy-suppression-pages
--operator-confirmed
--expected-history-generation 0
```

Then use the **source SHA-256 returned by that command**, the **exact
existing original sender ID** and its current binding revision:

```text
--operator-mail-metadata
--host-bind-legacy-suppression-source
--operator-confirmed
--legacy-suppressions-account-id migration-mail-account
--legacy-history-source-sha256 <64-character SHA from verified local archive>
--expected-history-binding-generation 0
```

As with every original Core CLI, ALL existing original data+code
snapshot pins, staged v9 source, original private environment,
independently verified rollback, new private Core directory,
nonroot UID, actor and project are still mandatory. The sender
name shown here is a **synthetic test fixture**, not a production
address or account. Run independently for every original sender and
additional archived source that should be covered. Do not copy
source blobs or original passwords into command-line parameters.

Mode is mutually exclusive with `--stdio`, mail IMAP and the other
native host policy/opt-out/contact import modes; no MCP mutator is
added. The receipt contains only source digest, sender account
identifier, revision and historical counts, never recipients or
old message tracking URLs.

## Backup, old-v10 compatibility and remaining safety gaps

The old v10 Fernet/HMAC archive, old local opt-outs, historical draft
ciphertext and previously created review receipts are not rewritten.
The new independent native Core backup verifier authenticates EVERY
mapping's owner/project/account, exact source SHA, source-generation
and manifest HMAC, append-only generation sequence, and all
underlying encrypted original pages. It supports backups created
*before* any bindings existed, and refuses missing source, wrong
account HMAC, missing original private key, reordered/missing pages
or incomplete backup.

This is still not an *authoritative opt-out ingestion complete* signal:
third-party mailing providers, unsubscribes not yet included in
original `ReliabilityStore`, complaints/bounces from external
sources and cross-project/sender coverage remain open. No old v9
`ignored` ContactBook preference is silently promoted to opt-out.

`authoritative_optout_ingestion_complete=false`,
`suppression_policy_verified=false`, `approved_to_send=false`,
`smtp_send_possible=false`, `mail_send_enabled=false` and
`live_cutover_authorized=false` remain hard false, independently
of whether `local_suppression_clear` is true in a bounded review.

No production Portainer YAML, v9 installed volumes, keys, SMTP
credentials, scheduler jobs, release tags or updater settings are
modified. This PR is DRAFT and must pass both exact-head GitHub
Actions: complete original-v9 real-source regressions and native
no-network nonroot OCI boot+MCP+private backup/restore.
