# Native OSS v10: local host-only opt-out file import

DEVELOPMENT, NOT A LIVE RELEASE. No SMTP, no remote privilege, no guest
plugin capability or original-v9 source writes. Stacked on integration #263.

The existing encrypted append-only Core local opt-out registry can now be
populated by a trusted local nonroot operator with a one-shot CLI. Unlike
read-only MCP opt-out checks, only the separately launched original owner
process can modify the register. Operator inputs MUST be outside original
v9 snapshots/rollback, candidate stage and Core private state.

## Private evidence source

Create an owner-only directory (0700) containing ONE owner-only, single-link,
non-symlinked 0600 UTF-8 JSON file, at most 16KiB. Exact schema:

```json
{
  "account_id": "migration-mail-account",
  "blocked_emails": ["example@example.org"],
  "source_kind": "explicit_opt_out",
  "evidence_ref": "independent-original-proof-2026-1207"
}
```

This example account is an isolated fixture ID, not a production sender.
Another supported source_kind is manual_do_not_contact. The reference
identifies separately reviewed original evidence and is NEVER returned by
MCP. Extra/duplicate JSON keys, empty or oversized lists, invalid headers,
unsafe account IDs and ambiguous source are denied before Core Broker boot.

The exact native local process launch already used for a verified fresh
or prior-v9 upgrade needs these EXTRA flags, in place of --stdio or any
other mutually exclusive local mode:

```text
--operator-mail-metadata
--host-import-local-optouts
--operator-confirmed
--private-optouts-file /secure/operator-only/original-optouts.json
--expected-suppression-generation 0
```

Do not substitute a generic plugin identity or an agent-selected project.
All original-state path/UID/PIN arguments remain mandatory, including the
separate verified rollback manifest for upgrades. No addresses or evidence
references ever appear in process arguments, CLI success/failure messages,
MCP descriptions, URLs, network requests or persisted plaintext.

The Core adds only NEW encrypted HMAC-authenticated evidence to its
independent per-owner/project/account register under a SQLite
BEGIN IMMEDIATE CAS. An identical evidence retry remains idempotent.
A different proof for an already blocked address is now preserved as a
distinct encrypted, separately verifiable provenance record. The receipt
reports both added_block_count (newly excluded addresses) and
added_evidence_count (new independent proofs). Even a new proof for an
already excluded address advances the monotonic generation, invalidating
stale review receipts. A stale generation never overwrites, deletes or
rolls back existing blocks. Older format-v1 ciphertext remains original
until a new host append atomically promotes that row to format v2.

Previously created draft review receipts are not rewritten; their exact
suppression revision becomes stale. No host/MCP send approval, SMTP
transport, external unsubscribe reconciliation, cross-sender suppression
completeness or production plugin/kernel admission is implied. Successful
CLI output contains only counts and monotonically current generation,
with approved_to_send=false and smtp_send_possible=false.

Test proof includes actual original-v9 encrypted account migration,
untrusted JSON/mode/symlink/old-state source refusal, hidden Bcc block,
old review invalidation, no plaintext in Core DB, stale revision, original
data snapshot preservation and v10 private-key independent copy restore.
