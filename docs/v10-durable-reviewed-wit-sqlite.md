# Postmaster MCP v10 OSS — Host-key authenticated SQLite signed WIT contract reviews

**Isolated opt-in development change, stacked on draft PR #187.** No production MCP, WebGUI, mail, Portainer, release, migration or merge.

## Problem and precise security boundary

The prototype `CoreReviewedSignedWitPolicy` in PR #185 keeps host-approved signing contracts only in memory. Different Core processes cannot rely on its local `_approved` table to agree on a revocation. A plugin installation may be disabled in one process while another still holds a stale reviewed-policy witness. This change adds `CoreSqliteReviewedWitPolicy`, a **subclass** of that policy accepted by the existing signed installer, WIT catalog, permission-review model and progressive MCP tool catalog. No guest IPC methods are added.

It is deliberately **not a user permission broker**. Publisher trust and WIT contract review determine what a package is *eligible to request*; actor identity, session, installation, selected grant and external HTTPS destination are still checked separately for every Core service callback.

## Shared state and hardening

- A trusted **external 32-byte HMAC-SHA256 host key** (never stored in SQLite) authenticates every approved/revoked review row and the chained audit log. Opening the store with a wrong key fails even when the database has zero reviewed contracts.
- The SQLite database must reside in an already existing **owner-only, nonsymlink 0700 directory**; it is created as a **0600, regular, single-linked owner-owned file**. Identity (device/inode) is checked before each connection, denying path swaps. No shell, HTTP, guest WASI or Core credential access.
- `BEGIN IMMEDIATE` serializes writers **across actual Core processes**. SQLite's synchronous FULL mode and bounded busy timeout are used for revocation/approval transactions. Reviews are keyed by exact `(tenant,plugin,publisher,publisher_key,WIT_manifest_SHA256)` and contain a random 128-bit `review_id`, revision, active/tombstone state and audited principal.
- A keyed audit chain binds sequence, event, exact scope and original witness; the owner-only key guard binds the current audit head and count. Starting Core detects missing/mutated guard, altered audit row, missing audit tail, changed review status or changed revision. If the audit table hits its finite bound, new changes fail closed until explicit offline maintenance (no automatic deletion).
- Every `assert_current_by_host` rechecks the **original in-process trusted service implementation identities**, current Ed25519 publisher trust AND the latest shared SQLite HMAC review row in a serialized transaction. Revocation from another process immediately invalidates subsequent callbacks and final signed WIT proposals.
- A later `review_by_host` on a tombstoned scope generates a **new immutable review ID**, preserving audit history. Old Core objects and previously described MCP tools cannot be revived by reapproving the same publisher and manifest.

## Fail-closed restart / multiple Core workers

**Persistence does not mean automatic reactivation.** On restart, the Core loads and verifies database integrity but intentionally does *not* import any previously approved contract into its local `_approved` map, activate any installation or restore a user permission. A trusted host administrator must explicitly call `resume_by_host` with the exact current `VerifiedSignedWasm` package and confirmation flags.

The restarted process must have the same externally supplied **trusted host release fingerprints** for every registered Core service implementation. Each is a 64-hex SHA256 release attestation selected by the operator, *not* derived from plugin WIT or trusted because of a package signature. Resumption checks those fingerprints, each registered numeric service schema, current local publisher trust and the shared live review row. It then constructs a NEW process-local witness for the same original review ID, bound to locally registered service *object identities*. If either the code release fingerprint or implementation object changes, the policy denies it.

This permits multiple Core workers with separately verified local signing roots/service handlers to share ONE revocation ledger, without trusting a guest-provided service fingerprint. A crashed process cannot auto-restore user grants, leases or running WASM.

The Core is expected to share one configured host secret and review DB. The key must be provisioned by a separate privileged host/KMS integration; neither package data nor LLM/MCP calls choose the key.

## Acceptance

`tests/test_v10_core_sqlite_reviewed_wit.py` verifies actual SQLite file permissions and wrong-key refusal, fresh signed four-slot host policy approval, explicit restarted process re-attestation, cross-object revocation and unique-ID reapproval, simultaneous reviews serialized so only one succeeds, and a **separate POSIX forked Core process** committing revocation that causes the parent to refuse its cached review. Other tests tamper a review row and delete an audit tail, change a host release code fingerprint, replace the database inode, spoof a plugin admin and prove that viewing/approving a signed WIT contract neither grants contact permissions nor activates an installation. Earlier signed WIT, progressive MCP and permission review CI suites continue to run.

## Explicit non-production limitations

- **No external anti-rollback witness.** A hostile host with write access to BOTH the database and full historical authenticated snapshot can roll back the entire DB to an older valid state. A monotonic external KMS/witness would be needed. Guard/audit row MACs detect partial tampering, **not full snapshot rollback**.
- **Publisher trust management is still process-local** in this development architecture. Every Core worker must independently verify current publisher trust; host-wide revocation of a publisher key requires coordinating the shared review tombstone and publisher trust update. The database policy cannot magically receive a revocation made only to another process's in-memory publisher keyring.
- Trusted host service release fingerprints are **operator-attested metadata**, not binary measurements or remote attestations. A malicious administrator could lie; this is not a trusted execution environment.
- There is no authenticated production HTTP admin UI, audit export endpoint, recovery/repair tool, multi-region storage, or rollback recovery automation. This is safe-as-fail-closed development infrastructure, not an assurance of production compliance.
- SQLite policy rows contain only signing scope/review identifiers and service build fingerprints, never raw email, contacts, provider tokens, OAuth credentials or user-selected resource IDs.

All PRs remain draft, stacked and separate from Postmaster MCP v9 production.
