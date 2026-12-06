# Postmaster MCP v10 OSS — External monotonic witness contract for signed WIT reviews

**Isolated opt-in development-only security feature stacked on PR #192.** This does not activate a production KMS, install a guest, expose host secrets to plugins, merge releases, or alter the deployed v9 WebGUI/MCP/mail/Portainer.

## Why HMAC SQLite by itself is insufficient

The shared Core WIT review store already HMAC-authenticates every row, audit event and guard head. The signing-key tombstone added in PR #192 is also cross-linked to the audit chain. This reliably detects **partial corruption or deletion**. It cannot detect an attacker restoring **a complete authentic snapshot of every database table** from before a key was revoked: the old HMACs and audit-chain head still validate.

This PR adds an optional subclass, `CoreExternallyWitnessedWitPolicy`, that refuses that rollback by checking the database's authenticated `(audit_sequence, audit_chain_head)` against a **monotonic trusted authority outside the database's failure domain** on every review/installer/callback/finalization path that uses the original policy.

## Actual interface and trust requirements

`CoreExternalMonotonicWitWitness` is an abstract Core-only integration contract with two methods:

- `read_by_host() -> WitAuditWitnessState(sequence, chain_head)`
- `compare_and_set_by_host(expected, next_state) -> bool`

A real provider MUST be authenticated by the Core host, independently durable, strongly consistent, shared by **all Core workers using the same reviewed-policy SQLite DB**, and **never permit a successful state to be decremented or rewritten**. The CAS must compare both sequence and authenticated head, only advance the sequence by one, and return true *only after* durable completion. Any ambiguous timeout, outage, invalid response or competing transition must fail closed.

There is deliberately **no fake on-disk/KMS backend in production source**. A local second file, local SQLite database or process memory is insufficient to provide the required independent security boundary; a proper provider might be a separately authenticated KMS/HSM-backed remote monotonic service or a host-owned security service with independent replication and anti-rollback controls.

The test suite supplies a **test-only in-memory independent CAS double**, clearly not suitable for live deployment.

## Core transaction and crash semantics

The new policy subclasses the existing `CoreSqliteReviewedWitPolicy`, so it is accepted by the signed WIT installer, the Core WIT callback catalog, the per-resource permission reviewer, the real two-phase admin flow, the optional WSGI browser console and the progressive MCP tool catalog. No WASM import, HTTP method or user grant is added.

For each new signed WIT contract review, revocation or publisher key-block audit:

1. Core begins the original authenticated SQLite `BEGIN IMMEDIATE` transaction and verifies its HMAC chain and **the current external witness**. If the local sequence/head is older or different, deny immediately.
2. While SQLite still holds its write lock, Core writes the new reviewed policy row or tombstone and advances the HMAC audit chain to sequence `N+1`. The external witness `compare_and_set_by_host((N, H_N), (N+1, H_N+1))` runs **BEFORE the SQLite COMMIT**.
3. If the external authority refuses or becomes unavailable, the Core rolls back SQLite, denies the review/retirement and does not issue any new plugin or user permissions.
4. Only if the external witness returns a durable success and a confirming read matches the exact new state can the SQLite COMMIT proceed. All workers trying to read the original SQLite review via the normal `BEGIN IMMEDIATE` gate see a coherent committed state.
5. If the process crashes **after** external CAS but **before** SQLite COMMIT, the witness is ahead of the DB. The next Core process detects the mismatch and **refuses all signed WIT actions**. It does NOT silently reset the external witness, replay/guess a committed audit event or revive an old approval. Recovery requires a separately authenticated and documented disaster-recovery procedure.

This order favors permission safety over availability. No automatic witness resynchronization is permitted.

Even with an externally witnessed contract, the signed publisher and the original actor/session/scoped-grant/network permission must still pass their own independent Core checks. Witness validity never implies permission to read contact data, send email, execute arbitrary HTTP requests or install a WASM plugin.

## Acceptance tests

`tests/test_v10_core_external_wit_witness.py`:

- Creates a real HMAC-authenticated private SQLite signed review store, with an independent test-only monotonic authority.
- Approves, retires and re-approves genuine Ed25519-signed WIT manifests; confirms each authenticated audit event advances the independent witness exactly once.
- Uses the SQLite backup API to save an old, **fully valid authenticated database snapshot**, then restores it **into the existing database inode** after an approval. Original SQLite HMAC rows and chain head still validate, but the externally witnessed Core **rejects the rollback**.
- Repeats the same old-snapshot restoration after permanently blocking a publisher signing key. An attacker cannot resurrect the key by restoring an earlier valid review while the independent witness retains the later audit head.
- Simulates external authority outage, CAS conflict and invalid response; all access fails closed and SQLite never commits an unconfirmed review.
- Simulates a crash between successful external CAS and SQLite COMMIT. The external witness stays ahead; subsequent reads and restarts deny until explicit manual recovery.
- Verifies a separate restarted Core can explicitly re-attest a current, matching review without restoring runtime grants or installed plugins, and that forged/non-monotonic witness state is rejected.

The new CI also reruns the original shared publisher-key tombstone, admin WSGI UI, two-phase session and basic HMAC SQLite review regression suites.

## Remaining production dependencies

- **An actual remote monotonic witness backend is NOT implemented here.** This is the secure Core adapter, transaction boundary and external-provider contract. A provider-specific implementation will require its own threat model, authenticated protocol, key provisioning, timeout/retry behavior, disaster recovery and integration tests.
- A malicious administrator able to roll back both the Core DB and the separate remote witness can still violate this guarantee. The witness must be deployed in an independently protected failure domain.
- External CAS success followed by local disk failure deliberately causes a fail-closed operational outage until reviewed recovery; this must be handled by the operator's backup/reconciliation procedure, not automatic replay.
- Admin identity is host-controlled, not a SaaS user-role model. The actual optional WSGI console remains unmounted in production until real authenticated middleware/TLS/security review.
- Signed WIT can only call exact reviewed Core bounded scalar services, not arbitrary guest SQL, network or filesystem APIs.

All PRs remain draft and isolated from the deployed Postmaster MCP.
