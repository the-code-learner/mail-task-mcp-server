# Postmaster MCP v10 OSS — Core AES-GCM master-key epochs and atomic rewrap

**Stacked v10 development draft after PR #177.** Not connected to the active Core/mail/MCP/WebGUI or Portainer environment. Host key provisioning and delivery are out of scope.

## Purpose

The earlier AES-256-GCM sealed SQLite Core Bearer store required an externally provided master key, but had no way to replace that key without rewriting the store manually. A multi-process Core must not silently write with a stale master after another Core rotates the database.

This change adds an encrypted **master-key epoch guard** and an all-or-nothing transaction to rewrap existing Bearer ciphertexts under a new externally provisioned key.

## Master-key guard

- New databases create `v10_core_sealed_key_guard` row with an integer epoch starting at 1, fresh 12-byte AES-GCM nonce and a constant authenticated payload. The GCM associated data includes the guard schema and exact epoch. The guard contains **no raw master key, password, OAuth token or recoverable secret**.
- Opening a sealed store with an incorrect key now fails **at constructor time**, including an empty store. An existing Core object rechecks the guard on every database connection and inside all mutating `BEGIN IMMEDIATE` transactions. A stale Core instance cannot silently bind, rotate, revoke or transmit a credential under the old master.
- A legacy DB that contains encrypted credentials **without an epoch guard** fails closed instead of silently adopting a key or erasing ciphertexts. A reviewed migration tool would be required for real older installations; this is a development-only schema currently.
- An attacker who can replace *both* the SQLite DB and the guard with a valid old backup can still cause **whole-database rollback**. Preventing this requires an independent monotonic KMS epoch / external audit witness. Local AEAD alone does not provide rollback resistance.

## Atomic trusted-host master rotation

`CoreAeadSealedCredentialStore.rotate_master_key_by_host(...)` requires an explicitly approved Core administrator, a new *exactly* 32-byte key provided by the trusted host, and the expected current key epoch (compare-and-swap).

The store:

1. Opens SQLite and obtains `BEGIN IMMEDIATE` across the full operation, then verifies the current authenticated guard and exact expected epoch.
2. Rejects reusing the existing master key.
3. Decrypts and authenticates **every** existing Bearer ciphertext using its complete tenant, signed installation, SHA256, generation, endpoint, credential revision, expiry and format-version AAD.
4. Re-encrypts each token under the new key with a **fresh random nonce**, preserving its exact authorization scope, expiry and credential revision. Mutable temporary plaintext buffers are wiped on both success and failure.
5. Updates the encrypted guard to the next epoch and writes a metadata-only rotation receipt, **inside the same SQLite transaction**. Any failure rolls back every rewrap and the guard.
6. Only after SQLite commits does that Core object switch to the new master. Other Core workers must receive the new host key through a separately reviewed secrets-manager process; they fail closed while stale.

This operation **never** modifies plugin grants, mints network leases, exports tokens, or changes the Core HTTP response contract.

## Tests

`tests/test_v10_core_master_key_rotation.py` opens real owner-only SQLite and uses actual AES-256-GCM encryption. It verifies:

- Wrong-key startup refusal even for an empty database.
- Two tokens under different signed installation scopes rewrapped together; metadata and credential revisions preserved while ciphertext changes.
- Original key and already-running old-key Core objects fail after rotation; new-key object decrypts both exact scopes.
- Same-key, stale epoch, malformed new key, missing admin approval and plugin actor denied.
- Forced failure during the **second** rewrap rolls back the first row and guard, with no partial audit; the old key remains valid.
- Two independently instantiated Core objects racing to rotate from the same epoch: exactly one commits.
- Consecutive empty-store master rotations, tampered epoch guard and refusal of legacy unguarded populated DB.

The dedicated workflow also reruns AES-GCM at-rest tamper tests, HTTPS credential revocation and the real loopback TLS/CA/SNI handshake.

## Explicit non-production blockers

- The key must be securely generated, delivered and rotated by an **external KMS, secret manager or hardware-backed service**. This branch does not generate application master keys or perform KMS API calls. External rollout must coordinate all Core instances.
- SQLite transactions give atomic rewrap only for a trusted shared local DB, not remote backup stores, provider APIs or multi-host KMS state.
- The master key, Python plaintext strings and TLS headers still exist in process memory; mutable bytearray best-effort wipe is not full OS memory isolation.
- Backups, external anti-rollback witness, master-key loss recovery, rotation crash orchestration, secure audit log persistence and availability must be designed separately.
- Any future dynamic provider network service must continue to enforce the existing user session/actor ACL/selected plugin grant/installation generation and HTTPS quota before remote I/O.

This is an isolated OSS Core security component, not a released credential-management feature.
