# Postmaster MCP v10 — durable Ed25519 publisher trust and signed WASM restart journal

**Open-source development-only stacked draft after #162.** Inert until a trusted host constructs these classes. No live MCP/WebGUI/mail/contacts routes, deployed runtime, Portainer YAML or release changes.

## Delivered

### Durable publisher trust

`DurablePublisherTrustStore` replaces the in-memory Ed25519 allowlist with a private owner-only SQLite file. Explicit host-approved `trust_by_host` and `revoke_by_host` run under `BEGIN IMMEDIATE` and append immutable host audit events. The Core keeps only Ed25519 **public keys**, plugin allowlists, trust revision IDs, actor and timestamp; no signing private keys.

Every signature verification rechecks the SQLite trust record, including changes made by another Core process. Revoking a key then reapproving the exact same public key creates a NEW durable revision. A prior `VerifiedSignedWasm` retains its original trust snapshot and can never silently become authorized again. `assert_original_revision` checks the exact original trust identity from a persisted signed installation.

### Crash-safe signed archive staging / recovery

`CoreSignedPackageJournal` persists the exact signed ZIP bytes as a bounded SQLite BLOB in the existing **Core Permission Broker database**, accompanied by exact tenant/plugin/installation/artifact SHA, package SHA, WIT/signer metadata, original publisher trust revision, lifecycle generation and explicit `staged`/`active`/`failed` state. Every change is audited. No raw WASM executable extraction to disk.

- `stage_by_host` verifies the Ed25519 package and original trust revision before writing `staged`; it cannot replace an existing installed or staged identity. Staged entries cannot execute or be restored after crash.
- `promote_by_host` updates `staged → active` only if a matching **already active Core authority ledger installation** exists with exact tenant/plugin/installation/SHA/generation. It does not create permissions or actor grants.
- `fail_stage_by_host` records a failed staging attempt, preserving the audit trail without accidentally marking the package active.
- `load_active_verified_by_host` supports explicit recovery: rereads the BLOB, checks package SHA, re-verifies entire Ed25519 signature + manifest + WIT/Component hashes, checks **original** durable publisher trust revision and the active matching Core installation. It refuses staged/failed/disabled, revoked/retrusted signers, wrong tenant/generation and corrupted BLOB content. No automatic process start or user grant renewal.

`CoreDurableSignedWasmInstaller` wraps the previous Core verifier/Runner launcher: first stage durably, then start and verify actual external Rust/Wasmtime bytes, activate the Core installation, pin the signed WIT contract, and finally promote the durable record. If later operations fail, it disables Core authority, retires WIT imports, kills the child Runner and marks the stage failed. `recover_active_by_host` requires fresh explicit Core-host approval and rechecks the entire committed package and original signing root before starting a new process and repinning the WIT contract; it **does not** call `activate_installation_by_host`, change generation, or renew grants.

### Security tests

`tests/test_v10_durable_signed_plugin_lifecycle.py`:

- Persisted public keys, plugin allowlists, monotonic audit and root identity across independent Core objects.
- Revocation by a **second** Core trust-store instance invalidates the first instance's original signed package immediately at the next broker decision. Re-trust under the same key never revives older signed snapshots.
- Explicit host approval for trust/revoke/install/restart; forbids plugin-minted trust modifications and cross-tenant recovery.
- Staged crash leaves no executable plugin; promote requires exact active authority; replay/duplicate stages refused; tampered SQLite package BLOB and disabled installation cannot be recovered.
- Signed package inventory retains full Ed25519 provenance and never creates user grants.
- Compiled nonroot Linux Rust/Wasmtime external package install, original two separately granted Core WIT callbacks, explicit restart with fresh Core/broker/catalog objects and **no grant renewal**, signer revocation aborting recovery.
- Prior Ed25519, versioned WIT import, Core authority, scoped permission and Rust Runner regression CI.

`.github/workflows/v10-durable-signed-plugin-ci.yml` runs the new suite before and after actual Rust binary construction.

## Explicit non-production limitations

This extends the safe **generation-1 fixed two-slot dev WIT** signed external loader. It does **not** implement online plugin discovery/installation, automatic crash recovery or hot-update/rollback. The package staging and Core authority activation are separate SQLite commits in this draft; a hard crash exactly between them can leave an orphan authority row. The persisted state remains non-active and recovery refuses it; a future transactional lifecycle orchestrator must reconcile/disable orphan rows under the same broker transaction. The catalog is still an in-memory service registry and must be repinned after explicit validated restart.

Durable key-root revocation is observed by subsequent Core checks but cannot erase scalar data already disclosed to a guest. Process supervision requires hard CPU/memory bounds and execution timeout; remote service effects are not covered by the local paired SQLite read fence. The parent directory must be Core-owned mode-0700 and the DB file remains mode-0600. Trust in another Core process is checked at each lookup but is not yet a distributed atomic transaction with every runtime side effect.

**Do not merge or deploy.** The future controlled signed upgrade/rollback and worker supervisor are separate stacked development changes.
