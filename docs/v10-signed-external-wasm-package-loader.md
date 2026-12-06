# Postmaster MCP v10 — signed external WASM package verification and isolated Rust load

**Isolated open-source development draft stacked on the Core-pinned WIT catalog (#161).** No production/plugin marketplace routes, deployed runtime, Portainer Compose YAML, email/contacts side effects, installed version changes or merges.

## Security model and bundle format

The trusted local Core verifies an exact, small, non-extracting **four-member ZIP_STORED** signed package:

| File | Requirement |
|---|---|
| `plugin.json` | Exact-schema canonical UTF-8 compact sorted-key JSON, <=8 KiB |
| `wit.json` | Canonical WIT ABI version/import service declarations, <=8 KiB |
| `component.wasm` | Exact Wasmtime Component Model binary, <=4 MiB |
| `signature.ed25519` | Raw Ed25519 signature, exactly 64 bytes |

No other entries, duplicates, paths, symlinks, encryption, compression, directory entries or oversized archives permitted. ZIP is **never extracted to disk**. The manifest includes fixed format version, plugin ID/version, approved publisher ID, pinned SHA-256 publisher key fingerprint, exact component digest + size, WIT ABI, canonical WIT manifest SHA-256 and **sorted exact requested capability list**.

The cryptographically signed message is `b"postmaster.v10.wasm-package.ed25519\\x00" + canonical_plugin_json_bytes` (domain separated). It binds the content by including both exact component/WIT SHA-256 hashes, lengths, publisher identity/key ID and requested capability names. The Core checks these hashes against the bundled bytes and the WIT import declarations against the known supported Permission Broker service vocabulary.

The **public key** must have been explicitly pinned in `CorePublisherTrustStore` by authenticated Core host action, with an exact allowed-plugin-ID list and explicit approval. The package cannot introduce, rotate or self-authorize keys. Ed25519 private keys exist **only in ephemeral tests generated at runtime** or belong to an external trusted publisher; none are checked into the repository. No automatic remote key download, self-signed install trust or package-upload endpoint exists.

**Publisher signature = provenance of byte-for-byte package metadata, not permission to access Core.** Independent actor ACL, user-approved selected/full visibility scoped grant, WIT import contract matching and session/install checks remain mandatory on EVERY runtime service call. A signed manifest never creates a grant.

## Actual external Rust/Wasmtime loading

`CoreSignedExternalRunnerLauncher` and `CoreSignedWasmInstaller` now implement a bounded, authenticated **development-only** flow:

1. Core verifies Ed25519 signing root + allowlisted publisher/plugin identity, canonical schema, component/WIT digests, declared capabilities, exact existing Core service compatibility, explicit installation actor consent and fresh installation ID.
2. Core launches a new nonroot development Rust process with a private unique Unix socket under a Core-owned mode-0700 directory. The **already-verified component bytes are piped over stdin**, not written to a path vulnerable to verification-to-load substitution. The Runner refuses production startup; the external loader needs `POSTMASTER_V10_DEV_ONLY=1`.
3. Rust independently bounds stdin component bytes, rechecks SHA256, compiles the **external** Component Model via Wasmtime and validates its `postmaster:core-services/scalar-services@0.1.0#read-scalar` typed host import and `evaluate` export via an allowlisted linker with *no default WASI/filesystem/HTTP/network/DB*. At this stage no guest evaluate action is called and no Core data are available.
4. Only after valid WIT import/export validation does the Runner open its private socket. Core opens an authenticated one-use `signed_wasm_loaded` metadata probe, validating **both SO_PEERCRED PID and UID against the exact child process**, plus exact installation ID, SHA-256 digest and generation 1.
5. The Core rechecks publisher trust under the same local trust-store lock, then activates the verified installation in the existing Core authority ledger and pins its signed manifest in the versioned WIT Core import catalog. The catalog binds the exact signed package provenance to the specific pinned snapshot; every later `assert_current()` rejects a publisher key revoked since install.
6. Only later, after independent explicitly user-approved grants and actor ACLs, the normal Core WIT adapter may invoke the installed actual **external WASM** guest over Linux IPC. Each genuine imported service is Core-authorized under paired SQLite broker+contact domain read fencing, and final original grant, session, catalog, signer-root and contact revision checks remain in effect. No writes or outbox mutations.
7. Failed load, ABI mismatch, stale signing key, wrong PID/UID, missing installation confirmation or failed catalog pinning terminate the child process and leave the grantless installation disabled/absent. No Core authorization or plugin grants are minted during package verification or Runner loading.

The existing fixture-based Runner and prior WIT IPC operations remain available unchanged for draft compatibility.

## Scope of current installer

The **current signed external development loader supports only the single fixed two-service WIT ABI** and `com.postmaster.multi-service` plugin ID from the previous v10 fixture (though the actual binary content comes from an external signed ZIP and is compiled, not preloaded). It does not permit general arbitrary plugin ABI versions, arbitrary default host imports, implicit service discovery or selecting another tenant, user, resource or grant.

This is not yet a production installer. The trust-store and WIT catalog are in-memory and the Runner is an ephemeral per-install development subprocess with generation=1. Existing installations are not hot-upgraded by this path; the authority ledger rejects reusing an existing install ID. A separate controlled upgrade protocol with transactional persistence, supervision and recovery is needed. Python cancellation alone cannot forcefully cancel a thread mid-IPC (a supervised process can be killed); remote/distributed effects need separate fencing.

The caller supplies the authenticated host actor as a trusted Core-only parameter; these development methods are NOT exposed to MCP clients, plugins, HTTP endpoints, WebGUI or untrusted package-provided metadata. Current SO_PEERCRED PID/UID demonstrates direct child IPC identity, but real deployment will require supervised worker namespaces, cgroup budgets, durable publisher trust store and an auditable installer permission flow. Host approval of publisher keys is independent from user approval to install and from every plugin permission grant.

## Verification

`tests/test_v10_signed_external_wasm_installer.py` generates fresh Ed25519 signing keypairs per test run (no private fixture keys), signs actual ZIP packages in memory, and checks:

- valid publisher signature and exact canonical message; untrusted/revoked/forged publisher identity or keys rejected
- unsigned/truncated/invalid/domain-swapped signature refused
- tampered WASM bytes/length/digest or WIT ABI/import capability list and out-of-contract versions rejected
- unsafe ZIP members, duplicate/extra/path traversal/symlink/deflated/encrypted/oversized packages refused
- signer revoke + re-trust revision does not resurrect older verified package trust
- trusted signing is NOT enough for a Core grant or actor resource ACL
- real compiled Rust/Wasmtime receives only verified external bytes via stdin and enforces correct imported WIT/export ABI, exact digest/generation and authenticated PID+UID before Core activation
- actual guest typed WIT import over signed-external Runner with separately approved `contacts.list_full` and `contacts.priority_view` grants (real isolated synthetic Core contact SQLite)
- publisher revocation before or during a live guest import fails closed, no Core writes or outbox
- signed but ABI-mismatched empty Component Model refused before installing, unapproved installation refused, production Runner startup remains refused
- all earlier versioned WIT, Core, tenant, scoped permission and Runner regressions rerun.

`.github/workflows/v10-signed-external-wasm-ci.yml` runs the real nonroot Linux Wasmtime integration after `cargo test` and checks prior v10 suites.

## Remaining production blockers

- Real package installer lifecycle still needs **durable Core trust roots/catalog, audited safe upgrades/downgrades with signer rotation policies, recovery and rollback and process restart**; no production installer endpoints, manager UI or plugin store.
- No arbitrary third-party WIT import interfaces, plugin-to-plugin calls, per-service dynamic ABI activation beyond fixed existing two-slot dev WIT contract, actual Postmaster contacts/mail or external HTTP access.
- Full process isolation needs cgroup/namespace profiles, CPU/memory hard-kill quotas, fine-grained OS identities, persistent process supervisor and authenticated cross-process recovery.
- Core trust revocation is checked during service dispatch, but **already disclosed data cannot be clawed back** and an in-memory revoked key has no durable crash persistence. A remote notification, email send or other side effect is not atomic with the local broker SQL transaction.
- No merge, deployed release, beta or changes to the single Portainer YAML are authorized or performed by this draft.
