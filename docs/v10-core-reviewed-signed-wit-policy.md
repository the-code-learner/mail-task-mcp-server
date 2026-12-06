# Postmaster MCP v10 OSS — Host-reviewed signed WIT contract policy

**Stacked development-only draft after PR #184.** No production MCP, WebGUI, mail, runner activation, Portainer, release or merge. This is not a user-grant broker.

## What changes

The signed WIT v2 Runner from PR #183 already supports 3–8 bounded scalar imports with an exact Ed25519-verified package. Previously, only **three hardcoded fixture manifests** were allowed by the Core installer/launcher; expanding a plugin's approved combination required editing the allowlist. This change adds an opt-in **trusted Core reviewed-contract registry**. It allows a Core administrator to approve *an exact versioned manifest* only after its signer is trusted and **every service in that manifest is already explicitly registered in the Core** with the correct capability and numeric type.

A manifest signed by any publisher but **not** registered by the host cannot install. A publisher cannot add new privileged operations, HTTP client URLs or import ABIs by signing text alone.

The host review key is the complete tuple:

`(tenant_id, plugin_id, publisher_id, publisher_key_id, canonical_wit_manifest_sha256)`

Review snapshots are bound to the exact original Core publisher trust revision and the **identity of every registered Core service implementation**, not merely its name/operation/limits. Therefore replacing a service with a new implementation under the same name invalidates the old review.

Host policy is limited to WIT v2, a fixed ABI, 3–8 contiguous scalar slots, one call per slot, numeric 0..7, and the already recognized permission catalog. The current Rust signed Runner still supports only `com.postmaster.multi-service` in this isolated development branch; no general arbitrary plugin loading.

## Installation and live enforcement

1. An authenticated trusted host administrator explicitly reviews a real `VerifiedSignedWasm` package and its current Ed25519 trust root; the registry records a unique, immutable review witness.
2. On fresh installation, the signed installer checks both the **original Ed25519 provenance** and the **per-tenant reviewed WIT witness** before starting the subprocess.
3. The Core launcher independently checks the exact policy and chooses bounded WIT v2 mode, passing only trusted verified manifest SHA, component digest, generation and numeric scalar limits to the Rust Runner. The Runner refuses an incorrect Component Model shape before accepting Core IPC.
4. After the worker handshake and before activation, the installer rechecks the original reviewed policy and signer. It pins the manifest in `CoreWitImportCatalog` and binds the **original signed policy witness**, not a newly created one.
5. On each Core WIT callback and on final proposal acceptance, `CoreWitImportCatalog.assert_current()` rechecks the original reviewed policy, publisher trust, service implementation identity and signed installation generation. An administrator's `retire_by_host()` invalidates an already running plugin immediately for subsequent callbacks/finalization. Re-approving identical metadata creates a **different witness** and cannot revive an old invocation or installation.
6. The review module from PR #184 can generate permission previews for these additional reviewed signed contracts; the review remains read-only. Adding a plugin operation never creates an actor ACL, session, scoped permission or Core HTTPS lease. Explicit selected-resource approvals are still mandatory, with a separate `network.http.request` grant for typed provider reads.

This is a proof of **dynamic host-managed operation combinations**, not dynamic *authorization*. Service implementations still run inside trusted Core; guest modules do not receive host service objects, raw network, SQLite handles, credentials or administrator functions.

## Security / fail-closed cases

The policy fails closed for missing administrator confirmation, cross-tenant proposals, untrusted/revoked Ed25519 publisher, duplicate review without explicit retirement, unknown Core service, a WIT interface other than the fixed scalar ABI, more than eight slots, an operation not recognized by the Permission Broker, a mismatched publisher key or trust revision, and services replaced after review.

An integration test signs a new **four-slot** WIT v2 manifest with an ephemeral Ed25519 key containing two contact operations, one separately approved provider scalar read and one additional masked-contact operation. It verifies that a signed package alone cannot be installed or permission-reviewed, and that an explicit tenant-scoped Core review makes the metadata eligible for a separately authenticated installation. An active signed catalog pointer is invalidated on review revocation and stays invalid after reapproval. No guest or reviewer can silently mint grants.

## Boundaries still to build

- A real four-slot Wasmtime Component Model acceptance test using this registry, including signed WIT callback IPC and revocation after remote reads, is a separate stacked development slice.
- The in-memory reviewed-contract table is a **single-process Core prototype**. Durable authenticated reviews, audit events, concurrent Core processes, rollback resistance and reconciliation require a dedicated transactional security store. It is not safe to silently reuse this in-memory approval map for production distributed brokers.
- Review confirmation uses an explicit host assertion in tests, not a production WebUI authentication callback. A web form submission, plugin manifest or LLM action must not choose `host_is_administrator` or `user_confirmed` by itself.
- Changes to registered service implementations are invalidated by object identity, and original Core service grants are checked per call. Revocation between individual CPU instructions is not a hard realtime cutoff; remote effects already sent cannot be retracted.
- No arbitrary WIT interface/JSON schema or generic Core HTTP request is exposed; new capabilities need independent permissions catalog and service-registration review.

No release, merge, or Portainer rollout occurs.
