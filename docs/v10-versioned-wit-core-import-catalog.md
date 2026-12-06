# Postmaster MCP v10 — Core-pinned versioned WIT import catalog

**Development-only stacked draft after #160.** No production MCP, WebGUI, emails, contacts, Portainer Compose YAML, active plugin loading or deployed release changes.

## Purpose

The first multi-service WIT guest selects two fixed numeric imports. This increment introduces a **host-only Core WIT catalog** in which a trusted installer reviews and pins the exact versioned service interface contract to an active installed plugin incarnation, rather than assuming every plugin is authorized to ask for every service merely because the Rust Runner exposes a typed import.

**Trust boundaries:**
- **Core** owns services, manifest declaration, installed plugin identity, user/actor/session/resource ACL, individual grants, revocation and host data reads.
- **Runner** owns a sandboxed Wasmtime Component Model runtime, fixed type-safe WIT imports, no default WASI, per-invocation fuel/memory, Linux authenticated Unix transport and exact ABI/digest echo. It **never grants a permission**.
- **Guest** may choose declared numeric WIT slots, but cannot select tenant, caller, contact, resource, grant, capability, artifact digest or install generation, nor mint a new service/ABI.
- A manifest is a **declared capability request, not an authorization**. The host still needs **independent user-approved selected/full visibility scoped grant and Core actor ACL** for each imported service, checked again at the actual Core domain read and after the guest completes.

## Host catalog and contract

`src/postmaster/plugin_core_wit_import_catalog_v10.py`:

- `WIT_ABI = "postmaster:core-services/scalar-services@0.1.0"` and contract schema `1`. Unknown versions, reordered/duplicate slots, invalid numeric bounds, unregistered service operations and implicit permission aliases fail closed.
- `WitImportDefinition(slot,service,operation,required_capability,min_value,max_value,max_calls=1)` declares an exact typed, bounded service import. The catalog can describe up to 16 distinct known slots; **the existing compiled development WASM fixture still supports only slots 0 and 1**, one use each. No guest can dynamically construct a WIT interface.
- `WitImportManifest` has a canonical, deterministic SHA-256 digest of sorted-key compact JSON containing only ABI/version/declared import metadata. This digest identifies a **contract**, not a signature, nor an authorization token.
- `CoreWitImportCatalog.pin_by_host(...verified_installer=True)` is an explicit trusted **in-process development** gate. It checks active Core installation, matching tenant + exact installation + plugin + artifact SHA-256 + generation, and exact match of each import to a registered trusted Core service definition/capability/bounds. It cannot issue permission grants.
- `current_for_host()`, `resolve_by_host()` and `assert_current()` deny stale/retired/swapped WIT contracts, wrong tenant/installation/generation, disabled/upgraded plugin and unregistered/retired Core services. `retire_by_host()` cannot retire a different installation generation. An active contract cannot be silently replaced: retire explicitly first.
- Catalog snapshots are Core-only immutable objects. A callback or MCP request containing a raw manifest hash **cannot** reconstruct a trusted live host snapshot.

`CoreVersionedMultiWitServiceAdapter` verifies the compiled fixed-fixture WIT contract is **exactly** the two expected Core contacts services. For this integration there is no fallthrough to a guest-defined slot. The Core opens two independent session/ACL/grant leases *without reading any fields*, processes two actual typed WIT imports over the Runner, verifies the unchanged manifest and original grants at each callback, performs paired Core-domain/broker SQLite read fencing, verifies the guest proposal, then revalidates both contact revisions and original grants before returning a bounded read-only proposal.

The exact development fixture permissions are:
| WIT slot | Core service | Independent approved operation | Return |
|---|---|---|---|
| 0 | `contacts.read_engagement` | `contacts.list_full`, selected contact + full visibility | `u32` 0..5 |
| 1 | `contacts.read_priority` | `contacts.priority_view`, selected contact + full visibility | `u32` 0..3 |

These are synthetic v10 SQLite CRM reads, **not real Postmaster contacts** and not plugin write/send/HTTP/storage capabilities.

## Versioned two-phase Rust IPC

New opt-in operation `multi_service_versioned` does **not** remove or change earlier `multi_service`/single-service ops.

Initial Core→Runner request has only `{v,op,plugin_id,installation_id,artifact_sha256,generation,invocation_id,abi,manifest_sha256}`. Rust verifies the authenticated Linux peer, exact loaded WAT component identity/generation, strict ABI name, 64-char lowercase hash, frame length and no extra guest-originated fields.

On every WASM guest `read-scalar(slot)` call, Rust→Core sends `{v,type:host_import,invocation_id,slot,abi,manifest_sha256}`. Core refuses missing/reordered/forged metadata, unknown/duplicate slots, wrong generation, invalid/stale service declaration or original Core grant, then replies with the exact same ABI/hash/slot/invocation ID and a single bounded scalar. Rust verifies exact host reply shape and numeric range.

The final untrusted guest proposal echoes that exact contract ABI/hash plus invocation ID and generation. Core accepts only if both imported scalar values match the result calculation and the **original** snapshot, session/ACL/grants and domain record revisions still pass final validation.

A guest or Runner cannot obtain a broader permission by selecting a different WIT version, changing an import's capability label, swapping slot numbers, using an old manifest after upgrade or providing a raw hash.

## Verification

New `tests/test_v10_versioned_wit_import_catalog.py`:
- Canonical manifest SHA stability, malformed/unknown ABI/schema version, invalid/duplicated/out-of-order slots/capabilities/bounds, and exact trusted Core service definition compatibility.
- Trusted installer gate, no automatic user grant, exact tenant/plugin/SHA/generation pinning, non-reusable replaced/retired manifest, upgrade lifecycle invalidating old grant+catalog snapshot.
- Guest WIT actual reads only after typed callbacks; no selected resource ACL/grant, mismatched visibility, cross-tenant/contact, scope broader than selected, grant revoked/reapproved or a contract retired mid-call all deny.
- Real compiled Rust+Wasmtime Component Model guest through Linux `SO_PEERCRED` with 2 typed callbacks, full ABI and manifest correlation, correct Core contact SQLite scalar reads, second service permission revocation and unchanged outbox.
- Original catalog/permission/Core authority, first WIT guest import and prior extension/CRM/Runner regression tests run in dedicated CI.

`.github/workflows/v10-versioned-wit-import-catalog-ci.yml` verifies both static and real-runner paths.

## Explicit non-production blockers

1. **No cryptographic package signature verification yet.** The `verified_installer=True` method is a trusted host-only API, not proof of an independently signed package. No third-party WASM installation, signed archive, trusted publisher identities, automated WIT extraction or real plugin UI is implemented.
2. **The actual Wasmtime guest interface is still fixed** `scalar-services.read-scalar(slot:u32)` `@0.1.0` with only two supported fixture slots, even though the Core can describe more registered services. Arbitrary future WIT ABIs must be added explicitly, validated and version-negotiated.
3. **Catalog is in-memory**, not a durable multi-process installation registry. On restart a trusted host must repin an active installed manifest before guest service calls. Production needs transactional installer lifecycle integration and persistent catalog state.
4. **No production Postmaster contacts/auth/mail integrations**, plugin-to-plugin calls, remote network access, actual dynamic discovery for the agent, generic WIT interface loading, resource-hard-kill supervisor or outbox mutations.
5. The paired SQLite access tests apply only to the local synthetic CRM/permission DB prototype; a read already disclosed to WASM cannot be undone. Concurrent grant changes after final checks, WAL and remote/distributed effects need explicit consistency semantics.

All new code is inert until a development host constructs the catalog and invokes the isolated Runner with the opt-in flag. Keep the stacked PR draft; no merge or release without separate approval.
