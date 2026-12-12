# Postmaster MCP v10 — native one-registry multi-tenant tool catalog

**Isolated draft development only.** This branch is stacked on PR #153 (tenant/install/digest/generation-scoped permission grants), #152 (opt-in verified Cloudflare Access JWT and lifecycle), #151 (durable Core authority), #150 (SQLite grant fencing) and #149/#148 (real WIT/Wasmtime typed Runner + authenticated Core IPC). No current v9 ToolCatalog, public FastMCP routes, WebGUI, installed beta, production contacts or Portainer single YAML are changed.

## Problem and threat model

The original v10 ToolCatalog indexed tool metadata using the external `installation_id:export` key, enforcing one plugin ID and normalized tool name globally. Tenant A and tenant B could not register the same CRM plugin in **one** registry; independent catalogs were needed to work around collisions. A naïve global name/index change would introduce a more serious vulnerability: a guessed tool ID, cross-tenant cursor, stale catalog revision or retirement could dispatch a different tenant's tool or leak metadata.

**Guest-provided tool IDs, resources and search filters are untrusted.** Only a host-authenticated `TrustedCaller` from the Core login bridge chooses the tenant at search/describe/invoke. Only host installers/managers may choose the registered `tenant_id` and `VerifiedArtifact`. The catalog is metadata and routing, never a permission grant or plugin sandbox.

## What this PR adds

### One native catalog, tenant-bound metadata

`ToolCatalog(multi_tenant=True)` is an explicit fail-closed mode of the existing catalog. Its **one shared internal map** is keyed by `(tenant_id, external_tool_id)`, not by the externally guessable tool ID alone. `ToolEntry.tenant_id` is Core-owned metadata. Distinct tenants can register the same plugin ID, name, export, digest, and even exactly the same external `tool_id` without collisions or disclosure.

`register(verified_artifact, declarations, tenant_id=trusted_tenant)` fails if the tenant is absent or invalid; it replaces only that tenant's matching installation. Within a tenant, normalized tool name collisions and duplicate plugin IDs from different installations are still rejected, as is attempting to change the plugin ID behind an existing installation ID. No plugin manifest/user-supplied JSON may register itself. The original metadata-only catalog API without tenant remains available solely in legacy experimental fixtures; it rejects tenant-parameter mixing.

`search(caller)` snapshots only entries in `caller.tenant_id`. `describe(caller, tool_id)` and `invoke(caller, tool_id, arguments, digest)` resolve the composite key using the **authenticated caller's tenant**, even if another tenant uses the same external ID. The host-injected authorization callbacks still independently check tenant and actor/resource ACL and invoke the **scoped Permission Broker**, not legacy global grants. `current(entry)` and `retire(artifact, tenant_id=...)` use the exact same composite identity so retiring A never invalidates B. In-flight Core pre-effect checks continue to fail closed after retirement or persistent disable.

`BrokeredToolHost.catalog(multi_tenant=True)` refuses construction unless both **ScopedPermissionBroker** and an active-installation policy are provided. The broker double-checks entry tenant against the trusted installation tenant resolver. `CorePluginLifecycle` projects `publish`, rollback and `disable/remove` into the shared catalog under its own host-configured tenant. The durable ledger is still the authoritative source of whether a plugin is active, including after process crashes.

### Tenant-specific revisions and non-replayable search cursors

Each tenant has a private metadata revision. Publishing/removing/updating a plugin in B does not alter A's agent-visible search revision or invalidate A's in-progress pagination. The global `catalog.revision` is a host diagnostic only, never the strict search response.

Strict search cursors are bounded `revision:offset:tag`, where `tag` is a keyed HMAC-SHA256 truncated to 24 hex characters, covering the **tenant, principal, literal search text, category, plugin filter, page size, revision and offset**. No other user/tenant/filter can replay a cursor. Mutating a cursor or updating the same tenant causes fail-closed invalidation. The per-catalog HMAC secret is random in memory; process restart deliberately invalidates existing cursors rather than accepting stale snapshots. This is pagination integrity, not a credential and not a replacement for permission checks.

### MCP agent UX stays simple

`attach_to_mcp` still publishes exactly three progressive Core entry points — `postmaster_tool_search`, `postmaster_tool_describe`, `postmaster_tool_invoke` — rather than hundreds of plugin tools. One shared catalog serves all tenants through the server-injected authenticated caller provider; tenant is not an MCP argument. Agents see only the selected tenant's tools, schemas, risk and action categories, with familiar external tool IDs.

## Tests

`tests/test_v10_multitenant_tool_catalog.py` exercises a single registry with identical tool IDs/normalized names/code SHA across tenants; authenticated tenant lookup; filtered/paged search and HMAC cursor replay/tampering; independent per-tenant revision, retirement, update and in-flight cancellation; duplicate name/installation rejection within one tenant; concurrent registration; the three progressive MCP entry points; and backward-compatible legacy-only behavior.

The same suite also uses **one BrokeredToolHost + one shared ToolCatalog + real SQLite CoreAuthorityLedger and ScopedPermissionBroker + two CorePluginLifecycle managers**, to prove that grant A does not authorize B, B remains functional on disable/upgrade of A, version-specific grants and tenant audit are independent, and a queued A invocation is denied after durable disable while B remains available.

The real Rust/Wasmtime WIT → signed Access JWT → Core CRM and contact/outbox integration suite now explicitly uses `host.catalog(multi_tenant=True)` and host tenant-bound registration; it still verifies the actual guest export via authenticated Unix IPC, strict scoped grants and transactionally fenced effects. Existing v10 legacy metadata and permission tests remain mandatory regressions.

## Still blocked before production

- **Production FastMCP/WebGUI authentication is not yet wired to these host-only APIs.** The opt-in JWT verifier verifies signed Cloudflare tokens in tests, not actual deployed routes. MCP OAuth, tenant mapping, account ACL and Core identity must be authoritative.
- **SurfaceRegistry is not yet a native multi-tenant global UI/event/service registry**. It needs the same composite key, tenant-scoped discovery and retirement before multi-tenant UI/event contributions are activated.
- **Core installation ledger currently has a globally unique installation ID**. Real installed components must receive globally unique Core IDs; the catalog's same-external-ID collision tests are metadata robustness tests, not authorization to register duplicate Core installation IDs.
- The tool registry is process-local metadata; lifecycle state and approval are durable in SQLite, but **restoring/attesting declarations from a signed manifest after restart** and multi-process reconciliation are future tasks.
- Actual Rust Runner still uses hard-coded guarded WIT fixtures, not a signed dynamic WASM installer with host service imports, plugin-to-plugin service exposure, network mediation or persistent guest lifecycle.
- SQLite grant fencing covers local rollback-journal Core writes only, not remote HTTP, WAL, distributed effects, filesystem modifications or WebSocket streams.
- `VerifiedArtifact` and ToolCatalog metadata generation are distinct from trusted Runner installation generation. A lifecycle change to the **same byte-for-byte artifact** must continue to be blocked by persisted generation authority; a later metadata-only retirement API could additionally require an expected generation.

No PR merge, release, migration of old unscoped grants, live tenant deployment, or Portainer YAML modifications have occurred.
