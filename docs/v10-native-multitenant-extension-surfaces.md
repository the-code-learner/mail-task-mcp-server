# Postmaster v10 — native multi-tenant extension surfaces

**Draft only; not enabled in v9 MCP, WebGUI, event consumers or backend.** This branch is stacked on PR #154 (native multi-tenant MCP catalog), #153 (scoped grants), #152 (opt-in Cloudflare Access JWT and lifecycle), #151 (durable Core authority), #150 (SQLite grant fencing) and #149/#148 (real Rust/Wasmtime typed WIT + authenticated Core IPC). No Portainer single YAML, installed beta, production mail or contacts are modified.

## Why this extension is needed

Before this change `SurfaceRegistry` indexed contributions by **installation ID globally** and required only a host-defined visibility callback. Two tenants installing the same plugin could clash, and a caller authorized to view a surface could accidentally receive contributions published by another tenant. A single shared Core event/filter/guard/service/UI registry requires the same tenant safety as `ToolCatalog(multi_tenant=True)`.

## Exact Core-owned owner identity

In strict `SurfaceRegistry(multi_tenant=True)` mode the registry owns one map keyed by `(tenant_id, installation_id)`. The six supported surface kinds are **event, filter, guard, service, provider and ui_slot**, with their existing verified surface name, schema digest, capability, allowed phase and failure-policy constraints.

`install(verified_artifact, contributions, tenant_id=trusted_tenant)` fails closed without an explicit valid tenant; it validates all declarations and **both** the existing trusted Core publish policy and a required `can_publish_tenant(tenant_id, artifact, surface)` authorization callback. This is a Core policy, not guest manifest or plugin input. It stages the whole contribution group and atomically publishes it after validation. A plugin ID or installation ID can be reused by an **independent tenant** without collision. A tenant still cannot install the same plugin into two different IDs, change the plugin behind an existing ID or publish incompatible versions.

`ActiveContribution.tenant_id` is Core-owned metadata. `discover(caller, surface_name)` requires a host-authenticated `TrustedCaller` with valid principal and tenant, the Core surface view permission, and filters entries by the **caller's exact tenant** before sorting by priority. The same source surface definition can be visible in multiple tenants without disclosing any other tenant's contribution. `surface(caller, surface_name)` also refuses unverified or unauthorized caller context.

`retire(artifact, tenant_id=...)` requires an exact tenant+installation+digest match. `current(entry)` checks both the exact per-tenant incarnation and a **mandatory injected persisted-installation gate** in strict mode. Therefore Core disable/replace immediately hides in-memory stale contributions, even if a process crashes before catalog/UI/event metadata projection completes. Tenant-local generation/revision is independent; changes to tenant A do not invalidate B's extension snapshots. The global `revision` is only a Core host diagnostic.

## Host dispatch boundary, not arbitrary guest execution

`authorize_dispatch(caller, entry, expected_kind=..., may_consume=host_policy)` validates:
- caller identity and tenant, surface vocabulary kind and Core visibility;
- matching tenant ownership and exact active contribution generation;
- persisted plugin installation activation;
- an independent Core consumption permission callback, followed by a **second** active-incarnation check for policy-time revocations.

An unauthorized contribution raises `SurfaceDenied`, without exposing details to the guest. The registry **does not execute** third-party filters, UI code, guest network calls, event delivery or Core updates. It also **does not mint grants**. A downstream broker must still obtain **scoped grant decisions tied to tenant+installation+SHA+Runner generation**, check actor/account/resource ACL and apply the SQLite transaction fence to Core effects. External HTTP/stream/WAL/distributed effects require their own cancellable lease and authorization boundary. Guards remain fail-closed in the trusted surface definition.

## Lifecycle and MCP coordination

`CorePluginLifecycle.publish/disable` now projects contributions through `self.surfaces.install(..., tenant_id=self.tenant_id)` and `retire(..., tenant_id=self.tenant_id)` when the shared strict registry is enabled. The installed-state transition in `CoreAuthorityLedger` remains **durable-first**. The matching tenant tool catalog uses the same Core-owned tenant, and the scoped broker continues to enforce tenant+installation+digest+generation grants.

Two independent Core lifecycle managers, each for a unique installed plugin ID in the durable ledger, may publish into a **single** tool catalog and **single** extension registry. The registry itself also defensively handles the same external installation ID in two tenants, but production Core installation IDs remain **globally unique**; this metadata test does not weaken the installation ledger's unique-key constraint.

Legacy metadata-only `SurfaceRegistry` instances remain available for earlier development fixtures without a tenant, but strict mode explicitly requires an active-installation callback and tenant-aware publish policy; no insecure fallback occurs when using strict mode.

## Tests

`tests/test_v10_multitenant_extension_surfaces.py` covers:
- A single registry containing identically named/digested contributions in tenant A and B for all six surface kinds.
- Authenticated tenant-only discover/view and the strict publish/retire requirement.
- Tenant-local revisions, concurrent tenant registration, normalized priority ordering and same-tenant duplicate plugin/installation prevention.
- Cross-tenant dispatch denial even when the surface is globally visible, caller mismatch, expected-kind mismatch, denied actor/consumption policy, and a revocation *during* a host policy check.
- Exact digest update, per-tenant retirement and stale metadata hidden on persisted disable without running in-memory cleanup.
- One **CoreAuthorityLedger + ScopedPermissionBroker + BrokeredToolHost + native ToolCatalog + native SurfaceRegistry**, using two trusted tenant lifecycle managers to publish all six surfaces and a CRM MCP tool with separate grants; disabling A suppresses its UI/event/filter metadata, revokes A's grant and tools, but B remains accessible.
- An async in-flight guard metadata dispatch: A disables while dispatch is queued, its subsequent authorize fails; B is unaffected.

The new workflow exercises these tests plus the previous surface, lifecycle, multi-tenant tool catalog, scoped permission and Core authority tests. The real Rust/WIT/verified-JWT/CRM regression pipeline continues to run on the stacked PR.

## Unresolved production gates

1. **No actual event, filter, guard, provider, service or UI guest code execution yet.** The registry is typed metadata and a host policy check. Import-safe WIT services, schema validation at guest boundary, timeout/fuel limits, ordered hooks, provider routing and UI iframe/CSP policies are separate implementation tasks.
2. **No production MCP/WebGUI authentication plumbing.** The Cloudflare Access JWT verifier remains host opt-in and is not wired to live v9. Real MCP OAuth, account/user/project ACL and identity propagation are required before enabling third-party contributions.
3. **No dynamic signed plugin installer or persisted metadata reconciliation** after Core restart, no publisher trust store or Sandbox lifecycle quotas; the real Rust Runner still uses fixed development WIT fixtures.
4. **No universal transactional fence** for network or WAL/distributed effects; remote APIs, file system and asynchronous jobs need dedicated lease/fence mechanisms.
5. The registry has a **global Core surface vocabulary**, not arbitrary plugin-provided unreviewed host capabilities. Extensible Core and plugin-defined interfaces need a namespace/versioning contract and independent approved publisher policy.
6. No WebGUI plugin manager or Android-style permission prompt is enabled; no v9 release, merge, or Portainer single-YAML modifications are performed.

See PR #154's native tool catalog and PR #153's exact scoped grant documentation for the other two authorization planes.
