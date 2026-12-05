# Postmaster v10 — exact tenant / installation / artifact / generation grants

**Draft development boundary** stacked on #152, #151, #150, #149 and #148. Running v9, Portainer Compose, production mail/contacts and tenant data are untouched. Do not merge/deploy.

## Threat addressed

The original v10 Permission Broker prototype (v1) stored approvals keyed by plugin ID + SHA-256. Two tenants installing the same plugin bytes would share those grants; uninstall/revoke had no trustworthy way to distinguish one tenant's install from another. Digest alone identifies code, not authorization ownership. This is unacceptable for a CRM or any plugin reading other accounts, mailboxes, projects or Core resources.

## New strict scoped authorization

`plugin_scoped_permissions_v10.py` adds `ScopedInstallation(tenant_id, installation_id, plugin_id, artifact_sha256, generation)`, `ScopedPermissionBroker` and `ScopedPermissionDecision`.

- New tables `v10_scoped_plugin_grants` and `v10_scoped_permission_audit` live in the existing **Core-owned** Permission Broker database and are always bound to all five identity dimensions. They have a compound exact-identity lookup index and are distinct from legacy global grants. No new daemon, database mount or Compose YAML is required.
- The grant creation API requires host-attested exact identity, independent approval by an authenticated actor, valid service/operation/visibility and resource scope. It additionally checks the **persisted active installation** (tenant+installation+plugin+SHA+generation) while holding a SQLite write transaction. Granting before installation, after disable or to a stale generation is denied.
- Lookup and revocation also require exact scoped installation and grant ID. A broad `all_authorized` grant does **not** override the Core actor/tenant/account/resource ACL. Shared-resource scopes cannot be silently interpreted as `plugin_only`.
- **Legacy grants are not migrated or grandfathered**. v1 `plugin_grants` remains present for old development API compatibility, but protected v10 `BrokeredToolHost` operates only through injected `scoped_broker` plus trusted `installation_generation`. No downgrade fallback occurs when a scoped grant is absent.
- `SqliteAtomicGrantFence.LockedGrantView.verify_scoped` validates the exact scoped decision and grant row while holding the same rollback-journal SQLite write reservation as contact revision UPDATE and outbox INSERT. A concurrent scoped revoke or plugin disable cannot sneak between grant check and domain commit.
- `CoreAuthorityLedger` revokes all *matching tenant+installation+code SHA* scoped grants in the **same database transaction** as disable/remove/replace. The other tenant's same plugin digest remains unaffected. Upgrading the *same* binary to a new generation also requires fresh approval; no grant resurrection.
- `ContactStore` defaults to strict scoped grant checks when `authority_required=True`. The real WIT/Rust CRM + verified Cloudflare JWT tests and the Core session/ACL fencing tests now use scoped decisions. Explicitly unprotected synthetic fixtures continue to use v1 *only when authority_required=False*.
- The existing progressive tool registry and `BrokeredToolHost` retain an explicitly opt-in legacy mode for old metadata test fixtures, not a production grant path. Strict mode is demonstrated end-to-end via installed authority, catalog, Core authenticated context and Rust/Wasmtime.

## Acceptance tests

`tests/test_v10_scoped_permissions.py` uses real SQLite and deliberately creates two installations for different tenants with **the same plugin ID and SHA-256**. It verifies:

1. Granting tenant A does not authorize tenant B, including when both request the same contact/resource ID.
2. Tenant A cannot revoke B's grant ID. Disabling A does not revoke B's grants.
3. New and old digest/generation are not interchangeable. Even reactivating the same bytecode with a higher generation requires new, explicit approval.
4. Unknown/missing/stale installations and no-op legacy global grants fail closed. No migration from v1 grants is attempted.
5. The Core's selected-resource ACL, operation and service boundaries still apply.
6. Scoped grants and sessions/ACLs are revalidated inside the Core/ledger locked transaction; preflight→commit revocation and concurrent revoke→commit are serialized.
7. Events in Core contact outbox remain atomic with authorized Core mutations; invalid/expired and cross-tenant substituted grant decisions cannot modify Core data.
8. Scoped audit rows identify the exact tenant, installation and generation for each approval and revocation.

The full real Rust/Wasmtime WIT→Core CRM suite includes these scoped checks and a signed Access JWT identity bound to a tenant. The lifecycle suite upgrades/disables code and tests that the new generation cannot inherit previous digest-scoped permissions.

## Critical remaining production gaps

- **No real single-tenant catalogue deployment policy yet:** `ToolCatalog` is one registry; it rejects the same plugin ID installed twice in that registry. Multiple tenant installations need per-tenant catalogs or a redesigned registry keyed by tenant+install plus authenticated discovery. This PR tests two independent tenant installations in the shared scoped Broker ledger, but does not deploy separate tenant catalogs.
- **No production auth integration yet.** The opt-in Cloudflare Access JWT adapter verifies cryptographic tokens but is not attached to v9 WebGUI/MCP. Real MCP OAuth, host-authenticated caller propagation, project/account/user ACL and trusted tenant mapping remain necessary.
- **No dynamic signed WASM installer.** Runner readiness and typed WIT fixtures are still synthetic and development-gated. Plugin signatures, trust store, WIT host imports, resources, cancellation and deployment need implementation.
- **No universal transaction fence.** Local SQLite rollback-journal only; external HTTP/OAuth/WebSockets, remote DBs, filesystem writes, WAL and distributed jobs need independent authorization fencing/cancellation. In-memory-only plugin retirement needs the durable lifecycle transition to share guarantees.
- **No multi-tenant isolation for plugin-owned storage or arbitrary Core services yet.** Every future storage/network/email/CRM handler must independently derive tenant, account, owner and resource constraints from the authenticated Core context rather than plugin arguments. The scoped broker is a necessary gate, not a sandbox or general complete service implementation.
- **No user-facing Android-style approval UI or automated legacy permission migration.** Historical unscoped v1 grants must never become scoped grants merely by schema migration; fresh user approval is required.

Keep stacked draft. No v9 runtime imports these modules; no release or Portainer updates.
