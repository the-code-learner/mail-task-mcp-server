# Postmaster MCP v10 OSS — Host-owned durable selected resources for signed WIT plugins

**Opt-in development-only security feature stacked on PR #198.** No production v9 MCP/mail/WebGUI/Portainer integration and no merge or release.

## What this solves

A verified publisher's signed WIT import contract specifies the **capabilities** a plugin may request, not the contacts, files or provider destinations it may access. Earlier v10 permission review and owner-browser tests used an explicitly trusted in-memory Core callback to select resource IDs. That was intentionally safe for development but did not yet preserve the **host's actual selected resource choice** across Core restarts or prevent a stale owner-consent page from relying on an outdated selection.

This PR adds `CoreSignedWitHostResourceInventory` as a host-only persistent selected-resource binding over the existing original Core Permission Broker SQLite database. It ties together original signed Ed25519 publisher review, authenticated administrator/session, exact tenant/project group, installation ID, plugin/artifact digest, lifecycle generation, canonical WIT digest, five independent grant requirements and selected resource IDs.

A WIT publisher **cannot** select runtime contacts, name external endpoints, change an existing plan or issue its own grants. The selected resource list comes from a separately injected **trusted host function** `trusted_resource_selection(caller,verified)`, and every item must also pass `resource_may_be_selected(tenant,capability,resource)` from the host's authoritative Core resource catalog. The current reviewer independently rechecks original signed publisher trust, canonical WIT services and destination HTTPS GET policy.

## Separate host selection and per-resource owner permission

1. Original Core administrator approves the signed publisher WIT contract as before. No installation or resource grant is implicit.
2. The signed installation must be **actually active** for the selected generation in the original Core Authority Ledger. The admin can preview the host's exact selected resources using `host_preview_by_host`, which is read-only.
3. `commit_by_host` requires the same authenticated Core admin session, explicit confirmation and exact displayed SHA256 review fingerprint. If the trusted host selection, provider endpoint, signer, service implementation or installation generation changes, a stale fingerprint is refused.
4. The record is stored under `v10_signed_wit_selected_plan` with a separate 32-byte host-key HMAC over ALL of tenant, installation, plugin, signed artifact digest, generation, manifest digest, admin principal, canonical selected resource list, revision and timestamp. An HMAC-authenticated audit event is appended to `v10_signed_wit_selected_plan_audit`; the active row must match that last authenticated event. A missing, altered or partially deleted row fails closed.
5. The resource owner's original `CoreSignedWitOwnerGrantFlow` may be optionally bound to this inventory. It rechecks the exact stored signed plan **inside the same original broker `BEGIN IMMEDIATE` transaction** when staging, previewing, committing and listing owner-visible requirements. The owner still needs their independent host-provisioned `resources.approve_plugin_access` ACL and a separate one-use, session-bound confirmation for EACH of the five capabilities.
6. If the host administrator selects another set of resources or a different installed generation, one SQLite `BEGIN IMMEDIATE` transaction first calls the existing `revoke_installation_scoped_grants` on all older grants for that installation and then persists the new HMAC binding. **All old permissions become unusable at once**, and the owner must explicitly approve the new selections from scratch. An old open consent draft and any old cached Wasmtime/MCP tool grant IDs fail the current selected-plan/old scoped-grant checks.
7. Repeating the exact same already-approved plan is idempotent and adds no audit event or new grant. No user can use a resource-selection approval as proof of data-access permission.

The original Core scoped broker remains the sole authority for user permission grants; this selected-resource ledger is only an additional **host policy fence**. An administrator may review a publisher, choose resources and install the plugin without ever granting the plugin permission to read those resources. Runtime invocation still needs the original actor ACL, session, scoped grant, reviewed WIT policy, Core service and destination policy.

## Restart and cross-process behavior

`plans_for_tenant_by_host(tenant_id)` reconstructs fresh signed permission-review objects **only from verified host inventory packages and HMAC-authenticated stored selections**. It compares current manifest/issuer/endpoint fingerprint against the original approved selection, ensures the reviewer administrator is still on the original Core admin allowlist, and checks original install activation and lifecycle generation. It returns nothing for disabled/upgraded installations; an unverifiable signer, changed approved provider endpoint or tampered selection causes a refusal, never automatic reapproval.

This is appropriate as the host's `trusted_signed_plans(owner)` source for the separate resource-owner WSGI page; the page still filters every requirement by the current authenticated owner's own original resource-management ACL before displaying the selected resource.

The HMAC key is a **host-only resource-inventory secret**, not a plugin JWT, a publisher private key or an owner-approval token. A second Core worker using the same actual broker database and host key can reconstruct the selection; wrong keys cannot.

## Security caveats

- The SQLite row and its audit are integrity-authenticated and detect **partial mutation**. As with all local-only SQLite guard chains, rolling back a complete authentic database snapshot can still restore an earlier valid binding. Full rollback resistance requires an independent monotonic witness outside this database's failure domain. The external witness adapter introduced in PR #193 currently applies to the **separate publisher WIT reviewed-policy database**; this host resource inventory does **not** falsely claim to inherit it.
- Replacing host-selected resources invalidates previous scoped grants in the same broker transaction. Resource data or external requests already dispatched cannot be undone. The Core WIT callback and final result fences still reject later invalid access.
- The Core host must supply a real authoritative resource inventory function: a test callback approving resource strings is not sufficient for production. The current optional WSGI gateway remains unmounted, and no administrator-facing commit-selection form is added by **this backend PR**.
- A signed publisher WIT review does not itself become a resource-owner approval, and role separation does not force multiple user accounts in the open-source single-user deployment.

## Tests

`tests/test_v10_signed_wit_host_resource_inventory.py` combines genuine Ed25519-reviewed 4-slot WIT packages, the active Core installation, current SQLite reviewed-publisher ledger, five independent selected owner consent requirements and a host-owned resource catalog double:

- Publisher review + installation **alone** cannot allow an owner to grant anything without a persisted host-selected plan.
- Explicit admin confirmation persists exactly five requirement selections with one HMAC row, one audit event, valid tenant and install revision, but **zero resource grants**.
- Five independent original owner approvals then generate five scoped grants; no automatic provider/network permission.
- Reselection of one host-selected contact atomically tombstones prior grants, rejects an old owner consent draft and requires renewed original owner ACL/confirmation for the newly selected contact.
- Installation generation update rejects stale selected plans, automatically revokes previous-generation grants and requires a new host selection.
- Tampering with the selected resource JSON, row HMAC or latest audit event is detected; a distinct Core inventory instance can read original authenticated rows with the same key and cannot with a different key.
- Logged-out administrator, unauthorized tenant, missing host resource catalog, arbitrary provider endpoint and revoked signing key all refuse to select resources or disclose current owner resource IDs.

CI also reruns the original Cloudflare Access verified admin/owner gateway, signed WIT owner grant and browser application regressions.

Everything remains in open-source stacked draft PRs; no SaaS/closed-source code enters this repository.
