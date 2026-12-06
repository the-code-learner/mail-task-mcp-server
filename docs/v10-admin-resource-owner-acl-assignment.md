# Postmaster MCP v10 OSS — Host admin confirms selected resource-owner ACL separately from plugin grant

**Opt-in development-only Core governance primitive stacked on PR #201. No v9 WebGUI/MCP/mail/Portainer activation.**

## Why ownership must be a distinct decision

The original v10 trust chain now has three separate decisions:

1. Publisher's Ed25519-signed WIT contract approved by the Core administrator.
2. Host administrator approves the exact tenant/install/generation HMAC selected-resource plan from the real Core contact and HTTPS destination catalogs.
3. **Which Core-verified person may approve use of each selected resource** (this PR).
4. That resource owner individually approves each WIT operation and each derived HTTPS request using the original scoped permission broker (existing).
5. Only then may a Rust/Wasmtime guest ask the Core to execute a reviewed operation with the runtime user's own separate original Core session and ACL.

An originally trusted administrator may also be the only resource owner in a local open-source installation, but the decisions are separate. A plugin cannot automatically assume that the host administrator owns every contact.

## Original Core ACL is the sole authority

`CoreSignedWitOwnerAssignmentFlow` does **not** create a shadow permissions system. It writes ONLY the existing Core `v10_actor_resource_acl` row for exact `(tenant, owner principal, resource, resources.approve_plugin_access)`, under the original PermissionBroker SQLite `BEGIN IMMEDIATE`. A contact resource is independently verified to exist in the correct tenant from the Core v10 CRM domain, and a provider resource must still be in the original host-approved HTTPS registry.

A host-controlled `verified_owners_for_tenant(tenant)` callback provides a bounded, unique list of **real host-provisioned identities**, never emails/roles or names read from a browser form, plugin or JWT payload. A foreign tenant, plugin principal, unknown user or missing resource cannot be assigned.

`stage_grant_by_host` requires the original validated administrator's revocable Core session, a current installed reviewed signed WIT contract, exact HMAC host-selected resource plan and a specific original signed WIT requirement index. It creates a bounded 60–900 second, 128-item in-memory one-use HMAC-signed draft pinned to:

- Exact authenticated administrator + original Core session ID (not returned to guest/browser).
- Exact tenant and a verified resource-owner Core principal.
- Exact selected resource ID and special resource-management capability.
- Original saved signed WIT resource review digest, plugin installation and generation via the reviewed plan witness.
- Original ACL allowed flag, revision, explicit proposed grant/revoke and 128-bit random draft reference.

`preview_by_host` is read-only and discloses the selected resource only to the independently authenticated admin, not an MCP agent. `commit_by_host` requires explicit admin confirmation and exact displayed HMAC digest. Under a single broker SQLite write reservation it checks the exact administrator session, saved WIT plan, trusted owner identity, ACL revision and prior allowed state again before changing a single owner resource ACL. A second admin's concurrent edit or a stale browser tab cannot overwrite the current original decision. ACL grants do **not** issue plugin grants.

## Revoking ownership, including after publisher retirement

**Reducing** a previously approved owner's ACL must still work when the publisher was blocked, plugin removed or contact deleted. `stage_revoke_by_host` therefore uses the existing original active Core ACL row, not a currently usable WIT publisher. It accepts only an existing exact allowed owner/resource ACL from that tenant and a current host-verified owner identity. It still requires the live original Core administrator session and a separate one-use HMAC confirmation.

When the administrator confirms revocation, a **single broker transaction** increments the original ACL revision, marks it denied, identifies **all consent-backed scoped plugin grants for that exact original owner and resource** in `v10_scoped_owner_consent`, marks those original grants revoked, and writes the ordinary broker's `v10_scoped_permission_audit` revocation entries. Other resource owners, contacts, destinations and unrelated direct grants are untouched. The broker's original `_owner_consent_still_valid` also rejects all stale or reapproved original ACL revisions on both runtime grant checks and final effects. Thus regranting ownership later cannot resurrect any old scoped plugin consent.

A separate append-only `v10_signed_wit_owner_acl_audit` in the same broker DB stores one event per decision, independently HMAC-authenticated with the original host-only 32-byte confirmation key. Authenticated administrators can verify audit integrity with `audit_status_by_host`; partial tampering fails closed. As with all local SQLite HMAC logs, this does not prevent **whole-database snapshot replay**, which needs an external monotonic witness.

## Actual tests

`tests/test_v10_signed_wit_owner_assignment.py` combines genuine Ed25519 signed 4-slot WIT, a verified RSA-signed Cloudflare Access JWT and bound Core session, actual Core-owned tenant CRM SQLite, approved Core HTTPS destination policy, HMAC-saved admin resource selection and original Core owner-scoped broker. Tests cover:

- Publisher review, active installation and saved selected resources **do not** by themselves provide owner ACL or guest access.
- Host admin one-use staged preview, missing checkbox/digest, two independent owner resources, then five separately owner-confirmed actual broker grants.
- Original owner revocation atomically retires three contact grants while keeping two independent approved provider/HTTPS grants, followed by a new ACL revision that cannot reanimate earlier contact consent.
- Publisher key blocking still permits **reducing** the old owner's rights.
- Duplicate owner assignment, unknown/foreign/plugin owner, unsupported capability/unknown resource, stale selected resource/deleted real Core contact, stale ACL revision, changed admin session, expiration, logout and replay deny.
- Original HMAC audit event tamper is detected without leaking signing/private keys.

The verifier and selected-resource inventory remain opt-in host tools, **not automatically published** as MCP tools or production browser endpoints.

## Next WebUI and production tasks

A separate WSGI admin page/route is needed to show the host-verified owner directory, selected resources, two-step grant/revoke confirmation, permission diff and original consent revocation audit. It must take principal/session solely from the already verified Cloudflare Access/Core session gateway, and MUST use the same original broker as the owner consent page. An anti-rollback witness beyond the broker DB's failure domain is also still required for durable production safety. The v10 CRM SQLite is a source-backed development fixture, not yet the actual v9 Postmaster contacts catalog.

All code remains open source; no SaaS-specific roles/subscriptions introduced.
