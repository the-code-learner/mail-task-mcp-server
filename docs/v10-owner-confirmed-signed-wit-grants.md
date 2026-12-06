# Postmaster MCP v10 OSS — Explicit resource-owner grants for signed WIT plugins

**Opt-in development-only Core service stacked on PR #194.** Never a production v9 MCP, WebGUI, mail or Portainer route. No automatic installation, grant import, release or merge.

## Separate, granular decisions

A signed plugin has three independent security boundaries:

1. **Publisher/signing contract host administrator**: explicitly approves an exact verified Ed25519 publisher, original reviewed Core WIT service implementation and signed import manifest through the existing two-phase admin flow. This approval never creates a user grant.
2. **Resource owner**: a separately authorized role backed by an authenticated principal and an **original host-provisioned Core owner approval ACL** for one exact resource (`resources.approve_plugin_access`). This owner approves **each selected capability** with a distinct one-time consent digest. For a signed four-slot contacts+provider plugin there are FIVE independent approvals: engagement contact, priority contact, typed provider read, Core HTTPS provider destination, masked contact.
3. **Runtime requester**: each real WIT invocation still needs a current Core actor session, actor resource access ACL, original installation generation, scoped grant and approved HTTPS destination. Permission to *grant* resource access does not confer permission to *read* contact data via MCP, and vice versa.

There is **no SaaS-specific user hierarchy** in this OSS repository. An owner approval ACL is explicitly provisioned by trusted Core host resource management (using the existing `CoreAuthorityLedger.set_actor_access_by_host`). In single-user open-source installations the administrator and resource owner may be the **same authenticated person**; the two decisions still require independent host review and explicit per-resource consent. A user cannot assign it to themselves by entering a name, plugin manifest field or HTTP form parameter.

## Actual approval flow

`CoreSignedWitOwnerGrantFlow` accepts the current signed `SignedWitPermissionReview` from the existing trusted Core administrator, the immutable exact selected-resource `SignedWitRequirement` and an authenticated owner session. The stage is refused until the signed WIT host review exists, its publisher and Core services are still current, the installation is **actually active**, and the owner has `resources.approve_plugin_access` ACL for that precise resource.

`stage_by_host(owner,session_id,plan,requirement_index)` checks the existing **same** Core Permission Broker SQLite database under `BEGIN IMMEDIATE`, pinning exact owner session revision, original owner resource ACL revision, installation lifecycle revision and selected signed plan digest into a random one-shot request. `preview_by_host` rechecks these and returns a small human-readable confirmation showing just one capability, original resource, scope `selected`, visibility, one-hour time-limited grant and review HMAC. It never issues a grant.

`approve_by_host` requires the original owner principal and **same revocable session**, exact displayed HMAC digest, fresh stage, and explicit confirmation. With current publisher trust and reviewed WIT policy checked, the Core revalidates exact session/owner ACL/installation revisions under a **single original ScopedPermissionBroker SQLite transaction**. After consuming the valid stage, it writes ONE entry to the existing `v10_scoped_plugin_grants` and ordinary `v10_scoped_permission_audit`; it additionally links immutable consent provenance in `v10_scoped_owner_consent` (original owner, selected resource, ACL revision, signed reviewed plan SHA and consumed request ID). No second permission registry or general plugin HTTP API is introduced.

The broker refuses duplicate active grants for the same selected resource/capability. When the original owner ACL was transferred or reapproved at another revision, an earlier consent-backed grant is invalid and the broker tombstones it with an explicit audit event before accepting fresh consent. A revoked/expired owner session before confirmation, replaced Core service or signed publisher revocation blocks approval.

`revoke_by_host` lets the **original consenting resource owner** explicitly revoke just their original grant ID after reauthenticating their Core session and confirming the signed review digest, even if they have already lost ownership (revocation can only reduce access). The normal host-only ScopedPermissionBroker revocation remains available to security operators.

## Revocations affect running plugins

The existing `ScopedPermissionBroker.authorize` AND `verify_decision_under_broker_fence` now consult `v10_scoped_owner_consent` only for consent-backed grants and check that the original owner ACL is **still allowed at the exact same revision**. When the original resource-owner privilege is revoked or transferred, the plugin's grant becomes unavailable **immediately on the next authorization or final result acceptance**, even if the original grant row was not manually deleted or revoked.

Legacy/non-owner scoped grants follow the prior versioned Core rules; this feature never imports an old unscoped v9 grant. Changes to `v10_plugin_installations` generation continue to revoke previous-generation grants in the original Core authority ledger.

The signed WIT permission reviewer is still responsible for checking the approved HTTPS origin, path, method and auth mode. The plugin cannot supply a new destination URL in its consent. Raw provider JSON, bearer credentials or guest arbitrary filesystem operations are not authorized.

## Tests

`tests/test_v10_signed_wit_owner_grant_flow.py` creates a real ephemeral Ed25519-signed four-slot package, approves its Core contract as one admin, activates the exact installation, grants a **different resource owner** authority only over selected resources, and explicitly approves five separate grants through real SQLite. It proves all five grant IDs are distinct and independently auditable.

Other cases cover withheld provider/network owner ACL; another owner/session attempting to hijack a staged consent; Core logout between stage and commit; exact owner privilege revocation and final broker decision fence; owner reapproval at a newer ACL revision never reviving an old grant; original consent revocation; stale signed publisher review; expiry, duplicate grant, new installation generation and two different owners separately approving contacts vs provider+network.

Dedicated CI reruns earlier scoped broker and reviewed signed WIT/HTTPS permission regressions.

## Remaining integration

This PR introduces an actual original Core grant/revoke transaction but **not yet the browser confirmation form** for the separate resource owner. That form needs host-injected identity separate from the publisher admin UI, a strict session-bound CSRF policy and an exact one-grant-at-a-time confirmation field. No plugin principal or LLM agent should be able to mint a grant merely by sending `user_confirmed=true`.

The owner ACL is host provisioned in the prototype, not self-issued. A future host resource management UI must authorize and audit changes to that ACL. Revoking the owner ACL blocks all consent-backed grants linked to that owner revision, but already dispatched remote provider bytes cannot be undone. The external anti-rollback provider from PR #193 remains opt-in and does not have a production backend yet.

All stacked PRs remain draft; v9 production unaffected.
