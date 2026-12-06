# Postmaster MCP v10 OSS — Selected-resource permission comparison in the admin UI

**Isolated opt-in development-only WSGI extension stacked on PR #193.** Not mounted in the deployed v9 WebGUI/MCP/mail/Portainer and not a production permission-grant transaction.

## Two distinct administrator/user decisions

The signed plugin console from PR #191 answers: **may this exact signed publisher + WIT service contract be installed at all?** That is a Core host approval. The WIT Permission Broker from PR #184 answers a different question: **which individual actors and installations may actually access which contacts, files or provider destinations?**

The UI now exposes the second decision as a **read-only, authenticated, selected-resource grant comparison**. Each host-reviewed signed plugin with an active tenant-scoped contract shows `Compare selected resource permissions`. The WSGI action calls `CoreSignedWitPermissionReviewer.preview_by_host` and `human_view_by_host`, then renders the original signed capability, exact selected resource, selected scope, visibility, risk and upgrade state on a responsive table.

For the approved signed four-slot contacts+provider example, it shows **five independent user-grant requirements**:

| Capability | Selected resource example | Scope | Visibility | Effect |
|---|---|---|---|---|
| `contacts.list_full` | `contact_1` | selected | full | Core-only engagement scalar |
| `contacts.priority_view` | `contact_1` | selected | full | Core-only priority scalar |
| `provider.read_scalar` | `linkedin_api` | selected | full | Bounded Boolean from trusted Core provider bridge |
| `network.http.request` | `linkedin_api` | selected | none | Separate Core-only approved HTTPS GET |
| `contacts.list_masked` | `contact_1` | selected | full | Masked contact status scalar |

A network permission is **not silently bundled** with a provider WIT permission. The page labels new grants as `new_needs_approval`, retained original resources on upgrades as `retained_needs_reapproval`, and lists removed grants separately. Every new signed installation generation still requires independent confirmation even when a capability string is unchanged.

## Protection against plugin/browser-selected resource escalation

The WSGI browser request contains **only** CSRF, trusted package installation ID and WASM digest. It does NOT accept `resource_id`, `destination_id`, capability strings, URLs, wildcard permission scopes, grant IDs, actor roles or principal identities from a form.

Instead a **host-injected trusted function** chooses `HostSelectedWitResourcePlan(generation, selected_resources, previous, previous_resources)`. It must derive exact resource IDs and the previously pinned signed WIT contract from the authenticated Core's inventory and resource-access policy, NOT from arbitrary plugin, LLM or request input. The reviewer itself independently requires a live host-reviewed signed WIT contract, original publisher trust, canonical WIT digest, registered Core service schema, approved HTTPS destination and exact tenant/host admin principal.

The HTML table intentionally shows resource IDs **to the authenticated host administrator only**, unlike the MCP progressive discovery API, which remains redacted. The page is protected by HTTPS same-origin, a session/tenant/actor-bound CSRF HMAC, live Core session validation, no-cache/no-referrer headers, HTML escaping and a strict CSP. The provider's actual endpoint URL, Bearer token and raw JSON response are never displayed.

This page is explicitly labelled **`grants_issued=false`** and `requires_explicit_approval=true`. No `grant_by_host`, `set_actor_access_by_host`, plugin activation, WIT invocation or HTTPS request is performed by preview. Only a separate, authenticated, explicitly confirmed Core permission transaction may issue selected-resource grants.

## Tests

`tests/test_v10_admin_resource_grant_preview.py` drives real WSGI HTML requests with an ephemeral Ed25519-signed four-slot package and active host-reviewed HMAC SQLite policy. It verifies all five independent grant rows, original selected resources and visibility, distinct network permission, no secret/provider URL disclosure, no automatic user grants or Core installation activation, and no new audit event for preview.

Other cases verify that the browser cannot forge a contact ID, remote URL, network operation or automatic approval, that changing a **host-owned** resource scope changes the review fingerprint, that no active contract or missing trusted resource inventory denies, and that publisher-key tombstone invalidates resource review even if a stale form remains. When the optional host permission reviewer is not enabled, the new WSGI route refuses access.

## What is not yet a full user-grant UI

The current page **compares** exact selected-resource requirements but intentionally does **not** execute the Android-style user approval. Implementing that action safely requires trusted resource-owner identity, an independent confirmation receipt, session and installation generation fencing at the grant-commit transaction, and owner-specific revoke/audit UI controls.

This separation prevents a host administrator's approval of a *publisher* from silently becoming blanket authorization over all Core or other plugin resources. It also keeps the MCP agent from discovering private contacts simply by searching the plugin tool catalog.

The verified external anti-rollback witness contract from PR #193 remains opt-in and requires a **real independently durable provider** before production security claims. A test-only in-memory witness is not production-safe. The current v9 deployment is unchanged.

No merge, release or Portainer rollout occurs.
