# Postmaster MCP v10 OSS — Two-stage admin WebUI commit of persisted signed WIT resource selection

**Opt-in development-only browser integration stacked on PR #199.** No production v9 MCP/mail/WebGUI/Portainer integration and no merge or release.

## What becomes usable

Earlier signed plugin administration shows the publisher's approved WIT capabilities; the host-selected resource inventory added in PR #199 persists **which exact contact and provider destination** the Core permits a reviewed plugin to request. This PR links those pieces with the real authenticated HTML admin and resource-owner applications under the **same existing Cloudflare Access JWT/Core session gateway**.

The administrator sees an additional **Review and save installed resource selection** button only for a currently active signed publisher review. It opens a distinct selected-resource preview with:

- Exact signed plugin and active installation generation.
- Signed WIT canonical manifest digest.
- The five independent selected-resource requirements produced by four WIT imports, including the separately approved provider HTTPS GET dependency.
- Each exact Core-selected resource ID, visibility and upgrade/reapproval label.
- A content-derived original review SHA which changes when any selected resource or provider HTTPS policy changes.
- A warning that **saving host resources is not permission to read user data**, and a changed selection revokes older granted permissions.

Only this **second page** presents **Save this exact installed resource selection**, with a separate confirmation checkbox and the original signed selection digest. The browser does NOT send resource IDs, endpoint URLs, wildcard scopes, plugin-defined capability names, user ACLs, installation generation, or a request-chosen host signature. The Core resolves the trusted original package by installation ID/artifact SHA and **recomputes** the original host-selected resources and signed review fingerprint under the same authoritative admin session before committing.

All changed resource selections are committed to the original HMAC-protected Core broker selected plan table. The inventory atomically retires prior scoped grants when a saved selection changes, and records the originally authenticated host principal, tenant/installation/revision and HMAC audit event. It never issues a new plugin resource grant as a side effect.

## The resource owner sees ONLY a committed host selection

The `CoreSignedWitAccessGateway` can optionally take a `selected_inventory`. It then enforces that:

- The publisher admin flow, permission reviewer and original Core Authority Ledger are exactly those used by that inventory.
- The owner consent flow uses that **same** inventory in its stage, preview, commit and requirement listing.
- The admin's host package inventory and selected-resource callback are the identical trusted functions registered with the inventory.
- The owner's `trusted_signed_plans` callback is **the inventory's bound `plans_for_owner_by_host` method**, not an arbitrary unpersisted in-memory function.

An incorrect or mismatched gateway configuration is rejected before the app can accept HTTP requests. Both pages still use the same individually verified JWT and revocable Core session from PR #198.

After the administrator saves the host selection, the owner's `/owner/v10/wit` page reconstructs the original signed plan from stored HMAC Core rows and current verified publisher/trusted service/approved HTTPS destination checks. It shows each selected resource **only if** the original owner ACL currently gives that authenticated principal authority over the resource. The owner must then independently click **Review this one permission** and **Grant ONLY this permission** for each requested capability. A valid signed publisher, a saved resource selection and an active installation do **not** make a resource readable unless the owner explicitly approves its exact capability and the runtime actor also has their own separate authorization.

## Scope replacement and safety

If the host switches a signed plugin from `contact_1` to `contact_2`, the inventory first revokes the old scoped grants under the same original broker `BEGIN IMMEDIATE` transaction before saving the new exact selection. An owner browser page or pending one-use approval based on `contact_1` cannot be used after that transaction to mint a stale grant. The owner cannot see or approve `contact_2` until the host separately provisions their original resource-management ACL for `contact_2`.

This preserves both the one-person open-source usage model and Android-like per-resource control. One authenticated person may act as host administrator and contact owner, but each publisher/resource selection and each contact/provider/network grant remains a separate explicit decision.

A signed plugin is always prevented from selecting an arbitrary outside URL, accessing SQLite directly, minting approvals or importing old grants when updated. The existing Rust/Wasmtime Runner, original Core actor ACL, session and final result receipts remain independent enforcement layers.

## Real acceptance suite

`tests/test_v10_signed_wit_admin_save_resource_web.py` drives actual WSGI HTTP requests through a newly RSA-signed Cloudflare Access JWT and the already reviewed Ed25519-signed 4-slot WIT package. It demonstrates:

- Before administrative selection is saved, the owner sees **no requested permissions**, although a valid signed package is reviewed and installed.
- The admin's first form previews five selected requirements and issues zero user grants.
- Missing confirmation, resource/capability/endpoint/tenant/wildcard injection and a stale digest fail without modifying the original HMAC inventory.
- The second explicitly confirmed admin HTTP request persists the original host selection and one HMAC audit receipt, but still does not grant data access.
- Only then does the owner see five independently grantable requirements, with each browser confirmation issuing **one original Core scoped grant**; network HTTPS is never automatically bundled with provider scalar read.
- An admin scope change atomically revokes a previously owner-approved contact grant, denies an already-open old owner confirmation, and does not permit the new contact without a separate original owner management ACL.
- A valid signed token in another tenant does not reveal the original tenant's selected contacts or provider destinations.
- Both browser pages refuse mismatched host inventory callbacks, unpersisted owner-plan providers and revoked original Core sessions.

CI reruns the original HMAC selected-resource ledger, verified Cloudflare Access gateway, publisher admin console, owner WSGI and Core signed permission-review regression suites.

## Remaining integration before enabling anything

The implementation is a real functional WebUI and Core selected-resource commit flow but **remains unmounted and opt-in**. A real authoritative Core resource catalog is still required: the tests use an explicitly trusted bounded host resource lookup double, not a production contact directory. Actual host installation-management UI, automatic host inventory refresh, HTTPS reverse proxy/middleware configuration, and an external anti-rollback witness for the selected-resource broker ledger are not part of this PR. No production service is modified or deployed.

No SaaS/closed-source code enters this open-source repository. All PRs remain draft and unmerged.
