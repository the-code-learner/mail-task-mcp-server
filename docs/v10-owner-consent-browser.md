# Postmaster MCP v10 OSS — Separate resource-owner browser consent

**Optional WSGI-only development interface stacked on PR #195.** No production v9 WebGUI/MCP/mail/Portainer integration and no automatic deployment or merge.

## A real two-stage owner UI, not the publisher administration UI

Publisher administrators still explicitly review and approve the **signed plugin WIT contract** in the separate `/admin/v10/wit` console. The resource owner now has a genuine independently authenticated browser application at `/owner/v10/wit`, backed by the resource-owner scoped consent engine in PR #195.

The owner sees only the selected resources that the **original Core host authority** has explicitly permitted them to manage using `resources.approve_plugin_access` ACL, even when a trusted host plan contains many private contacts and provider destinations. The administrator's approved host plan alone never makes those resources visible to another tenant or user.

The page shows one item per capability: selected resource ID, scope, visibility, change/reapproval status and signed plugin. Each item has a **Review this one permission** button, followed by a second confirmation page with a one-use, session-bound HMAC digest and checkbox. Only **Grant ONLY this permission** invokes the real scoped grant transaction; preview, search and other actions are read-only.

For the four-slot Ed25519-signed WIT example, it requires **five independent clicks and confirmations**: contact engagement, contact priority, typed provider read, the separately authorized `network.http.request` destination, and masked contact status. Approving a provider scalar read cannot silently enable HTTPS requests.

The owner can list and revoke their own original grant IDs using the active Core session and exact original signed plan fingerprint, including if the publisher has since been blocked, the plugin removed, or the original owner privilege transferred. The UI intentionally hides the old resource ID if the owner ACL is no longer valid, but still offers an exact **Revoke my permission** action. Revocation is written to the original broker's scoped grant audit and never modifies another resource owner's grant.

One person may perform both publisher administrator and resource owner roles in a single-user open-source setup, but their host WIT review and resource consent remain separate, independently verified decisions. There is no SaaS-specific multi-role account hierarchy.

## Trust boundaries and HTTP security

The WSGI host must construct `CoreSignedWitOwnerConsentWSGI` with:

- `trusted_identity(environ)`: **trusted server middleware callback**, returning `AuthenticatedCoreResourceOwner(caller, session_id)` from the real login/session. The WSGI code never parses `Authorization`, `X-User`, cookies or arbitrary actor/session form fields to grant access.
- `trusted_signed_plans(owner)`: an authenticated host-only tuple of original `SignedWitPermissionReview` objects, derived from the exact selected resources and reviewed publisher, not from a guest-supplied arbitrary JSON or browser URL.
- An explicit HTTPS `allowed_origin` and independently provisioned 32-byte `csrf_host_key`.

Every GET validates the live original Core owner session before returning private resource metadata; every POST requires exact HTTPS scheme/Origin, `application/x-www-form-urlencoded`, a bounded 8-KiB body, strict route-specific fields, one field value each, a session/owner/tenant/origin HMAC CSRF and a second confirmation checkbox before mutation. The underlying owner flow rechecks live original session revision, current owner resource ACL revision, actual installed generation and signing trust under `BEGIN IMMEDIATE` when committing.

The browser can only submit the host inventory's exact `(installation_id, artifact_SHA, generation, signed_review_digest, requirement_index)` selector. It cannot supply or override resource IDs, remote HTTPS URLs, permission wildcard scope, capability, actor IDs, tokens, preapproved status or Core installation generation. Changing a selector to another signed plan still requires a genuine matching owner ACL on that exact selected resource.

All HTML dynamic values are escaped, with no external JS/fonts, `Content-Security-Policy` default-src none plus nonce CSS, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`. The WSGI app does not set cookies, mint login sessions or expose the Core owner session ID to the browser. Raw provider URLs, bearer tokens and Core contact data never appear.

## Stored-consent revoke after a plugin is removed

A previously approved grant can remain in the original Core ScopedPermissionBroker SQLite audit even after a publisher's signed WIT contract was retired. The owner should **not** have to re-approve a revoked publisher simply to revoke a stale permission.

`CoreSignedWitOwnerGrantFlow.owner_consents_by_host` therefore reads only grant rows whose **original consenting principal matches the live owner session**, without needing an active publisher. `revoke_stored_consent_by_host` requires the original row ID, original stored signed review digest, same authenticated consenting principal and explicit confirmation. It writes one original scoped grant revocation and owner audit event under the same Core broker database fence. A different user, tenant or reused already revoked grant ID fails.

The original `ScopedPermissionBroker.authorize` and final `verify_decision_under_broker_fence` still reject an owner-backed grant immediately when its original management ACL is revoked or its revision changes.

## Real acceptance tests

`tests/test_v10_signed_wit_owner_consent_web.py` drives WSGI `GET` and `POST` on a real, ephemeral Ed25519-signed four-slot package with a current HMAC SQLite publisher contract. It confirms five distinct owner-clicks and original scoped grant rows, with the ability to revoke exactly one of five without modifying the others.

Negative cases include missing host resource ownership, forged contact/provider/URL/wildcard/actor/tenant/generation form data, duplicate fields, alternate owner/session, cross-tenant access, stale session-bound CSRF, omitted confirmation checkbox, logout between stage and approve, signer key block, ownership transfer, replay, and revocation when the original signed package is no longer eligible for new approval. No private contact/resource ID leaks into denial pages.

Dedicated CI reruns earlier resource-owner broker, signed WIT permission review and publisher admin WSGI regression suites.

## Remaining production work

This is a **real functional WSGI browser handler**, but it remains unmounted in production. Real deployed login integration, installation-lifecycle activation UX, distinct resource-owner ACL management and review of HTTPS proxy/mount configuration are prerequisites.

The in-memory one-use owner approval draft intentionally does not survive process restart. The committed scoped grant persists in the broker's existing DB. An independently protected remote anti-rollback witness remains a separate requirement for production-grade signed publisher policy. Changes already sent to external providers cannot be undone by a subsequent grant revocation.

No merge, release or Portainer rollout occurs.
