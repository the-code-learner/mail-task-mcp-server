# Postmaster MCP v10 OSS — Real authenticated WebUI resource-owner assignment and revocation

**Opt-in development-only WSGI extension stacked on PR #202. No v9 WebGUI/MCP/mail/Portainer route is registered.**

## Completed browser workflow

A locally RS256-verified Cloudflare Access JWT is authenticated through the existing `CoreSignedWitAccessGateway`, bound to the exact original Core Authority Ledger tenant/principal and revocable session, and privately delivered to the existing signed plugin WSGI admin console. The admin may be the only user in an open-source installation, but separate actions remain mandatory.

The signed plugin administration page now has a **Resource owners** section. It shows who currently holds the original `resources.approve_plugin_access` ACL for each tenant-specific resource, with a separate **Review revoking this resource owner** button.

For a current signed publisher WIT, approved persisted HMAC selected-resource plan and active Core installation, the admin also sees **Review assigning this resource owner**. The UI lists only originally verified Core owner identities from a bounded trusted host directory and the actual Core-selected contact/provider resource IDs. If a signed plugin has three imports for the same contact, the page shows ONE ownership operation for that contact; each separate plugin capability will still need the owner's later separate consent.

Clicking the ownership review action POSTs only:

- The original host-verified installation ID and artifact digest, original Core-verified owner principal and a zero-based index into current signed WIT selected requirements; **never a contact ID or provider URL** for a new ownership grant.
- Or, for revocation, an existing original Core ACL owner/resource tuple already displayed by the admin host; it cannot invent an ACL or grant privilege to a new principal.
- The original host+session-bound CSRF token required by the existing admin WSGI; strict same origin, exact declared form fields, 8 KiB body limit, no extra query parameters and no arbitrary URLs/tenant/resource capability scopes.

The first POST creates a one-time host HMAC-signed **stage**, pinned to original Core admin session, tenant, verified owner, exact selected resource (or original revocable ACL), current original ACL revision and signed plan digest. It renders a separate human-readable confirmation view. The admin must then explicitly check the checkbox and POST exactly the one-time request ID, review digest and Core CSRF token to `/admin/v10/wit/owner-confirm`. Before committing, the original Core rechecks signed provider trust/current resource and the original broker's live session, ACL revision and selected-plan ledger under one `BEGIN IMMEDIATE` transaction.

**Assigning an owner does not grant any plugin access.** It only makes that host-verified owner eligible to **separately** approve each selected operation on the original authenticated resource-owner WebUI. For a signed four-slot WIT importing three contact operations and one provider scalar requiring independent HTTPS network permission, the owner must still approve **five** separate grants after ownership is assigned.

## Revocation works even after the signer or owner identity disappears

The signed admin page must **not strand historical authority** when the original plugin is blocked or the resource-owner identity is removed from the current host directory. The page continues to show current existing original tenant ACLs as **revoke-only** items and does not render unverified publisher packages or allow new assignments.

A revocation requires the same original admin authentication and a two-step one-time HMAC+CSRF confirmation. It checks that the original `v10_actor_resource_acl` row exists and is still allowed, then atomically:

1. Changes that exact owner/resource ACL to denied with an incremented revision.
2. Revokes all previous consent-backed scoped plugin grants belonging to that exact owner and resource.
3. Writes ordinary permission-broker revocation audit entries and an HMAC-authenticated original owner ACL decision audit event.

No other contact, approved HTTPS destination, other tenant, other owner or ordinary non-owner grant is affected. Even if the same person later regains ownership, old owner consents are **not** silently reactivated because their original ACL revisions are no longer current.

The admin browser's revoke-only action is offered even when the original signer no longer passes signature-trust checks. It is also offered for a previously approved owner removed from the trusted owner directory; that deleted identity cannot be **newly** granted access. The original owner consent page remains separate and ACL-authoritative.

## Security / boundaries

- No browser-supplied actor, session, role, owner directory, tenant, provider URL or arbitrary contact ID can grant ownership.
- No guest WIT callback/MCP tool is added for owner ACL decisions.
- No owner ACL grant is created by merely approving the signed publisher or selecting host resources.
- WebUI CSP is nonce-protected, forms are bounded, HTML escaped, no-store, same-origin and HTTPS-only.
- The signed Access JWT is reverified after rendering before any owner/contact HTML is returned; logout or token expiration discards the response.
- Existing original Core authority, scoped broker, five individual consent grants, installer generation and final operation fences remain independent.
- HMAC audit integrity does not defend against replay of an entire old broker database snapshot; an external monotonic witness is a separate prerequisite.
- The source-backed Core CRM SQLite contacts are a real **v10 development vertical slice**, not a production address-book integration.

## Test coverage

`tests/test_v10_signed_wit_owner_admin_web.py` drives actual WSGI HTTP requests through a newly signed Access RSA JWT and the existing Ed25519-signed 4-import WIT package, current verified publisher policy, persistent HMAC selected resource plan, true tenant-scoped v10 Core ContactStore and host-approved HTTPS registry. The tests exercise:

- No owner ACL or consent before host selection and explicit owner assignment.
- Admin first review, exact second checked confirmation and CSRF; missing confirmation and one-shot replay rejected.
- One ownership per selected contact/provider, then five separate owner WebUI approvals, without automatic grants.
- Original owner revocation atomically cancels three contact grants while preserving two independently authorized provider/HTTPS grants.
- After publisher key block or deletion of previously host-verified owner identity, the admin can still see/revoke old ownership, while new grants are denied.
- Host plan reselection after an assignment is staged rejects stale original review.
- Browser field injection for owner, tenant, URL, wildcard, capability, contact and out-of-range WIT slots fails closed.
- Signed Access JWT for another tenant cannot view or apply original owner ACLs; logout blocks both admin and owner UIs and pending forms.
- Incorrect paired original host resource selection or owner ACL flow configuration cannot be mounted.

CI also reruns all earlier Core owner assignment, verified Access gateway, actual Core contact resolver, persistent inventory and individual owner-grant regressions.

Everything remains open-source, on stacked draft PRs, and is not deployed.
