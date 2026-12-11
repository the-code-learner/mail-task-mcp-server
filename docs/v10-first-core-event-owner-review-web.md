# First original Core event owner WebGUI review — isolated WSGI, no worker

**OSS v10 development-only.** This is a standalone trusted-host WSGI
application that can be mounted only under a separately authenticated,
loopback HTTPS Core host. It is not registered in the deployed v9
WebGUI, FastMCP, generic runner, Mail scheduler, public router or
Portainer. The in-process CI tests do not represent a production HTTPS
listener, public JWT verifier or live owner session bridge.

## Exact safety and provenance

The original v10 source event outbox (#393) and one-use handoff (#395)
contain an immutable, HMAC-signed original event and a durable
`in_doubt` record. After a disabled plugin has been removed, #398
allows the **original authenticated Core owner** to permanently
quarantine the uncertain attempt without relaunching the plugin.
This PR connects that host-only owner API to a real WSGI request/response
handler with the original CoreAuthorityLedger SQLite session checks.

`OriginalCoreEventOwnerReviewWSGI` requires host middleware to supply a
typed `AuthenticatedCoreEventReviewOwner` containing the
Core-authenticated `TrustedCaller` and the ORIGINAL opaque session ID.
No HTTP header, form field, route parameter or guest can construct
an authenticated session merely by claiming a user ID. The backend
rechecks the actual stored Core session, revocation and expiry during
GET, first POST and second POST, including after rendering.

The read-only inventory lists at most 20 **in_doubt** targets whose
HMAC-authenticated original source actor and tenant equal this actual
Core session. It does NOT expose the global count, other tenants'
events, resource IDs, email contents, event payloads, Core secrets,
Wasm bytes, unapproved plugins or completed attempts.

### Browser flow, deliberately not a click-to-execute plugin tool

- GET /v10/core-event-review: shows only current original owner's
  ambiguous events. GET does NOT modify SQLite or start a guest.
- POST /v10/core-event-review/stage: requires exact HTTPS
  Origin+Host, optional same-origin Fetch Metadata, a bounded
  form-encoded body with NO unknown/duplicate fields, and a
  session/tenant/origin HMAC anti-CSRF. It requires the owner's
  explicit first click. The backend creates a **short-lived random
  HMAC-signed review intent** bound to this exact original event,
  plugin claim, login, owner and tenant.
- POST /v10/core-event-review/confirm: requires the SAME Origin,
  Host, CSRF, a second explicit click, complete matching
  HMAC-signed proof, the still-live original Core session and the
  still-`in_doubt` source. The backend appends the terminal
  `operator_review` WAL HMAC event exactly once. It does not mark
  the external effect as succeeded, undo anything already accepted,
  restore permissions, restart an uninstalled plugin or retry.

Strict no-store, CSP default-src none, frame-ancestors none,
form-action self, HSTS, nosniff, no-referrer and no external scripts,
CSS, preview links or automatic HTML loads are set. Rendered dynamic
labels are escaped and all denied errors return fixed HTML without
source content. The WebGUI exists only behind explicit host plumbing.

## Tests

Fifteen new source-backed, in-process WSGI cases use **actual Core
SQLite sessions and HMAC event/attempt journals**, not mocked grants:
valid disabled-plugin two-POST review, GET no side effects,
HTTP downgrade, forged authentication headers, cross-origin POST,
host/fetch-metadata mismatch, missing/duplicate CSRF,
tampered signed proof, session revoked after stage, another same-tenant
actor unable to see original events, invalid expiry, double-submit
replay, overlarge/wrong-content-type body, unknown actions/query
and no external scripts/network/provider imports.

The mandatory workflow also re-runs the original 15 Core owner
session/SIGKILL cases and 25 source/HMAC no-replay cases.
No real user volume, live WebGUI router, external SMTP, web server
or provider is used by those tests.

## Remaining production boundaries

Actual HTTPS loopback serving and trusted Cloudflare Access JWT
middleware need to be attached to the full v10 Core identity/session
bridge, with independent end-to-end TLS tests, rate limiting, robust
audit and optional delegated project administrators. The Core actor
SQLite and event WAL are separate databases, so cross-DB session
revocation is NOT atomic; only terminal quarantining (a reduction of
execution authority) occurs here. Real effectful signed WIT plugins,
typed Core event resources, stable OCI publisher, complete migration
and rollback remain open release blockers.

Core is provider-neutral; external messaging integrations are plugins
in their own repositories.
