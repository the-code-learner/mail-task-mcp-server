# Postmaster MCP v10 OSS — Optional signed-plugin administration console

**Stacked draft after PR #190.** This is an actual WSGI HTML application that can render a plugin review page and process administrative actions when explicitly mounted in a **trusted development host**. It is not wired into the production v9 WebGUI/MCP, mailing service or Portainer.

## Usable browser workflow

A Core operator using the optional admin console at `/admin/v10/wit` sees:

- Signed packages, their verified publisher, WIT contract digest and import count, from a **host-owned verified package inventory**. No arbitrary packages are uploaded or loaded via the browser.
- A Review button that starts the trusted two-step admin flow from PR #189 and displays each signed service slot, operation, required capability, numeric range, and the **independent network.http.request requirement** if provider reads are requested.
- A clearly visible HMAC digest of the *exact* review proposal and a confirmation checkbox. Clicking Approve commits an authenticated review witness to the durable HMAC SQLite policy from PR #188, but does **not** install WASM or grant any contact, file, mail or network permissions.
- A Core-approved contract list, scoped to the logged-in tenant, with its original review ID, current authenticated audit-chain head, a separate explicit Resume/re-attest action after restart, and explicit Revoke by original review ID. Revocation is shared across Core processes; a re-review creates a new immutable witness and cannot revive an earlier signed guest.
- Full-page HTML responses, responsive CSS, form labels, accessible focus and no external scripts/fonts or third-party assets. The browser never receives a Core session ID, bearer token, signing private key, provider URL or contact ID.

The console is implemented in `CoreWitAdminConsoleWSGI`, with real HTTP method/path dispatch and form POST handlers. It uses only Python's standard WSGI, HTML escaping and URL form encoding. No external framework or live deployment entrypoints are changed.

## Authentication and CSRF boundary

The console **must** be constructed by trusted Core host middleware supplying:

- `trusted_identity(environ) -> AuthenticatedCoreAdmin`: a callback that obtains an actual authenticated `TrustedCaller` and session ID from **server-internal trusted middleware**. It must not read actor names/roles or session IDs from arbitrary HTTP headers, cookies, query parameters, form data, plugin metadata or an LLM-supplied JSON object. The WSGI adapter itself rejects missing/wrong identity type, and checks the real non-expired non-revoked Core session under the permission broker on **every request**.
- `verified_inventory() -> tuple[VerifiedSignedWasm, ...]`: a bounded host-owned list of already Ed25519-verified packages. A browser cannot provide a URL, upload raw WASM, choose a signing key or create an installable manifest.
- `allowed_origin="https://..."`: the exact trustworthy HTTPS administration origin. All POSTs require TLS WSGI scheme plus an exact Origin header.
- `csrf_host_key`: a distinct external, 32-byte Core secret. The session+tenant+actor+origin-bound CSRF HMAC is checked using constant-time comparison. The CSRF secret is never included in the HTML or stored in SQLite.

All mutation actions require POST, `application/x-www-form-urlencoded`, a strict per-action field allowlist, one value per field, a finite 8-KiB maximum input, CSRF, same-origin and the separate human confirmation checkbox where appropriate. Approve also requires the one-time reviewed manifest HMAC digest, original Core actor/session and current publisher trust/service implementation identities; the original draft is consumed before committing persistent review. Revoke requires the original durable review ID and current locally re-attested review.

All HTML dynamic values are escaped; the browser receives `Content-Security-Policy` with no default remote content and nonce-scoped inline CSS, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`. No cookies or sessions are minted by this UI. Errors return a generic denied/unavailable page, never internal exceptions.

**The trusted identity middleware and HTTPS proxy must be supplied by an actual authenticated host application**. This standalone WSGI object is an integration surface, not a stand-alone unauthenticated web server. Enabling it in a production WebGUI without verified middleware is explicitly out of scope.

## Keeping publisher review distinct from user permission

A Core publisher review answers whether a *signed* combination of Core services is eligible to run. The later user-approved `ScopedPermissionBroker` controls the exact actor, resource and installation generation at every WIT callback. Reviewing an approved contract **never** grants any selected-resource permissions and never starts a Runner or activates an installation. The existing `CoreSignedWitPermissionReviewer` can render exact selected-resource grant diffs later in a separately authenticated permission dialog; the present console covers publisher/contract review first.

## Real acceptance tests

`tests/test_v10_signed_wit_admin_console.py` drives WSGI `GET` and `POST` through an actual host-injected identity provider and tests a complete signed four-slot stage, preview, confirm, persistent audited approve, list, retire, and refusal to repeat the revoked action. Additional cases check missing/forged authenticated identities, arbitrary HTTP auth headers, cross-origin and insecure POST, forged/expired CSRF, duplicated/unknown/oversized fields, Core logout after initial GET, missing checkbox, attempted replay, session-bound one-use digest, safe restart re-attestation, absence of automatic user grants or installation activation, and no contact/provider secrets leaked to HTML.

The dedicated CI reruns earlier signed WIT session, HMAC SQLite review and user-permission-preview regressions.

## Explicit non-production limitations

- The UI is an **actual WSGI browser handler**, but it is not plugged into deployed authentication, routing or existing v9 WebGUI. A host-integrated admin plugin will need a reviewed mountpoint, trusted request session binding, TLS proxy rules, logs, localization and security review.
- Review of **selected resource scope/grant differences** is still handled by the separate host-only permission reviewer; it has not yet been exposed as an independent administrator/user approval page.
- As in PR #188, whole-database authenticated rollback still needs an external monotonic witness, and publisher key revocation across Core workers still needs coordinated shared state.
- The admin console never installs a WASM artifact. The host-installed Runner and progressive MCP tool catalog remain separate opt-in workflows.

No merge, release or Portainer rollout occurs.
