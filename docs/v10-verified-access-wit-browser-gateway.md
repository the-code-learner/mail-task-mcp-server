# Postmaster MCP v10 OSS — Verified Access WSGI gateway for signed plugin administration and owner consent

**Isolated opt-in development-only gateway, stacked on PR #197.** No production v9 WebGUI/MCP/mail/Portainer route is added, no release, no merge.

## Previous gap

PRs #191–#197 implemented actual independent signed publisher administration, granular owner permissions and a Rust/Wasmtime end-to-end execution path. Both real HTML/WSGI interfaces deliberately required a **trusted authentication callback**, which earlier tests injected from a host fixture. A signed contract or a browser header alone is not an authenticated user.

The existing opt-in v10 `CloudflareAccessVerifier` and `CoreAccessSessionBridge` already verify Cloudflare Access JWT **locally with pinned host-provisioned RSA JWKS**, exact RS256 algorithm, team issuer, application audience, timestamps, `type=app`, signed subject and a host-provisioned subject-to-tenant mapping. The bridge binds the signed token fingerprint to **one original Core Authority Ledger session**, with local explicit logout/revocation. This PR links that already available verification and original Core session to both signed WIT browser applications.

## Actual optional WSGI integration

`CoreSignedWitAccessGateway` can be manually constructed only with `explicit_development_opt_in=True`, a trusted `CoreAccessSessionBridge`, a paired signed WIT HMAC publisher review ledger, admin review flow and original resource-owner consent flow. It rejects mismatched Core authorities, policies or reviewers, and requires independently provisioned 32-byte admin/owner CSRF keys.

It routes only the existing:

- `/admin/v10/wit`: signed publisher administrator console, whose own original allowlist and current Core session check still govern every view/approval/revocation.
- `/owner/v10/wit`: resource owner's per-capability approval and grant revocation console, whose original selected-resource owner ACL, Core session, signing contract and installation generation still govern every action.

There are **no new MCP tools**, no arbitrary plugin HTTP endpoints, and no direct v9 FastAPI/WSGI production registration. Other paths return generic 404, and malformed, double-slash, percent-encoded or script-prefix paths cannot be mistaken for protected routes.

The gateway reads **only** the exact WSGI form `HTTP_CF_ACCESS_JWT_ASSERTION`; it demands one token without folded/duplicate values. It **does not trust** `REMOTE_USER`, `Authorization`, `Cf-Access-Authenticated-User-Email`, `X-User` or `X-Tenant` as proof of identity. The signed JWT is locally verified by the original Core RS256/JWKS verifier and bound to the authoritative tenant and **original revocable Core session**, not merely passed through because a reverse proxy set a header.

The gateway injects an immutable `CoreRequestIdentity` into a copied WSGI environment through an **object-keyed private marker** which HTTP string headers cannot forge. Both downstream pages receive the exact same authenticated caller/session as trusted host callback objects; no global thread-local actor state, plugin-supplied principal or cookie is used to mint grants.

All routes require trusted HTTPS scheme and exact allowed Host. Downstream mutating forms additionally recheck exact `Origin`, host+session-bound CSRF, explicit checkbox, original signed request digest, Core admin/owner authorization and all resource/version fences. The gateway also revalidates the signed Access token and exact bound Core session **after** the page has rendered but **before** sending any private HTML, to avoid returning stale contact IDs following a concurrent logout or JWT expiration.

The gateway buffers at most 512 KiB, disallows downstream `Set-Cookie`, `Location` and transfer-encoding response headers, propagates the pages' existing strict CSP and no-store/no-referrer/anti-framing headers and never echoes JWTs, signed package bytes, contact data or credentials in denial responses.

## Host configuration is still mandatory

The gateway requires **host-controlled** `verified_inventory()`, `trusted_signed_plans(owner)`, and `trusted_resource_selection(caller,verified)` functions. These are NOT constructed from a client form, the JWT's subject or WASM plugin code. A host must derive them from installed, originally verified artifacts and current Core-reviewed publisher/selected-resource policy. The owner UI filters that inventory once more by the original resource-owner ACL.

The original admin allowlist uses the principal ID produced by **the verified Access issuer/subject mapping** (`cf_<hash>`), not an arbitrary supplied email. In an OSS single-person install, the same principal may independently act as admin and owner, but still must complete the original separate publisher and resource consent confirmations. A different tenant, even with a valid signed Access assertion, cannot inherit another tenant's reviewed contracts or selected-grant records.

JWTs are validated on each request. The existing Core session bridge binds the token fingerprint to one revocable local session; **replaying a locally revoked token is denied even while its JWT signature and expiry are valid**. Independent upstream Cloudflare revocation of a token not yet expired requires separate provider revocation awareness or shortened TTL at the edge; there is no remote token introspection here.

**The gateway is NOT automatically mounted.** An operator must first provide real verified Cloudflare team keys/issuer/audience, a trusted subject-to-tenant mapping, actual HTTPS reverse proxy with no direct origin bypass, separate CSRF keys and real plugin/owner inventories. Mere `explicit_development_opt_in=True` is not a production security certification.

## Acceptance

`tests/test_v10_signed_wit_access_gateway.py` creates a real ephemeral 2048-bit RSA key and signs real Cloudflare-form JWT payloads locally, alongside the genuine Ed25519 signed four-slot host-reviewed package and original SQLite resource-owner grant database. It proves:

- Both signed WIT HTML pages use one locally verified JWT and the same original persisted Core session.
- The admin's publisher-review role and the resource owner's selected-resource role remain independent, including a real HTTP grant and revoke.
- Invalid signature, wrong issuer/audience/type/algorithm, expired token, missing JWT, spoofed email/role/actor headers, duplicate header keys, wrong Host/TLS and unsafe path variants deny without leaking selected contacts.
- A valid signed JWT mapped to another project group cannot view either the original tenant's admin contracts or private selected resources.
- Logout revokes the existing Core session, blocking **both** pages even for the same otherwise valid JWT.
- The owner can revoke a previous grant even after the host administrator blocks the original publisher signing key.
- Gateway instantiation refuses implicit activation, shared CSRF secrets or malformed host integration.

Dedicated CI reruns earlier JWT/Access session, WSGI owner consent, publisher admin and scoped grant regression suites.

## Remaining production integration

This is a concrete, real WSGI gateway **ready for integration testing**, not an enabled v10 web server. The same open-source repo intentionally contains no proprietary tenant subscription logic. Installation lifecycle UI, host resource-owner ACL provisioning, proxy TLS/host verification and independently durable signed-policy anti-rollback witness remain separate work. The upstream Cloudflare provisioning/operations and worker deployment also remain outside this PR.

No merge, release or Portainer rollout.
