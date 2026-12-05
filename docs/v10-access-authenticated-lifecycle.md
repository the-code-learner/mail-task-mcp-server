# Postmaster v10 — verified Access identity and persisted plugin lifecycle

**Development-only stacked draft** over PR #151, #150, #149 and #148. Nothing in the running v9 WebGUI/MCP, Portainer Compose/YAML, production contacts or host deployment is modified.

## Why this stage

The existing server.py states that v9 WebGUI/MCP authentication is delegated to Cloudflare Access at the edge, with no per-request origin-side verification of a Postmaster user. A Cloudflare Tunnel or the presence of a user-email header alone does **not** establish identity. Cloudflare's documented validation requires verifying the Cf-Access-Jwt-Assertion JWT signature, configured team issuer, application audience and time claims:

- https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/application-token/
- https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/

## Implemented — host opt-in, not attached to live routes

**Cryptographic application-token verification.** The new plugin_access_jwt_v10.py locally validates RS256 signatures against an administrator-supplied Cloudflare team JWKS (RSA key size 2048–4096 bits and exponent 65537, unique kid), exact configured issuer/audience, app token type, sub, exp/iat/nbf and bounded JWT size. Key selection and issuer cannot be overridden by guest payloads, unverified JWT claims, email headers or runtime user input. An authenticated subject is mapped to a Core tenant **by a trusted host callback**, not by a JWT-supplied tenant.

**Revocable session binding.** The CoreAccessSessionBridge converts the verified identity into a TrustedCaller and a host-only revocable Core session. The ledger persists only a SHA-256 token fingerprint, not the raw Access JWT. Repeated signed JWTs bind to exactly one session even with concurrent requests. Local logout revocation blocks replay of that token even if its signature remains valid; a new signed Access JWT creates a new login. Local session expiry is bounded to 24 hours and cannot exceed the JWT's own expiry. Tokens with longer Access lifetime need refresh/re-login when this limit is reached.

**Persisted-first plugin lifecycle.** CorePluginLifecycle requires a verified artifact, explicit host approval and a trusted Runner-ready callback. It commits activation, upgrade, disable or remove state to CoreAuthorityLedger **before** projecting tool catalog entries, event/UI extension contributions or Runner retirement. Failing to retire an actual guest is an explicit incomplete projection, not permission to keep running Core effects. The metadata catalog and extension registry gain optional persisted-installation guards; in protected deployments these guards hide stale entries after a crash, on disable or during replacement. Old digest permissions are revoked in the same ledger transaction as disable/remove/update and are never silently transferred to newer code.

**Durable audit.** Installation activate, disable and remove events have an audit row in the same SQLite transaction as installation state. Automatic grant revocations produce matching Permission Broker audit entries. The old artifact cannot disable the new generation.

## Verification coverage

The new tests generate locally signed RSA JWTs (no real user credentials, network or live Cloudflare token). They exercise issuer/audience/alg/key errors, tampered signatures, forged email-only headers, not-before/expiry, tenant isolation, concurrent token binding, logout and no token reuse. Lifecycle tests use a real SQLite broker plus progressive ToolCatalog and SurfaceRegistry, checking old grant invalidation, update, disable/remove, stale metadata after simulated crash, post-disable discovery suppression, unprepared Runner rejection, publication rollback and in-flight queued calls.

Prior actor ACL/session/installation fencing, atomic grant fencing and real Rust/Wasmtime WIT end-to-end suites remain required regression checks.

## Production prerequisites and security gaps

1. **No live HTTP/MCP auth wiring yet.** The new verifier is opt-in. The production integration must use the actual trusted ASGI request, approved Cloudflare issuer/audience, provisioned JWKS and a Core tenant mapping. A signed Access JWT is not necessarily the MCP client's OAuth credential; independent authenticated MCP auth support is still needed.
2. **JWKS refresh/key rotation remain host-managed.** No arbitrary request-supplied URL fetch is allowed. Production needs a bounded HTTPS refresh against the fixed trusted Cloudflare team domain, caching valid current+previous keys and failing closed on fetch errors.
3. **No dynamic signed WASM installer.** Runner readiness in tests is a host-injected synthetic callback. The Rust Runner still uses fixed development WIT fixtures, not arbitrary independently signed plugin releases.
4. **No grant-level multi-tenant namespace yet.** The existing Permission Broker grants use plugin ID + artifact digest, not tenant/installation. Catalog visibility is scoped to the tenant, but this alone is insufficient to enable identical code in multiple isolated tenants safely. The grant store must evolve before production multi-tenant activation.
5. The SQLite rollback-journal fence covers authority rows within the same local ledger only. External HTTP/OAuth/WebSockets, distributed stores, WAL-backed Core tables, session revocation at the Cloudflare IdP and in-memory-only lifecycle paths need separate coordinated cancellation/fencing.
6. No WebGUI plugin manager, Android-like permission prompts, automatic Core event bus, installer trust store, real Core contact migration or final Portainer single-YAML deployment is activated.

**Do not merge/deploy this draft as finished security.** It does not change installed v9 releases, production secrets, user mail or Portainer configuration.
