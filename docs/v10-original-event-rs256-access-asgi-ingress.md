# Original v10 Core event owner review — real signed RS256 JWT ASGI admission

**OSS development only, no production binding, listener, online auth fetch,
live v9 data, released OCI publisher or automatically started guest.**

## Why the WSGI identity alone was insufficient

The original Core WSGI owner event quarantine UI (#399) already validates
the current HMAC source event and the original Core actor session, and
requires two independent signed POST confirmations. But the WSGI callable
receives its authenticated owner from the trusted host layer: previous
tests did not demonstrate how the exact actor/session are created
independently from HTTP headers or plugins.

The new opt-in OriginalCoreEventReviewJWTASGIV10 is an isolated strict
ASGI adapter that only exposes these paths:

- GET /v10/core-event-review: original logged-in source-owner inventory.
- POST /v10/core-event-review/stage: session/tenant/Origin/CSRF
  confirmed first action; creates short-lived HMAC review intent.
- POST /v10/core-event-review/confirm: same signed JWT+Core session,
  second confirmation and terminal operator_review WAL seal.

All other requests receive empty 404 without handing request data to
the WSGI or loading plugin source.

## Actual independent identity chain

For every request, the trusted host-provisioned CloudflareAccessVerifier
cryptographically verifies the complete signed RS256 JWT with trusted
issuer, audience, pinned JWKS, key ID, subject, app type, not-before,
issued-at and expiry checks. CoreAccessSessionBridge then resolves
the subject through the independently supplied host tenant mapping
and binds the signed token fingerprint to exactly one revocable
CoreAuthorityLedger session in real SQLite.

Only the resulting verified CoreRequestIdentity is used to inject the
typed AuthenticatedCoreEventReviewOwner into WSGI. No HTTP-provided
user ID, display email, tenant, session, resource or custom "owner"
header is trusted. The JWT is reverified AFTER the awaited WSGI
handler: a revocation/identity change mid-flight discards the original
response. Raw JWT/session secrets are never included in HTML or event
journals.

## HTTP and browser boundary

The adapter accepts only an ASGI HTTPS request with an exact loopback
Host, canonical route bytes, no root_path/query, bounded number and
size of unique ASCII headers, and no Forwarded/x-forwarded-host,
transfer-encoding, connection/hop-by-hop, control-character or duplicate
header smuggling. It rejects missing/invalid signed JWT before reading
any POST payload. Bodies must have exact bounded Content-Length and
exact form content type; only the underlying owner WSGI parses exact
form keys without duplicates and verifies the HMAC session/tenant/
Origin CSRF proof.

Response headers/body are strictly bounded, exactly one WSGI response
must be produced, no cookie or redirect can be inserted, and a live
JWT is rechecked before releasing owner data. Owner page CSP, no-store,
frame denial, HSTS and referrer protections are preserved.

## Concrete source-backed CI

A new mandatory no-skip workflow uses short-lived **actual 2048-bit RSA
private signing keys generated in memory**, trusted public JWKS and
real Core SQLite sessions, HMAC original source event and terminal
handoff. Fifteen real JWT→Core session→ASGI→WSGI test cases cover:
signed original owner GET, two real signed POSTs to permanently
quarantine a disabled plugin, missing/forged RSA keys, HS256/kid
confusion, issuer/audience/tenant substitution, duplicate/forwarded
headers, non-HTTPS/ambiguous path, cross-site POST, invalid signed
review intent/CSRF, revoked Core session between POSTs, repeated
confirmation, fabricated owner header, unexpected routes and body
limits. It also reruns the original 55 WSGI/owner-HMAC/event-replay
regressions and original RS256 Access verifier tests.

The entire path remains **provider-neutral** and only reduces authority
on an existing uncertain event. It does NOT resend, acknowledge provider
acceptance, run Wasmtime or restore a disabled plugin.

## Explicit nonclaims and outstanding release blockers

The ASGI scope's scheme=https is a **trusted runtime declaration, not
cryptographic proof of TLS on a socket**. A separate supervised,
loopback-restricted TLS server must be wired with pinned private
certificate/key ownership and transparent reverse-proxy policies,
and MUST be tested on a real TLS connection before production.

Server startup/port isolation, a publisher-signed complete v10 OCI,
typed effectful signed WIT imports, arbitrary plugin delivery,
durable provider-side acceptance, original DATA+CODE migration of
every v9 service, operator-approved rollback and a safe shared
release channel are still required. No v9 machine/Portainer deployment,
no production Core routes and no main merge are authorized by
this development milestone.
