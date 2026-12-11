# First REAL loopback TLS for original v10 Core event owner review

**Open-source development only; never start on an operator machine
as part of an upgrade and never enable in the existing v9 runtime.**

This closes a specific gap between the signed RS256 Access/JWT
ASGI interface in #400 and a genuine operating-system TLS network
socket. It is not a release, not a generic plugin callback dispatcher
and not yet production-ready.

## Exact trusted flow

The new opt-in OriginalCoreEventOwnerLoopbackTLSV10 owns one
supervised asyncio Uvicorn SSL server on the exact trusted
127.0.0.1:8443 Host:port already used by the original owner WSGI's
CSRF/Origin and by the JWT ASGI adapter. There is NO wildcard bind
or additional mail/MCP/admin/file route, no guest Wasmtime execution,
no external network destinations, no send, no background scheduler.

Startup checks original environment POSTMASTER_V10_DEV_ONLY=1 and
POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1, nonroot POSIX, no mounted /data and no inherited live
mail/cloud credentials. The host never imports, opens or addresses
Docker sockets; an otherwise isolated GitHub-hosted CI runner may
have an unrelated Docker daemon available on its host.
The private certificate and key must be original non-symlinked
owner-0600 single-link files in owner-0700 directories, with
O_NOFOLLOW and original inode/mtime/size revalidation.
The host needs a separately provisioned expected SHA-256 of the
certificate's DER bytes; mismatching public certificate, key or
trust identity is refused before a listener is usable.

An SSLContext with TLS 1.2+ validates the certificate/key pair;
Uvicorn uses the TLS server protocol and disables proxy-header
trust, access logs, server signature headers and auto-reload.
The ASGI application continues to enforce exact local host, RS256
host-trusted issuer/JWKS/audience, a real revocable Core SQLite
session, owner/tenant original HMAC event/attempt, two distinct
Origin+CSRF-protected POSTs and no auto replay.

start() owns the original bound socket and returns only a
restricted diagnostic receipt (actual local port, pinned
certificate digest, no external guest effects, no SMTP, no
Portainer changes). stop() gracefully stops the server and
closes the socket. Nothing starts from a module import.

## Actual independent CI

Ten mandatory source-backed tests generate a disposable
self-signed certificate with explicit 127.0.0.1 IP SAN, owned
private 0600 files, a pinned trust-only client SSLContext and
real RSA-signed synthetic Cloudflare Access JWT. The test
clients perform actual HTTPS requests over TCP 127.0.0.1:8443,
assert TLS 1.2 or newer and full certificate/hostname
verification, then check:

- GET displays only the verified original owner's in_doubt
  event after the original plugin is disabled.
- Two HTTPS signed POSTs create a short-lived HMAC review
  intent and a final one-use operator_review WAL seal.
- Client that does not trust the exact certificate fails the
  TLS handshake before any owner data.
- Missing/rogue JWT signature is refused over an otherwise
  trusted TLS channel.
- Revoked original Core session, cross-origin form and spoofed
  Host are refused without an event replay.
- MCP, mail sender and admin URL paths are not mounted.
- Graceful Core TLS host stop/restart does not transition
  any original in_doubt event back to a runnable attempt.

The workflow additionally reruns 70 original RS256 JWT,
WSGI, HMAC owner consent, real SIGKILL and Core domain event
source tests. No real user volume, OAuth token, Cloudflare
online fetch, SMTP, public DNS or external provider is used.

## Remaining production boundaries

The certificate/key in CI are **ephemeral synthetic fixtures**,
not operator-production provisioned TLS identity. On an
operator system, the runtime must prove network namespace
isolation, certificate key custody, integrated Cgroup/Runner
supervision, Cloudflare issuer/JWKS rotation and trusted
reverse-proxy origin protection with real boundary tests.
This standalone TLS server is still opt-in, not in v9
WebGUI/FastMCP and not authorized as a production v10 route.

Generic signed **effectful** WIT plugins and typed resource
delivery, independent signed OCI publisher and complete
v9 DATA+CODE first install/upgrade/no-loss rollback remain
hard release blockers, tracked in issue #394 and #130.
