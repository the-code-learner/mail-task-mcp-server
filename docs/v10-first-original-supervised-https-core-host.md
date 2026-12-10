# Original v10: supervised live HTTPS Core host primitive, source-backed OCI only

**OSS PREPRODUCTION DRAFT — no operator deployment, no v9 data, no Portainer.**
Stacked on #368 stateful offline Compose first install/upgrade/rollback, #367
local durable signed OCI floor, #366 real SIGKILL staging and #365 full signed
source-built OCI byte pairing.

## Why this changes the runtime rather than merely another synthetic fixture

The original source already contains the real `Starlette`/
`MCPServer`/Access-JWT/Core services assembly and a source-backed eight-service
readiness policy. Previous integration probes booted Uvicorn directly inside
CI test functions. There was **not a reusable, guarded HTTPS Core host** that
can be invoked by the eventual installed Core supervisor independently of
test-specific host orchestration.

`src/postmaster/core_v10_supervised_https_host.py` now exposes
`OriginalV10LoopbackHTTPSHost` with independently injected and already
source-verified real Core application, original `CoreV10LiveFileMcpReadiness`,
original MCP server, first-party FileStore signed JWT tool, and original
signed browser. It refuses to start any unrelated or incomplete ASGI app.
A complete signed service graph must already have been constructed by a
trusted Core bootstrap: the network host **does not** generate permissions,
materialize user data, install plugins, start send workers or bypass original
Cloudflare Access JWT.

- Explicit developer opt-in, nonroot UID, no external Docker network
  interface besides `lo`, no live `/data`, Docker socket or provider
  SMTP/IMAP/Access secrets.
- Strict owned 0600 certificate/key files in a private 0700 direct child
  of /tmp, no symlinks, no caller-selected public TCP address.
- Creates one real AF_INET listening socket bound to **127.0.0.1:0**,
  exactly once, **before** creating Uvicorn; supplies that pre-opened socket
  to the real Uvicorn server. Proxy headers disabled, no reload, one
  worker, TLS always required, FastMCP session-manager ASGI lifespan
  completed before host reports ready.
- Verifies original eight-service source-backed readiness, knowledge and
  broker parity, and that SMTP/plugin worker execution is still unauthorized.
- Bounded async `start()` and `stop()`; stop drains Uvicorn/FastMCP and
  checks that the original source state machine revokes readiness.
  Reports explicitly `full_v10_daemon_operational=false`.
- TEN mandatory real HTTP/TLS tests through the original 8-service Core
  and official MCP v2 SDK: signed JWT browser + MCP calls succeed over
  real encrypted TCP, absent/spoofed JWT/Host denied with 403,
  original scheduler tamper revokes ingress to 503, duplicate startup
  denied, key/certificate mode and symlink denied, foreign interfaces
  rejected, foreign ASGI app rejected and SMTP environment blocked.
  Original frozen v9 source and encryption-key fixtures remain unchanged.
- Eight host-side independent source/wiring audits run before the actual
  OCI Docker build. Ten tests must run zero-skip inside the same
  source/Git/SHA/Ed25519-audited, delete/reimported original OCI image
  with UID/GID65532, readonly root, `network=none`, zero mounts/ports.

## Still incomplete for real installation

This is **one reusable runtime component**, not a full service launch path
or a production-capable daemon. The original Core source-backed app still
comes from an explicit signed development assembly and is tested with
disposable fixture accounts, scheduled mail, JWT and ephemeral TLS. Real
upstream Access JWKS, persistent customer credentials/volumes, independent
TLS/public ingress, active mail scheduler, origin-isolated provider egress,
and a production broker/Runner launch plan remain unimplemented here.

The original Rust Runner's `SO_PEERCRED` **UID + exact parent PID** check
cannot be replaced by a simple shared Docker-volume socket when moving the
Runner into another container: that would silently weaken authorization.
For now it remains an independently sandboxed immediate Core child
process. Future cross-container Runner requires a genuine cryptographically
authenticated and replay-protected broker identity protocol; this change
does NOT enable one.

Every output keeps `production_ready=false` and
`live_cutover_authorized=false`. Nothing changes on an existing v9
machine or publishes a v10 release.
