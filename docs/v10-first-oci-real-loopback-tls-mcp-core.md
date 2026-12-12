# v10 — actual HTTPS/TCP Uvicorn lifecycle for original eight-service Core in networkless OCI

**OSS developer-only, stacked on #335 → #334 → #333 → #332 → #331 → #330.**
The *actual first-party* Core readiness, JWT bridge, FastMCP SDK,
KnowledgeStore, PermissionBroker, SchedulerEngine, ScheduledEmailService,
MailAccountStore, Analytics and Tracking are used — not rewritten as dummy
network mocks. This image still refuses production startup.

## Why this test is different

The previous CI passed the full original eight-service **ASGI lifespan**
using httpx ASGITransport (in-process) and independently proved real original
Core kernel seccomp+Landlock. However, in-memory ASGI testing did **not**
prove a genuine **Uvicorn listener** could accept real HTTP/TLS bytes, that
its certificate/hostname is checked, or that its signed original MCP SDK
remains functional through a real network stack and shutdown sequence.

The new strictly opt-in `--ci-real-loopback-https` creates an ephemeral
ECDSA P-256 self-signed **CI root CA** and separate server leaf certificate,
signed by the root and valid ONLY for `127.0.0.1` with an X.509 IP
subjectAltName and 30-minute lifetime. The private key files are created
with `O_CREAT|O_EXCL|O_NOFOLLOW` in the container's *private /tmp*, owner
UID 65532, mode 0600. The Core starts the actual `uvicorn.Server.serve()`
with its original Starlette + FastMCP ASGI app, directly binding
**IPv4 LOOPBACK `127.0.0.1` port 0** (kernel chooses one private port).
Proxy forwarding and uvicorn access logs are disabled. The original Core
public Host header remains `core-v10.example.test`, while the encrypted
TCP transport validates an actual certificate issued for the local IP;
these are separate trust concerns.

Actual `httpx.AsyncClient` then sends encrypted TLS1.2+ HTTP to the
ephemeral listener with a verified CA, hostname-checking enabled and no
proxy or external network route. The test verifies:

- **200**: Original signed JWT authenticates the real Core browser Files GET.
- **200**: Original first-party MCP SDK FileStore list JSON-RPC is serviced
  through Uvicorn's real HTTPS network ingress.
- **403**: A signed MCP FileStore delete request is refused without an
  independent Core approval.
- **403**: A browser GET with no valid Access JWT is refused.
- **403**: An otherwise authorized bearer but invalid HTTP Host header
  is refused.
- **503**: Mutating ONLY synthetic candidate scheduler SQLite job state
  to `sending` revokes original eight-service Core HTTPS readiness,
  and no SMTP/scheduler worker executes.
- Three separate real Uvicorn listener lifecycles: **two** full
  authenticated reads, revocation checks and graceful service shutdowns,
  then one fresh app with deliberate scheduled-email-state tamper.
  Total **16 genuine encrypted network requests**.
- Original frozen v9 source databases, original file bytes, crypto keys,
  signed sessions and mail queues preserved; every resource and ASGI
  lifespan closed after server shutdown. No hosted port publication.

This is the same offline-built source-locked Python3.12.16/66
SHA-256-pinned-wheels + real Rust/Wasmtime/128-locked-crate OCI that
previously passed 125 original signed WASM WIT/plugin owner grants and
70 original v9 migration cases; all those gates are rerun before the
real TLS network acceptance.

## Security scope and release blockers

The sixth isolated OCI is `--init --network=none --read-only
--cap-drop=ALL --security-opt=no-new-privileges:true`, UID 65532,
bounded CPU/memory/PIDs, only a private tmpfs, **zero mounts** and
**zero host ports published**. Docker inspect verifies the socket isn't
forwarded to the GitHub host or the internet. This is a practical
intermediate deployment integration test, **NOT** the production network
architecture: the real original kernel profile added by #333 for the
eight-service Core deliberately blocks all IPv4 sockets, so the real HTTPS
listener runs in another isolated container with Docker network=none,
rather than pretending a restricted Core could open a public port.
A reviewed future production ingress proxy must terminate TLS in a
separate ingress process, route only to a signed/authorized Core IPC
endpoint and maintain all kernel and AppAuth fences.

No live customer mail accounts, SMTP/IMAP, tracking clicks, production
Portainer, external Cloudflare Access, real user v9 volume, image publishing,
installer or unattended scheduler jobs are accessible.

**Green CI does not authorize cutover**. Receipt flags remain:
`tls_ingress_for_public_production_hostname_verified=false`,
`full_v10_daemon_operational=false`,
`external_smtp_imap_verified=false`,
`actual_customer_v9_data_loaded=false`,
`production_ready=false`, `live_cutover_authorized=false`.

Complete release still needs a source-signed runtime supervisor, external
TLS ingress/Access policy, production email/scheduler worker fencing,
full guest Runner cgroup/namespace attestation, first-install and update
orchestrator, operator-approved live migration and rollback and independent
upstream OCI publisher provenance.
