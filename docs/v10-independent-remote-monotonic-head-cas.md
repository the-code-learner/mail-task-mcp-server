# v10 Core + Rust: independent signed monotonic generation HEAD authority

**Draft preproduction only — no operator deployment, Portainer, external
provider, SMTP/IMAP, new public service or GitHub Releases.**

## Why the existing local HEAD was insufficient

The real source-derived v9 → v10 Core and source-free v10 first install both
already have independent on-host HMAC-signed generation HEADs. Those prevent a
single overwritten SQLite WAL or stale stage from reopening a clean generation,
but an administrator could rewind **both** the host HMAC journal and the
private Core data to matching older snapshots. A second trust domain must
reject that matched old state before writable Core construction.

## New actual protocol and lifecycle

A separately executed Linux UID65532 authority owns its **own** 0700 private
directory with a 0600 SQLite FULL-sync WAL; neither original source nor
Postmaster Core/Runner mounts are attached. Its Ed25519 signing secret is
generated and held by the service operator, and not passed to Core, plugins,
WebGUI, MCP, source backups or the old v9 updater.

The host-only client authenticates a real TLS connection with its separately
pinned CA and the expected server hostname, supplies a confidential operator
authorization token, and verifies a fresh 256-bit random challenge covered
by the service's **Ed25519 signature**. HTTPS proxies are disabled. The
protocol includes a unique stream identity per install mode and private Core
installation root, exact generation/HEAD, and a SHA256 predecessor checkpoint.

A fully checked server `BEGIN IMMEDIATE` transaction accepts **at most
one** next generation and HEAD per stream, writes and commits the immutable
lineage under SQLite synchronous `FULL`, and signs a receipt only **after**
a successful durable commit. Older or conflicting signed HEADs, stale CAS
checkpoints and concurrent writers are rejected. The client never retries an
uncertain or timed-out commit.

The integrated source-migrated and fresh factories optionally take only a
**trusted host-created** `remote_monotonic_head_client_by_host`, and ONLY
alongside a separately locked local `OriginalOutsideHostHead` or
`FreshOutsideHostHead`. The client stream is derived by the factory from
the canonical verified Core installation root and `fresh` vs `upgrade`,
not from model/plugin/HTTP input. A remote signed predecessor **must match**
the fully HMAC-audited local HEAD before FileStore/Knowledge/Scheduler can
open any writable private original SQLite. During clean TLS+SDK/Rust shutdown,
the host first fsyncs its own signed SQL/blob/Core and outside local HEAD,
then commits the independently signed remote CAS **while both local kernel
writer leases are still held**. If the remote service rejects, stalls,
disconnects or responds ambiguously after local fsync, the runtime returns
NO clean activation receipt and quarantines the candidate: never retry or
auto-replay any mail, extension effect or event.

## What the real CI proves

- SHA256-pinned cryptography+cffi+pycparser Linux CPython 3.12 wheels, source
  py_compile and real nonroot UID65532 Linux execution.
- A separately **spawned OS process** hosts real TLS, an independent
  private SQLite FULL-WAL signer and Ed25519 256-bit challenge receipts.
- Tests exercise valid two-generation remote restart/persistence,
  untrusted operator token, foreign signer, non-CA TLS and plain-HTTP
  refusal, two-client next-generation CAS contention, old or duplicated
  generations, a tampered remote HMAC-independent SQL row and remote
  SIGTERM after local fsync before commitment. The latter denies a clean
  restart; there is no silent fallback to matching local HMAC.
- Both **actual original and fresh local HMAC HEAD** classes invoke the
  same remote protocol, retaining distinct stream identities and keys.
- The full source-built OCI acceptance adds two genuine original
  nine-service v9→v10 source-migrated Core/JWT/TLS/MCP + compiled Rust
  generations, checking the same independently signed remote checkpoint
  in addition to the earlier mandatory local/native event HEAD checks.

## Explicit non-goals and remaining production blockers

The test signer runs in a distinct Linux process but communicates on
`https://localhost` inside networkless disposable CI. This proves an
end-to-end transport/signing/commit protocol, **not** independent physical
deployment. The production operator-controlled networking, pinned off-host
DNS/TLS policy, signer/key isolation, durable off-host backup/integrity,
replica/quorum/TPM or independently monotonic provider, signed release
publisher and exact actual image digest are **not implemented**. Reverting
the *remote service's own* SQLite WAL together with its signing key could
still hide history from an entirely new client. Do not claim production
rollback-resistance without an approved independent service trust policy.

The current candidate OCI entrypoint and Compose are intentionally
nondeployable. Real Portainer orchestrator operation, v9 global writer-stop
and restart fencing, full source DATA+CODE install and no-loss cutover,
unknown-outcome scheduled mail provider reconciliation, arbitrary community
ZIP sandbox and typed effectful WIT remain blocked by
#130/#133/#136/#381/#394/#405.

This implementation never changes `main`, the installed v9,
`postmaster-mcp.yml`, actual volumes, Portainer or the separate WhatsApp
plugin repository.
