# True long-lived v10 original signed writable Core + Rust Runner service

**Preproduction-only**. This is a true continuously running service
lifetime over an actual original nine-service v9→v10 source-staged
candidate. It is **not** a production daemon, installer or invitation to
replace an operating v9 Portainer stack.

Previous PR #456 built the first trusted single owning process with a
source-signed writable Core, three original private first-party SQLite
domains, independently approved read-only mailbox cache, actual
loopback TLS/RS256 JWT/FastMCP SDK and source-compiled SHA-pinned
Rust/Wasmtime Runner as the exact Linux kernel Core child. #455 added
an independently keyed HMAC host HEAD over clean source-bound recovery
generations. #458 added a host-only WIT synthetic one-use after-commit
event demonstration using the same actual Runner and real Core
authorization broker.

## What is new

`OriginalV10MutableCoreRunnerServiceLifetime` in
`scripts/v10_original_mutable_core_runner_long_lived_service.py`:

- Runs a **one-use active asyncio server**, rather than starting and
  immediately shutting down a bounded smoke probe.
- Uses the original source-authenticated writable Core and SAME
  supervised kernel-child compiled Wasmtime Runner, with one real
  loopback TLS listener and signed MCP. Start returns only after
  Runner WIT smoke and authenticated HTTPS readiness.
- Stays active until a strictly host-owned stop request, OS
  `SIGTERM`/`SIGINT` (when explicitly registered in the main thread),
  actual Runner/pidfd/socket failure or TLS/source-integrity failure.
  No MCP/WebGUI/plugin endpoint controls service shutdown.
- On actual clean owner stop, first drains Uvicorn/SDK and all
  first-party SQL writers with Rust process still alive, then
  HMAC-seals original eight candidate private SQLite/blob physical
  bytes and appends the separately signed host HEAD while the two
  original kernel locks remain held, then closes the Core and reaps
  the Rust child. Returns BOTH verified exact SHA receipts.
- If the Runner dies, the server exits unexpectedly or the coroutine
  is cancelled, **revokes all new JWT/MCP ingress and refuses a
  false clean HMAC seal**, but still drains/reaps/relinquishes kernel
  locks when safe. No automatic replay, untrusted restart, background
  SMTP or scheduler worker.
- The one-use service refuses a second `serve()` call even after
  normal return, so no reset to an older generation is possible.
- `production_ready=false`, `live_cutover_authorized=false`
  are mandatory in every successfully returned receipt.

## Exact real source integration acceptance

THREE mandatory nonroot/network-disabled original nine-service v9
source tests, stacked alongside the existing original Rust,
eight-private-SQLite, SMTP no-replay, signed JWT/TLS and rollback CI:

1. Genuine long-lived live signed HTTPS/FastMCP/MCP SDK FileStore,
   Knowledge and manually approved Scheduler project writes with a
   compiled Wasmtime child, trusted `SIGTERM`-reason host shutdown,
   full Uvicorn drain and both clean HMAC/host-HEAD receipts, then
   a separate new original v9-derived Core recovery with exact
   StoredFile content and Knowledge persistence.
2. Actual child `SIGKILL` **while** the service is alive: no
   `clean_generation_receipt` or `clean_host_witness_receipt`,
   no automatic restart, complete Runner reap/lease cleanup and
   source-v9 byte equality.
3. An actual live service coroutine cancellation is a **fault**:
   stop and reap the child, refuse both HMAC receipts, preserve
   original v9 source/backup/rollback byte-for-byte, and never
   silently resume email.

Original strict source-staged acceptance grows from **135 to 138
zero-skip test cases**; every other previously mandatory v10 OCI
test remains required.

## Not yet an installable v10

A deliberately reviewed host factory must still assemble the
signed real original v9-derived Core and private secrets before this
service runs; this entrypoint does not expose a production CLI,
container health probe, systemd/Portainer install stack, signed
image download, policy changes or public listener. The original
first-party migrations to v10 extension event hooks remain incomplete.
No automatically activated real SMTP/IMAP, cloud provider egress,
custom ZIP plugins, arbitrary WIT, dynamic MCP UI, or v9 rollback
auto-mail-worker is enabled.

End-to-end operator-host quiescence, external **monotonic** expected
host HEAD, unsealed power-loss recovery, actual cross-DB scheduled
email `sending`/SMTP `in_doubt` reconciliation and full lossless
v9→v10 cutover/rollback are still mandatory release blockers.

Do not deploy to working v9 or describe this service as production-ready.
