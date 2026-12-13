# v10 original source → ONE first-party signed Core + Rust Runner host boot

**This is a nonroot, network-disabled, source-backed preproduction entry
point, NOT a production installer. Do not use on an installed v9/Portainer
machine. Never enable SMTP/IMAP/network or plugin ZIP execution.**

## Why this milestone

The project has verified original v9 DATA+CODE staging, all eight immutable
original SQLite sources, independent rollback, separately signed private
SQLite/blob derivatives, true first-party FileStore/Knowledge/Scheduler
writable Core and original read-only cached mailbox, RS256 JWT/ASGI/FastMCP,
compiled SHA-pinned Wasmtime Runner, own Linux child PID/pidfd/SO_PEERCRED,
single lifecycle and two independent HMAC journals. However tests and
trusted callers still had to assemble each of those steps manually.

`scripts/v10_original_single_host_core_runner_boot.py` now provides a
**single, strictly host-only assembly function** which does all of that in
one operation and returns one typed `OriginalV10CompositeHostBoot`
object. It owns the actual original Core, the exact Rust Runner supervisor
and long-lived service; every operation remains offline and fails closed.

### First boot

The trusted original host supplies the already signed original v9
source-migration object and independent original rollback, private
blob derivative proof, original Core settings, signed Access session
bridge and first-party FileStore/Core gateway factory, host-approved
owner/project and optionally cached mailbox account map, original TLS
certificate/key paths and the source-compiled SHA256-pinned Rust Runner.

Before any private first-party Core constructor is invoked the
composite host validates:

- Explicit nonroot Linux, `POSTMASTER_V10_DEV_ONLY=1` and
  `POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1`, single `lo` network
  interface only, absent Docker socket and `/data` live mount.
- No environment SMTP/IMAP credentials or Cloudflare Access
  provider keys. No public socket, email sender, scheduler worker,
  guest ZIP or WASM installer is part of the factory.
- Exact original nine-service v9 immutable source owner PID, source
  audit and bytes, and exact original staging workspace.
- Separate candidate private eight-DB root, StoredFile blob root,
  HMAC clean-generation journal and independently keyed HMAC
  **host HEAD** journal under that same verified workspace. All
  host keys, including optional source Knowledge/Scheduler event
  HMAC keys, must be independent.
- Exact signer-verified original first-party Core/JWT/ASGI/FastMCP
  construction, SAME Core owner PID and original kernel flock
  leases BEFORE the original one-process Rust Runner supervisor
  and continuous service become eligible to start.

The actual live child Runner starts before original first-party
TLS/SDK fork-denial fencing, and the original signed Core/MCP
admission is coupled to Runner health for every request.

### Healthy stop and new source-pinned generation

An authorized host-only `request_shutdown_by_host("operator")`
drains actual Uvicorn/SDK, then checkpoints and HMAC-seals all
eight real private SQLite databases and content-addressed blobs
BEFORE releasing the same two exclusive kernel locks. The
independently signed host HEAD is appended under those locks and
the Rust child is reaped. The host retains both receipt SHA and
the exact witness generation index OUTSIDE guest/tool state.

On a later new **source-mounted** boot, the trusted host first
loads a one-use `OriginalV10CleanGeneration` through the separate
HMAC-authenticated `load_original_v10_host_witness_bound_generation_by_host`
function. It supplies explicit original source, exact generation
SHA/index and externally retained host HEAD SHA/index. If there is
no independent host HEAD guard, an unrelated source, a reused proof,
or a mismatch in original candidate/journal/key, the composite
factory refuses BEFORE new private first-party constructors.

No highest-filename scanning, automatic stale witness detection
bypass, unsealed power-loss auto-repair, SMTP resend or
unsupervised restart is allowed.

### Two original nine-service OCI checks

The full original nonroot `--network=none` source-backed suite
increases from **146 to 148 zero-skip cases** with:

1. TRUE original v9 source staged before any first-party clone,
   **one host factory** producing original signed JWT/ASGI/FastMCP
   FileStore+Knowledge+Scheduler and one source-compiled pinned Rust
   Runner live TLS service; real authenticated MCP FileStore,
   Knowledge and manually approved reminder writes; trusted host
   clean-stop with source-bound HMAC generation 1 and independent
   host HEAD 1; exact externally pinned witness recovery into a
   second REAL original signed Core+Rust service; readback of all
   original private writes and clean second generation/HEAD 2.
2. Fail-closed refusal of duplicate host/core signing HMAC keys,
   attacker-supplied previous witness for a supposed new first
   boot, and SMTP provider environment injection, while the
   already authorized original Core remains alive and all immutable
   original v9 source data/rollback remain unchanged.

Every earlier mandatory original v9 mail hold/no-repeat SMTP
simulation, private FileStore/Knowledge/Scheduler native event,
metadata-only plugin tool discovery, signed loopback MCP and
real Wasmtime Runner/kernel SIGKILL test continues to run.

### Not yet a deployable service or migration

A real trusted signed v10 OCI publisher, immutable artifact
provenance, global original v9 writer stop/no-restart fence,
external **monotonic expected HEAD** retained separately from the
whole host storage, lossless upgrade/fresh installation, exact
SMTP `sending`/`in_doubt` cross-DB reconciliation, final
plugin permission execution broker and production Compose + rollback
controller still remain release blockers. There is NO production CLI,
Portainer stack, hardware-rooted monotonic HEAD, real SMTP/IMAP
provider, autonomous worker or community plugin invocation.

`production_ready=false`, `live_cutover_authorized=false`.
The original installed v9 is not touched or restarted.
