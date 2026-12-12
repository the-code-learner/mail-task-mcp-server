# Original v10: Linux Core-parent SIGKILL must kill the exact Rust Runner

**OSS PREPRODUCTION DRAFT**, stacked on #371's unified real
HTTPS Core + Rust Runner supervisor. No operator secrets, live v9
volumes, Portainer, actual mail sends, public listener or cutover.

## Why the existing supervisor does not suffice

The source-backed single-process v10 Core supervisor already
watches Runner PIDFD, socket ownership, Core HTTPS/Uvicorn and
readiness, and revokes Core HTTP/MCP access synchronously with a
503 if Runner dies. But when the **Core Python process itself**
receives an uncatchable `SIGKILL`, its Python monitor and
`finally` blocks cannot run. A normally started Rust child might
survive as an orphan, retain stale state and outlive its original
owner. This is not a theoretical software-cleanup path: only
the Linux kernel can guarantee a death fence after SIGKILL.

## Enforced, reviewed strict original Runner mode

`plugin-runner/src/main.rs` adds a **distinct,
development-only** `--ipc-parent-fenced-smoke` command.
The actual trusted `OriginalV10CoreRunnerProcessHost` now
**always uses this strict command** and explicitly supplies its
own Linux `os.getpid()` as the child-only
`POSTMASTER_V10_CORE_PARENT_PID` marker. No MCP/client/guest
or external request controls that marker.

Before loading/instantiating any signed Wasmtime guest fixture,
the Rust child calls the existing original
`parent_liveness_v10::arm_core_parent_from_host`:

1. Require a canonical strictly positive numeric parent marker.
2. Compare the trusted expected PID to actual Linux `getppid()`
   (reject orphaned or mis-parented child).
3. Arm `PR_SET_PDEATHSIG(SIGKILL)` in the kernel.
4. Recheck `getppid()` and `PR_GET_PDEATHSIG` immediately,
   closing the parent-exited-before-arming race.
5. Assemble the bounded original signed WIT fixture and check
   parent+armed death signal **again**, before accepting
   any UDS bytes.

Separately, the original Rust `SO_PEERCRED` still authenticates
both UID and exact PID on each accepted IPC connection, Python
Core checks the actual Rust UID+PID before sending bytes, and
its pidfd pins the Rust child incarnation. The older,
unpromoted `--ipc-smoke` CLI remains available only to
source-locked isolated historical development tests; the
reusable Core process host cannot fall back to it.

## Genuine Linux kernel proof, not mocked termination

`tests/test_v10_actual_original_core_parent_sigkill.py`
contains four mandatory nonroot OS cases:

- No Core parent marker → new strict Rust mode rejects
  without binding a socket.
- Forged Core PID → rejects before loading Wasmtime/IPC.
- Noncanonical zero-prefixed marker → rejects.
- The CI-only parent process forks a **separate genuine Python
  Core subprocess**. That process constructs the real verified
  Rust Runner host, which spawns the actual compiled and
  source-pinned Wasmtime ELF, verifies its Linux pidfd,
  and opens the real private 0600 UDS. The original CI test
  process records the Rust PID plus its kernel
  `/proc/PID/stat` starttime, sends an **actual kernel
  `SIGKILL`** to the Python Core parent, and checks that
  the exact previous Rust child is physically dead/zombie,
  not a live orphan or recycled PID. Any surviving stale UDS
  must refuse new connections. The disposable Rust child is
  forcibly cleaned if the kernel invariant fails, so a failed
  test never leaves a CI orphan alive.

Six static source/CI gates independently assert startup
ordering, strict marker, original kernel PID binding, four
real cases and the zero-network original OCI run. All tests
are mandatory zero-skip in the independently built, signed,
deleted/reimported original OCI image, UID65532,
`network=none`, readonly root, no mounts, host ports,
Docker socket, mail providers or real user v9 data. All
preceding original Core HTTPS, Runner, SMTP WAL non-replay,
five-stage persistent Compose, migration/rollback and
signed OCI regressions are still mandatory.

## Production integration remains prohibited

This establishes an important **kernel lifecycle invariant**
for the original development-only Core parent and Rust
Wasmtime Runner, not an installed unlimited plugin daemon.
There is no production outside network egress broker,
release installer, full real user migration adapter, public
Access/JWKS ingress or supported deployment controller.
Receipts still say `full_v10_daemon_operational=false`,
`production_ready=false`, `live_cutover_authorized=false`.
Nothing here activates, upgrades, or changes the live v9.
