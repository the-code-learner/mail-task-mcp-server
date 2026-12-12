# Original v10: Core-parent-attested Rust Runner reusable process host

**OSS PREPRODUCTION DRAFT. No operator machine, live v9 state, provider
credentials or production release.** Stacked after #369's real reusable
HTTPS Core host and #368 stateful offline Docker Compose migration.

## Runtime component implemented

The existing original Rust `plugin-runner/src/ipc.rs` deliberately refuses
any client whose kernel `SO_PEERCRED` **UID + exact PID** do not match the
verified parent that directly spawned the Runner. The Python Core
`RunnerProbeClient` checks the same Rust process UID/PID before sending
the first request. Earlier integration tests independently launched this
Runner using ad-hoc `subprocess.Popen`, but no reusable first-party Core
Runner **process host lifecycle** existed for the eventual installer.

`src/postmaster/plugin_runner_process_host_v10.py` now provides
`OriginalV10CoreRunnerProcessHost` with:

- Only host-injected, immutable/owned mode-0500 original Rust Wasmtime ELF
  whose exact bytes match an externally trusted SHA256 before and again
  after the process has opened its socket. No PATH lookup or unverified
  binary, writable executable or symlink is accepted.
- Private absolute owned directory under /tmp, mode 0700, one uniquely
  named socket mode 0600 owned by the Core uid. Refuses stale file or
  socket names, symlinks, world-readable directories and all unreviewed
  second bind paths.
- A mandatory Linux `pidfd_open` pins the exact child incarnation
  in addition to original UID/PID SO_PEERCRED; a recycled numeric PID
  cannot silently resurrect the trusted Rust process. The pidfd is
  closed after the original child is reaped, and no UID-only fallback exists.
- Strict trusted Core parent marker `POSTMASTER_V10_CORE_PARENT_PID`
  is injected by the original Python parent, and Rust must enter
  `--ipc-parent-fenced-smoke` (not the older developer-only bounded
  `--ipc-smoke`). Before Wasmtime loads, Rust checks the exact canonical
  parent marker against Linux `getppid`, arms kernel
  `PR_SET_PDEATHSIG(SIGKILL)`, and checks the parent and armed signal
  again after loading fixtures. A sudden Core SIGKILL therefore cannot
  leave an orphaned Rust Runner executing outside Core authority.
- Genuine kernel child launched by `subprocess.Popen` with the fixed
  `--ipc-smoke` argv, bounded 1–16 calls, nonroot identity, a minimal
  allowlisted environment and closed inherited descriptors. The actual
  Rust parent-death policy and peer PID check remain **UNCHANGED**.
  No shell, network, Docker socket, `/data` or provider credentials.
- `probe()` uses the real source-backed `RunnerProbeClient`, pins
  `expected_runner_pid` to the actual spawned child, requires a verified
  signed artifact identity and sends no application data before peer
  attestation. Plugin owner/resource ACL grants remain an independent
  Core broker responsibility; the transport does not create grants.
- Bounded terminate/reap/kill and no automatic restart of stale socket
  paths after a real SIGKILL. A crash requires a **new independently
  authorized process incarnation and private socket directory**.
  Both startup and tests refuse duplicate Core host launches.

Thirteen mandatory actual compiled Rust Wasmtime + kernel parent-PID IPC
tests in the source-built, OCI SHA-audited/reimported, readonly,
`network=none`, UID65532 Docker image: valid original broker probe;
wrong binary/version; forged signed artifact hash; a completely
independent Linux process under the SAME UID denied
`unauthorized_peer` **before** JSON; exact ELF digest and permissions;
symlink/mode 0755 attacks; missing opt-in; unbounded connections;
duplicate startup; forbidden SMTP env; real SIGKILL then stale-socket
reuse denial. Nine separate host-source gating tests assert original
Rust peer UID+PID checks, the immutable ELF SHA and container policy.

## Production integration boundary

This process host **does not** install new WASM components, exercise
arbitrary external provider network requests, grant tenant/project
permissions or invoke a real SMTP scheduler. It preserves the
immediate-Core-parent Rust PID contract and is currently restricted to
the Rust original `--ipc-smoke` mode with synthetic signed fixtures.
A production plugin worker requires signed artifact installation,
enforced resource grants, a restart generation controller and an
operator-approved external egress broker; those are not implemented
by this PR. No insecure cross-container Runner socket fallback is added.

All evidence is `production_ready=false`,
`full_v10_daemon_operational=false`,
`live_cutover_authorized=false`. v9 remains untouched.
