# v10 OSS — Linux cgroup v2 admission gate for a signed Rust Runner

**Development-only stacked draft after PR #165. Not wired to the deployed Core.**

## Threat model and placement

A WASM guest must not be sent to a Rust Runner until the worker PID has been placed into a separately delegated Linux cgroup v2 with strict memory/CPU/process budgets. The current external launcher creates the child with `stdin=PIPE`; because the Rust loader waits to receive the externally signed component on stdin, the optional admission gate executes synchronously **before** the Core writes any verified WASM byte. The Rust worker independently retains `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_CORE`, `RLIMIT_FSIZE` and Linux `PR_SET_NO_NEW_PRIVS`.

## Host-controlled opt-in

`CoreLinuxCgroupV2Admission(delegated_root=<absolute host path>, budget=CoreCgroupBudget(...))` must be explicitly passed into `CoreSignedExternalRunnerLauncher(..., cgroup_admission=admission)`. Without this constructor argument existing development tests and their process behavior remain unchanged; no production path imports or instantiates this class.

The host must prepare a genuinely **delegated** existing cgroup v2 directory. The nonroot Core process must own this path and have effective controller delegation for `memory`, `cpu`, `pids`. The gate rejects non-cgroup mounts and symlinks, never invokes `sudo`, `mount`, a shell or privileged controller setup. This gate creates an unpredictable, exclusive `signed-<random>` child cgroup, sets bounded `memory.max`, `pids.max`, `cpu.max`, writes the exact newly spawned PID into `cgroup.procs`, verifies all configured values and the PID membership, and only then allows the byte transfer. Any failure terminates the child and denies the install; it cannot downgrade to rlimits-only silently when cgroups were explicitly requested.

Default proof-of-concept limits: 256 MiB cgroup memory, 32 processes, 50ms CPU per 100ms wall-clock. These are individually bounded, explicit host policy values and may be too small for a full Wasmtime startup; tune only after measured kernel-backed CI. The Rust preexisting 4 GiB address-space limit is independent of cgroup resident memory.

On signed subprocess termination, Core first writes `1` to Linux `cgroup.kill` for the **exact Core-created tracked cgroup**, terminating descendants even when they escaped the original OS process group via `setsid`. Then Core attempts to remove the now-empty exact cgroup. The kernel refuses removal while processes remain; the gate rejects foreign or previously retired groups. If `cgroup.kill` is absent, cleanup reports an error rather than declaring success. The cgroup directory is an **additional** physical resource boundary, not an authority for Core grants, API access, tenant identities, signing or WIT permissions.

## Test coverage and limitations

`tests/test_v10_linux_cgroup_admission.py` rejects non-v2 roots, mount spoofing, unsafe PID/name/budgets, missing delegation, stale token replays and wrong cleanup targets; uses a temporary synthetic directory solely to check order and values. The workflow retains Rust/Wasmtime real external signed loader tests, but these are **not proof** of kernel-backed memory/CPU enforcement. An additional **opt-in real-kernel test** (`tests/test_v10_linux_cgroup_kernel_optin.py`) activates only when a nonroot operator explicitly sets `POSTMASTER_V10_TEST_DELEGATED_CGROUP` to an already delegated cgroup v2 directory. It verifies kernel controller values, actual child membership from both `cgroup.procs` and `/proc/PID/cgroup`, and `cgroup.kill` teardown. Normal CI skips this test when no safe delegation exists. Memory pressure/OOM, CPU throttling, network isolation and escaped-descendant adversarial tests are still required before production.

This is NOT a complete sandbox: no network namespace egress filtering, mount namespace, dedicated UID, seccomp syscall filtering, user namespace containment, hardened supervisor scheduling, immutable executable mount or production UI. There remains a small pre-WASM launcher initialization window between `Popen` and admission; no untrusted WASM is piped in that window. The optional gate deliberately fails closed on a container/host without delegated cgroup v2.
