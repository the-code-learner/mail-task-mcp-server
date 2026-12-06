# v10 OSS — Linux seccomp policy for externally signed Wasmtime Runner

**Development-only stacked draft after cgroup v2 PR #166. No live Core runtime, web UI, mail, SaaS, deployment, release or Portainer mutation.**

## Kernel syscall barrier

The existing Rust external signed-WASM entrypoint already requires a development opt-in, checks its fixed WIT plugin and generation, sets strict RLIMITs, then enables Linux PR_SET_NO_NEW_PRIVS. It now also installs a **classic BPF seccomp mode-2 filter** *before reading any external component bytes from stdin*. If loading the filter fails, the worker exits and the Core installer never activates the plugin. The Core still rechecks the signed package, WIT ABI, hash, and PID/UID SO_PEERCRED receipt.

The filter is deliberately **native-architecture pinned** (Linux x86_64 or aarch64). An unexpected syscall architecture is killed; on x86_64 the x32 syscall bit is also denied. It blocks:

- `socket(domain)` for any domain other than `AF_UNIX` (IPv4, IPv6, packet and netlink socket creation fail with EPERM). The Core's authenticated Unix-domain IPC listener remains usable.
- Outbound `connect` calls, process `execve/execveat`, x86_64 `fork/vfork`, and syscall families associated with ptrace, cross-process memory inspection, mount, namespace changes, BPF, performance sampling, keyring access, and opening filesystem handles by kernel ID.
- No kernel privilege is requested: `no_new_privs` is enforced *before* seccomp and verified.

This is a **denylist with default-allow**, not a complete syscall sandbox. The existing Rust Wasmtime JIT may require anonymous `mmap`, `mprotect` and thread-related syscalls; more aggressive restrictions need measured functional tests first. The filter does not substitute for Linux network/mount/user namespaces, a dedicated UID, cgroup limits or the Core capability broker. Guests still have no unmediated WASI environment/socket imports in this fixture.

## Runtime attestation

`postmaster-plugin-runner --seccomp-policy-probe` is developer-gated and intended only for a throwaway subprocess. It installs the **same filter as the real external WASM path**, then executes actual host-kernel syscalls. The new `tests/test_v10_signed_worker_seccomp.py` requires JSON evidence for kernel `Seccomp=2`, denied TCP socket and execve with EPERM, and an allowed AF_UNIX socket. The existing real signed-worker suite also checks `/proc/PID/status` for `NoNewPrivs: 1`, `Seccomp: 2` and positive `Seccomp_filters`.

The new `.github/workflows/v10-signed-seccomp-ci.yml` builds actual Rust/Wasmtime, checks the seccomp BPF shape through Rust unit tests, runs the syscall probe as a real subprocess and reruns the signed upgrade/rollback and cgroup synthetic tests. The host-delegated real cgroup test remains opt-in and skips where delegation is unavailable.

## Security scope and follow-up work

- `clone` is still available for Wasmtime's legitimate threads, so host process creation is not fully prohibited by this filter. No claim of full process isolation.
- Kernel networking *socket creation* is restricted, but file-descriptor handoff, guest filesystem imports and possible future host-WIT bridges must undergo an independent egress permission review; this prototype does not implement a namespace-level deny-by-default network plane.
- Seccomp cannot reclaim data already disclosed to WASM or solve Core role/installation/tenant authorization. Signed publisher trust and per-call brokered grants remain required.
- The prototype has no production UI or automated host privileges/delegation. Next production prerequisites include a measured syscall allowlist, unprivileged user/mount/network namespaces, filesystem confinement, and real escape/egress tests.
