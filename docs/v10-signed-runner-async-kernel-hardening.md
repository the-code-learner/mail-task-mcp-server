# v10 OSS — signed Runner asynchronous syscall escape reduction

Development-only, stacked on the fork/clone hardening in PR #209. No v9 runtime or production deployment changes.

The original external nonroot Rust/Wasmtime Component Model Runner installs a Linux seccomp BPF filter **before reading externally signed guest bytes**. Its original broker-mediated imports and local AF_UNIX IPC remain unchanged.

## Why these syscalls are denied

- `io_uring_setup`, `io_uring_enter`, `io_uring_register`: deny with EPERM. An asynchronous kernel ring, potentially created or inherited before the policy is applied, may otherwise submit operations that are not reliably constrained by syscall-entry seccomp. Blocking all three entry points prevents creation, submission and registration through this interface. The original signed worker does not need io_uring.
- `pidfd_getfd`: deny with EPERM. The worker must not duplicate another process's file descriptors by using a pidfd, even when a pidfd has been inherited.
- Both restrictions apply on supported Linux x86_64/aarch64 architectures. Unsupported architectures remain fail-closed in the original installer.

## Verification

The Rust BPF unit test asserts that each syscall number leads directly to a DENY return. The existing `--seccomp-policy-probe` installs the **real kernel filter** in an isolated test subprocess, calls all four syscalls with deliberately invalid arguments and verifies EPERM (rather than the errors expected from normal argument validation). The Python regression asserts each result in the one-line JSON proof. The probes perform no io_uring submission and duplicate no descriptors.

## Security limitations

This is **not** a production-safe hostile plugin sandbox. The existing seccomp program is still default-allow, the AF_UNIX and inherited-fd surface is not fully audited, and mandatory mount/network/user namespace isolation, cgroups, runtime filesystem controls, positive syscall allowlisting and an end-to-end Docker/Portainer deployment proof remain open under #136. Existing external signed Wasmtime execution must stay opt-in development-only. Do not equate this narrow syscall denial with a complete io_uring or kernel attack-surface audit.
