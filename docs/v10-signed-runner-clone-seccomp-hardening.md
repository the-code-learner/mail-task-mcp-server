# v10 OSS — Hostile child-process creation blocked by signed Runner Linux seccomp

**Stacked v10 development-only sandbox hardening.** The current external Rust
Wasmtime Component Model worker is nonroot, uses a Core-chosen private AF_UNIX
IPC socket, exact trusted WIT imports, no WASI guest filesystem/network, and
kernel seccomp installed **before** reading externally signed guest bytes.

Previously seccomp blocked `fork`, `vfork`, `execve` and `execveat`, but
a fork-like `clone(SIGCHLD)` could create another native process. The
uninspectable `clone3` syscall could also create a process. Both are now
restricted in the **actual kernel BPF program**:

- `clone(SIGCHLD)`, or any other legacy `clone` without `CLONE_THREAD`:
  **EPERM**, before a child can start. `clone` requests creating threads
  in the same thread group remain supported so Wasmtime/JIT can work.
- `clone3`: **ENOSYS** (not EPERM and not allow). The kernel seccomp BPF
  cannot dereference `struct clone_args` to validate its flags. ENOSYS
  deliberately forces libc pthread creation to retry legacy `clone`,
  which the first check now restricts to threads only.
- Existing direct `fork`/`vfork` (where supported), exec, network socket
  creation, `connect`, ptrace, process_vm, mount, namespace/sysctl kernel
  privilege and `no_new_privs` restrictions are retained.

A new **actual kernel** probe in the existing signed Runner CLI performs
`SYS_clone(SIGCHLD)` and `SYS_clone3` only after installing the restrictive
filter. The probe asserts that the former returns EPERM and the latter ENOSYS,
and that the original AF_UNIX socket still works. If an unsafe kernel policy
ever incorrectly lets child clone succeed, the probe's child calls `_exit`
immediately rather than executing any plugin commands.

Rust unit tests check the architecture jump targets, the complete
`CLONE_THREAD` mask and the clone3 fallback. Existing Linux GitHub Actions
compile the real Rust Component Model and run the entire previous signed
Runner, host ACL, WIT, Landlock, namespace and supervisor regressions.

**Still not a complete hostile ZIP containment proof:** syscall default-allow
for JIT, missing mandatory mount/user/network namespace on some kernels,
inherited file-descriptor auditing, cgroup delegation, private storage,
Docker/Portainer runtime profile and full guest egress/filesystem penetration
tests remain independent prerequisites. Signed external WASM stays explicitly
development-only; no production deployment or v9 changes.
