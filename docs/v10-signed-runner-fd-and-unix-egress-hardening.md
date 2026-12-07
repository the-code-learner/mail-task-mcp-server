# v10 OSS — Runner inherited-FD admission and Unix ancillary egress

Stacked development-only hardening on PR #213; not a production sandbox.

## Independent inherited descriptor check

The trusted original Core launcher already uses `close_fds=True`, private
stdin, `/dev/null` stdout, captured stderr and a minimal environment.
The Rust Runner now independently enumerates `/proc/self/fd` before reading
any guest WASM bytes and rejects any **still-open** descriptor above 2, or
missing stdio descriptors. The enumeration's own transient fd is closed
before validity checks (EBADF expected). Unavailable `/proc`, malformed
entries and excessive count fail closed. No plugin can request exceptions.

A new actual-process regression deliberately creates a pipe and passes its
read fd to the Runner using Python `pass_fds`. The unmodified parent continues
running, while the misconfigured child is rejected. Separate positive test
accepts the three ordinary stdio fds. The original Core launcher contract is
also asserted statically.

This protects against *accidental* inheritance of previously opened sockets,
data files, pidfds and io_uring rings. It does NOT prove FD isolation against
hostile native code running concurrently before admission, or guarantee that
future Runner syscalls cannot open new descriptors.

## AF_UNIX kernel send/descriptor-passing reduction

The original worker only needs `socket(AF_UNIX)`, bind, listen/accept and
`read`/`write` for the authenticated typed Core IPC stream. Seccomp
rejects `sendmsg`, `sendmmsg`, `recvmsg`, `recvmmsg` and `socketpair`
with EPERM. The `sendto` syscall **must remain available without an explicit
destination** because Rust's ordinary UnixStream writes use
`send(MSG_NOSIGNAL)`, which enters the same syscall. A dedicated BPF
branch permits only a NULL destination pointer and exact zero destination
length (both 64-bit halves checked), denying explicitly addressed AF_UNIX
datagrams with EPERM. The actual-kernel probe checks both branches, and
the real Core installation/rollback tests must pass to confirm IPC writes.

## Non-production limitations and CI economy

The syscall policy is still **default allow** to support Wasmtime JIT;
mandatory namespace/landlock/cgroup, persistent anti-rollback and hardened
packaging/deployment remain outstanding under #136. No release, merge, v9
runtime/Portainer change or private SaaS features. This PR is kept draft and
its files are submitted in **one atomic git commit** to avoid redundant
per-file workflow triggers. GitHub Actions, not a text-only test, must confirm
real Rust/Wasmtime+Linux integration before the change is considered passing.
