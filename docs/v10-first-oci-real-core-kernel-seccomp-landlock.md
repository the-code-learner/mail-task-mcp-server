# v10 original eight-service Core: actual Linux seccomp + Landlock in CI-only OCI

**Stacked developer-only PR after #332, #331, #330 and #329. Not production.**

The first actual eight-service original Core supervised subprocess completed in
#332, using the original signed Access/SDK MCP/Knowledge/PermissionBroker/
Scheduler/ScheduledEmail/Analytics/FileStore fixtures and strict Docker
`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`.
However, its Python child **did not yet inherit an independently configured
Landlock/seccomp kernel sandbox**, so this stage adds it and tests real syscalls.

## Why a separate source C launcher rather than loosening original code?

`ci/v10-core-no-network-launcher.c` (original #320–#329) strictly denies
**all** socket/socketpair/send/recv calls. This is correct for fully socketless
untrusted guests, but Python's original `asyncio` SelectorEventLoop needs
AF_UNIX socketpairs to wake its own event loop. Allowing network sockets
in that strict original guest launcher would be a regression. The original
launcher remains byte-for-byte unchanged.

The independent **`ci/v10-core-eight-service-kernel-launcher.c`** is a
**developer-only Core** profile: its kernel cBPF seccomp socket-family rules
allow only AF_UNIX **SOCK_STREAM** `socket` and `socketpair`; Linux blocks IPv4/IPv6
`socket()` using a real syscall arg0 family check, blocks all
`connect/bind/listen/accept/sendmsg/recvmsg` calls, and denies ptrace,
process-vm reads, pidfd-getfd, userfaultfd, BPF and io_uring.
`sendto/recvfrom` remain available for established AF_UNIX asyncio
self-pipes; this is safe **only under the independently verified no-inherited
network-FD, no external bind mount and Docker `network=none` CI conditions**.
The profile is not a generally safe production seccomp permission policy.

**Landlock ABI >= 3** is mandatory. The signed-by-Git-source, compiled actual
C launcher, running nonroot with `no_new_privs` and dumpability disabled,
uses **host-opened directory FDs**: the exact private owner-only 0700
`/tmp/v10-seccomp-landlock-*` is the sole writable location. The immutable
OCI root is read/execute only. The read-only root FDs are intentionally
broad for Python, shared libs and original fixtures; Landlock does **not**
guarantee confidentiality or forbid all local read access. Landlock syscall
failure aborts **before** the Core Python process starts.

The C launcher accepts exactly one preopened executable FD path
`/proc/self/fd/N`, a fixed original source script, a fixed CI-only mode,
a 48-character host nonce and distinct inherited workdir, root and readiness
FDs. It emits one private proof byte `K` **only after real Landlock and
seccomp installation**, then `execv` of the pinned ELF. The supervising
parent checks original SHA-256 compiled C bytes from a separate build
witness, hashes the preopened actual CPython ELF without following symlinks,
and checks `/proc/<pid>/status` for `NoNewPrivs:1`, `Seccomp:2` and an
additional filter count before the child is allowed to construct any app.

That SHA witness is **build provenance in one disposable CI image, not
independent upstream signing or a release artifact**. The parent cannot
trust the child alone to assert these controls.

## Real child syscall and application tests

The genuine eight-service Core subprocess independently tests:

- `socket(AF_INET)` and `socket(AF_INET6)` denied by the kernel with
  `EPERM` while a real `socketpair(AF_UNIX)` can send/receive a byte.
- AF_UNIX **SOCK_DGRAM** creation is separately blocked with `EPERM`,
  preventing datagram `sendto(path)` to an arbitrary local endpoint even
  without connect. `connect()` and `bind()` on AF_UNIX are also blocked.
- Actual file creation under the trusted private 0700 tmpfs root succeeds.
  The same write **directly under otherwise writable `/tmp`** is denied
  by Landlock with `EACCES/EPERM` (not silently by Docker read-only root).
- Authentic signed browser HTTP GET is allowed, original MCP SDK read-only
  RPC is allowed; forbidden delete RPC is denied as 403.
- Three distinct original Core processes start under the actual kernel
  filter, each performs three host rechecks, and two stop gracefully while
  proving original account keys and source database bytes unchanged.
  The final process's synthetic scheduler job is deliberately tampered to
  `sending`, which revokes original Core HTTP to **503**, without ever
  enabling SMTP or scheduler workers. All child process groups stop.
- The previous CI-only Docker-isolated #332 test, #331 **70 actual v9
  app-store migration tests** and #330 original Rust/Wasmtime/IPC tests
  remain unchanged, run first and must stay green.
- 22 new fail-closed unit/structural tests (including redacted startup diagnostics) verify original guest launcher
  has not been weakened, mandatory kernel syscalls/ordering, spoofed child
  attestations, forged lifecycle events, and release gates.

## What is NOT established

`kernel_fence_attached_to_live_service=true` applies **only to the
actually observed original eight-service Core CI processes in this specific
no-network container**, not an operational v10 daemon or a third-party plugin.
The source-original Rust Runner compiled into the image still needs its
production-grade independent host-permission and kernel-confinement chain
applied to the full protocol. No real mail, IMAP, SMTP, Portainer, external
HTTPS/Access ingress, user persistent data, release signing or installer is
in scope. Therefore `untrusted_guest_runner_under_same_kernel_fence_verified
=false`, `upstream_oci_publisher_signature_verified=false`,
`full_v10_daemon_operational=false`, `production_ready=false`, and
`live_cutover_authorized=false`. Never deploy this image or merge into main
until the remaining architectural and migration gates have been completed.
