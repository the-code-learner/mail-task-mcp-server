# Mandatory kernel confinement of the actual parent-fenced Core Runner (#136)

The source-built Rust fixture process serving the real Core now refuses
startup unless it can arm the actual parent-death SIGKILL, audit exactly
the three /dev/null stdio descriptors (no inherited FD), enforce no-new-
privileges and an additional native seccomp filter, and install Landlock
ABI >=3 with only a private IPC socket directory exception. The original
Core supervisor always requests Landlock; absence is fatal. All of these
checks, including actual denial of the readable Runner ELF, regular file
creation in the socket directory, IPv4/IPv6 sockets, arbitrary connect
and same-UID parent signal permission, run BEFORE Wasmtime construction
or fixture loading. They are tests of the real process, not mock guest
permissions. The parent independently checks /proc NoNewPrivs, Seccomp,
and a strictly increased filter count before readiness, on liveness and
before probe IPC, in addition to pidfd and SO_PEERCRED.

The native seccomp policy now denies cross-process signal syscalls
(including pidfd and queued signals), permits tgkill only for its own
thread group, and prevents resetting PR_SET_PDEATHSIG after admission.
The actual fixed parent worker has bounded descriptors, file size and
core dumps; Wasmtime per-call fuel/memory and bounded connections remain.
Do not apply a short-lived external worker's cumulative CPU lifetime
budget to a persistent Core service.

The mandatory real reimported nonroot OCI suite grows 13 -> 16 tests:
exact successful parent WIT IPC with the added kernel filter, explicit
missing Landlock denial, inherited private FD and private stdio denial,
existing wrong generation, same-UID peer and SIGKILL/no-reuse cases.
No secret contents, personal data or production files are used.

This is still not an arbitrary ZIP admission path or a full hostile
native-code security proof. Same numeric UID, default-allow seccomp
with selected restrictions, shared container namespace, no independently
proven plugin-private storage/cgroup, no arbitrary WASI imports or
provider execution. Community packages remain unsupported. #136 stays
open for the actual untrusted component/package lifecycle and verified
production Portainer topology.
