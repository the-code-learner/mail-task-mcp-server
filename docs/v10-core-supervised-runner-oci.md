# OSS v10 original Core-supervised signed Rust Runner — actual OCI evidence

**Development proof only. No live v9 stack, Portainer, external provider,
personal mail or community plugin is started or modified.**

The signed v10 Runner already binds each connection to the exact original
**Linux parent PID and UID** using `PR_SET_PDEATHSIG(SIGKILL)`, `getppid()`
and bidirectional `SO_PEERCRED`. Putting a separately started Core container
and Runner container together in Compose would invalidate that authenticated
parent relationship. A second unauthenticated sidecar is NOT an acceptable
replacement and a shared volume or fixed UID is NOT a source of authority.

This acceptance proves the **single-container supervised-child design**:
the original trusted Python Core starts a fresh signed Rust/Wasmtime worker
as its own process child via the existing `CoreSignedExternalRunnerLauncher`.
It passes only the freshly signed artifact bytes through stdin, with no
master password or inherited Core fds, and authenticates the exact child
via kernel peer credentials. The worker installs seccomp and **required
Landlock** before consuming/executing the signed component.

The test uses the same original Python authority, Ed25519 trust store,
signed package manifest, scoped permission broker, contact store, typed WIT
service registry and guest callback path that normal dev signed-plugin
integration tests use, **not an empty synthetic Runner launcher**.

## Actual OCI acceptance

`scripts/v10_core_supervised_runner_oci_smoke.py` builds an ephemeral
`python:3.12-slim-trixie` development test image containing:
- only the reviewed `plugin_*_v10.py` code; no v9 server, runtime, SMTP or
  account/secret directories;
- the actual compiled Rust/Wasmtime Runner;
- the original signed-package test fixture and **ephemerally generated**
  publisher Ed25519 keys with fake contacts.

The image runs as UID/GID 10001, read-only rootfs, no network,
`--cap-drop ALL`, `no-new-privileges`, private cgroup namespace,
bounded memory/CPU/PIDs and one 0700 owned noexec temporary directory,
without bind mounts, Docker socket or host devices. Its independently
inspected Docker HostConfig must match the intended confinement exactly.

The signed-package tests assert all of the following **inside the same
nonroot OCI container**, under the actual Linux kernel:

1. Publisher-signed package digest/WIT manifest verified by original Core
   before its bytes are read by Rust; unsigned, malformed, tampered, wrong
   WIT or revoked packages cannot activate.
2. The worker is the original Core's real Linux child, PPid and UID match,
   its `/proc/PID/status` has `NoNewPrivs:1` and `Seccomp:2` and the
   original private Unix socket exists.
3. Landlock is **explicitly required by the trusted Core fixture**:
   unavailable kernel confinement causes the signed install test to fail
   closed; no automatic downgrade.
4. An unrelated subprocess using the **same UID** and complete genuine
   original signed plugin identity is rejected by the Runner's
   `SO_PEERCRED` PID check, while the actual original Core still calls
   its two separately brokered guest WIT services successfully.
5. The real guest can neither read a second service without its independent
   Core grant, nor silently re-enable a disabled installation or
   resurrect a revoked publisher. Trusted original actor resource ACL and
   signed installation generation are checked on each call.
6. Unit-test suite, actual PID checks and negative cases must complete in
   the same read-only container; there is no remote service, Docker
   privilege, runtime `pip`, untrusted arbitrary ZIP or provider action.

## Remaining production constraints

This is **not the final deployment**. Existing Portainer v10 candidate YAML
remains intentionally nondeployable. The one-container supervised child is a
viable identity-preserving design only if the real v10 Core OCI image has
**actual application features** and the host can supply necessary
per-plugin network namespaces, delegated cgroup limits and filesystem
confinement without docker.sock/privileged escalation.

A single shared container + independently confined children may be a safer
first milestone than an unauthenticated multi-container runner, but the
real kernel user namespace and cgroup v2 per-plugin isolation must pass
the configured host and exact Portainer Compose contract. Container-wide
`--network none` works for this **offline proof**, not for real IMAP/SMTP;
the Runner must separately deny networking on a live-networked Core.
Production trust and permission approvals are separate from signature
verification and these development fixture tests.

**Issue #136 remains OPEN** and arbitrary plugin ZIPs remain DISABLED
until actual Portainer-tested Core/Runner isolation and malicious-plugin
negative tests are complete. No production release/publish/cutover claimed.

## Defense-in-depth: same-UID process signal fence

The development Runner's Linux seccomp BPF denies `kill`, `tkill`,
`tgkill`, queued process/thread signals and `pidfd_send_signal`. Without
this the same-UID worker could send `SIGKILL` to its authenticated
Core parent even though filesystem, socket and WASI imports are denied.
The actual OCI kernel regression issues safe **signal 0 only** syscall
probes and demands kernel `EPERM` before argument validation. Normal
Linux signal handlers needed by Wasmtime are retained. The final deployed
per-plugin namespace/cgroup controls remain mandatory; this does not
establish full production-grade isolation alone.

## Required Docker PID1 init (no weaker Core identity)

The first real OCI signed WIT test exposed a PID1-specific admission refusal:
without Docker `--init` (Compose `init: true`) the Python Core itself is
PID 1, which Rust correctly rejects as a noncanonical/orphan-prone trusted
parent. A tiny independent container reaper makes the Core PID >1 while
retaining its exact original-child `getppid`, `PR_SET_PDEATHSIG(SIGKILL)`
and `SO_PEERCRED` authentication. The OCI test inspects
`HostConfig.Init == true`; do not loosen Rust's PID1 denial for Docker.
