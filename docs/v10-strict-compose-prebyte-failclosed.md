# v10 plugin strict kernel admission — original signed WIT denied before first byte

**Development proof only. No Portainer stack or production plugin is enabled.**

The real one-service Docker Compose acceptance from #289 demonstrates that
the original trusted Core can be the parent of a signed Rust Runner with
verified PID, `SO_PEERCRED`, mandatory Landlock and seccomp. Its memory,
CPU and PID quotas currently cover **the whole Compose container**.

They do **NOT** establish an independently delegated cgroup v2 for EACH
installed plugin. Such a distinction matters: without per-plugin limits,
an adversarial signed extension could exhaust the shared container's
resources and interfere with other Core functions or plugins. The
`CoreSignedExternalRunnerLauncher(require_strict_isolation=True)` is
intentionally stricter than the signed development fixture.

## New real kernel negative test

The synthetic, nonroot Compose image sets a host-owned,
**test-only** `POSTMASTER_V10_TEST_COMPOSE_STRICT_DENY=1` marker. The
original Ed25519 publisher fixture creates real signed Component Model
bytes and the genuine original Core permission broker. The test then
requests strict signed Runner isolation with all three required host
policies: Landlock, a private user/network/IPC/UTS namespace and a
per-plugin `CoreLinuxCgroupV2Admission` budget.

1. Test with actual container `/sys/fs/cgroup`, which is not an
   independently writable delegated cgroup owned by UID 10001. This
   MUST refuse admission **before** the Core spawns Rust or writes any
   signed guest bytes. An `unittest.mock.patch` on actual launcher
   `subprocess.Popen` fails if the launcher tries to create a process.
2. Test an owner-writable dummy directory on the Core's private
   synthetic tmpfs. Even correct UID/mode does not prove a kernel
   cgroup2 controller; mountinfo must reject this impostor.
3. Test that an actor cannot request strict mode while disabling
   private user/network namespaces or mandatory Landlock. Construction
   must fail, not silently use the lower-isolation WIT fixture.

All cases are in the **same test image and original signed package
test discovery** that already proves successful authenticated WIT
imports, publisher verification, revocation, tamper denial and
same-UID peer attack denial for the development fixture. The image
requires the marker, and Docker HostConfig inspection independently
requires it, so omitting negative tests cannot still produce a
passing Compose kernel acceptance.

This makes the current boundary explicit:

- **SIGNED DEVELOPMENT WIT**: tested with original Core parent identity
  and container-wide constraints, only in synthetic CI.
- **STRICT UNTRUSTED PLUGIN EXECUTION**: not admitted on this standard
  Docker Compose host because real *per-plugin* nonroot cgroup
  delegation is absent.
- **PRODUCTION PORTAINER**: cannot permit community ZIPs based on
  container-wide controls, a valid package signature, or an archived
  installation/permission record.

## Required next deployment evidence

The final v10 Portainer deployment must demonstrate an owner-delegated
cgroup v2 subtree with memory/cpu/pids controllers for each signed
Runner, private original kernel namespaces and Landlock/seccomp
applied before any WASM bytes, plus a clean recover/revoke path and
real operator-approved grants. The Core needs legitimate network
connectivity while guests do not. This probe cannot create delegation
by running privileged, requesting SYS_ADMIN, mounting host cgroup
files or adding the Docker socket. If the host cannot provide these
prerequisites, the supported safe response is to **leave arbitrary
community plugin execution disabled** while the Core itself and its
read-only features may continue.

Issue #136 remains OPEN, official `postmaster-mcp.yml` is unchanged,
and the v10 YAML candidate remains intentionally undeployable.
