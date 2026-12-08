# v10 Rust Runner — actual OCI kernel isolation smoke

**Development-only; never published or deployed to a live Postmaster stack.**

The real v10 Rust/Wasmtime Runner already uses a deny-by-default empty
Component Model linker (no WASI, filesystem, network or environment guest
imports). Its signed external-worker route has a Core-only, parent-bound
process/UDS protocol with Linux seccomp, private-network namespace and
Landlock opt-ins, and a separate cgroup v2 admission guard. The stricter
namespace + cgroup acceptance requires an independently delegated rootless
host and was previously opt-in only.

This change closes an important *additional* gap: proving what actually
happens when a compiled Runner binary is placed in a **real Linux OCI
container**. The kernel acceptance script uses a minimal development-only
image with numeric UID 10001 and no Core or Docker client, not the current
v9 runtime. The image is **not** pushed, tagged as a v10 release, or attached
to Portainer.

## Actual kernel tests

In a temporary build context containing only the reviewed Dockerfile
and compiled runner binary, CI builds the Runner OCI image and starts
several separate short-lived containers with independently inspected:

- `--user 10001:10001`, all Linux capabilities dropped, no-new-privileges;
- `--network none`, private PID/IPC/UTS/cgroup context, no exposed ports;
- read-only root filesystem, no Core, plugin, Docker or host mounts;
- dedicated `0700` private, `noexec,nosuid,nodev` tiny IPC tmpfs;
- exact cgroup memory, CPU, PID limits; no injected Core credentials.

A deliberately **synthetic**, world-readable canary is part of the OCI
test image. The test first proves that the canary is readable with the
rootless and read-only flags alone; it then activates the Runner's real
Landlock ruleset and requires access to the *same* canary to be
`PermissionDenied`, while a private Unix socket can still be created.
This prevents a false green caused by a missing file or ordinary mode bits.

The Rust seccomp kernel probe must deny IPv4 sockets, `execve`, process
clone, descriptor transfer via sendmsg/recvmsg, socketpair, explicitly
addressed local sendto, io_uring and pidfd_getfd; authenticated Unix stream
primitives remain available. Denial of missing trusted namespace markers
is checked separately.

The stronger `--oci-kernel-wit-probe` executes a **real typed Component
Model guest in the very same Rust process AFTER the same kernel seccomp
and Landlock filters are installed**, and only after confirming the
synthetic readable original-Core sentinel has become inaccessible.
It must simultaneously preserve a narrowly allowed private Unix socket.
A separate `--self-test` also verifies the base Wasmtime engine under the
OCI cgroup/read-only/network restrictions, but never substitutes for the
post-Landlock proof.

All tests run without any real mailbox, project knowledge, authentication
keys, network connection or arbitrary third-party ZIP.

## What this does NOT prove

- The final Portainer v10 Compose with rootless **Core-to-Runner** UDS
  authentication across separate PID namespaces has NOT been implemented:
  the current signed Runner requires the original Core to be its actual
  Linux parent and verifies peer PID/UID, which does not automatically work
  across two independent OCI services. A new authenticated IPC/controller
  protocol or a safely Core-supervised per-plugin process must be proven.
- The strict per-installation delegated cgroup v2 root and
  `CLONE_NEWUSER` namespace test are not automatically available on
  shared GitHub runners. An OCI network namespace by itself is not a
  guest-side namespace guarantee.
- This OCI container probes the physical security profile, NOT an
  untrusted ZIP installed and invoked in a real Portainer deployment.
- Supply-chain release integrity (immutable digest, SBOM, signatures,
  scan results), real KMS/provider credential handling, per-plugin
  lifecycle, isolated UI, trusted actor binding and idempotent scheduler
  remain separate gates.
- Even though this image uses a nonroot identity, a shared Runner
  service would not isolate two mutually hostile plugins from *each
  other*. Arbitrary community ZIPs remain DISABLED.

**Issue #136 remains an open release blocker** until the final actual
Portainer deployment and malicious-plugin negatives pass. A green OCI
test is a narrower verified milestone, not permission to ship v10.

## Reproduce on a dedicated Linux Docker CI host

After a normal `cargo build --manifest-path plugin-runner/Cargo.toml`, run
`python scripts/v10_runner_oci_kernel_smoke.py --runner-bin
plugin-runner/target/debug/postmaster-plugin-runner`. The process
only starts throwaway OCI containers and removes the ephemeral image.
It requires normal local Docker permission and does not request
`--privileged`, `--network host`, host mounts, sudo or Docker socket
inside any Runner container.
