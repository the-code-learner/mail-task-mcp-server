# v10 real nonroot signed Runner kernel readiness — CI preflight

**DO NOT DEPLOY ON LIVE PORTAINER.** This is an independently measured
development acceptance gate against a disposable, offline, Docker
Compose-created original Core/Runner synthetic image. It is not a v10
production installer, does not inspect the owner's machine, and neither
starts a guest/WASM package nor activates a plugin. Original v9 remains
unchanged and fully operational.

## Why this matters

The original v10 strict signed plugin launcher requires **ALL**:

1. Original trusted Core nonroot Linux identity, actual no-new-privs,
   seccomp-BPF and zero ambient effective capabilities; no live account
   credentials, original-v9 source volumes or privileged Docker API.
2. The exact original Rust Wasmtime Runner **executable** pinned to a
   SHA-256 obtained independently from the reviewed build image;
   tampering, symlink, public-writable binary and substitution denied.
3. **Per-Runner original Core-owned writable cgroup v2 delegation**:
   original UID owns a real cgroup2 mount directory, with memory, cpu
   and pids controllers delegated, not just Docker HostConfig memory,
   global PIDs quota or Docker's private cgroup namespace.
4. Actual Linux `unshare(CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWIPC|
   CLONE_NEWUTS)` by the exact Rust Runner **in its own throwaway
   subprocess**. It must create **all FOUR** different kernel namespace
   inodes, pin the same nonroot numeric UID/GID mappings and
   `setgroups=deny`, retain seccomp BPF after unshare, and exit
   without host namespace modifications or any externally supplied
   guest bytes.

A networking-disabled overall Core container is NOT a production
replacement: the actual Core will need authenticated, controlled
IMAP/SMTP/HTTPS traffic while each guest plugin has independent denied
network and host resources. Likewise, one cgroup quota over all child
workers cannot be misreported as a separately resource-budgeted guest.

The previous real signed Compose CI proved the no-network, read-only,
nonroot whole-container Docker HostConfig and demonstrated that
`/sys/fs/cgroup` was NOT genuinely writable/delegated to Core UID
10001; strict signed Runner must fail before spawning or sending WASM
bytes. This PR adds an **independent real kernel measurement**, rather
than assuming private cgroupns means delegated root.

## Implementation and CLI

`src/postmaster/plugin_kernel_host_preflight_v10.py`:

- Reads original process's **actual** `/proc/self/status` (all
  four real/effective/saved/filesystem UID and GID fields, CapEff=0,
  NoNewPrivs=1 and Seccomp=2). Duplicate or partial status is denied.
- Refuses to run an unpinned Rust binary: strict original path, inode,
  ownership, mode, one link, SHA-256 independently provided, and stable
  same-file read, and NEVER sends account secrets to the child.
- Uses the exact trusted Rust Runner's existing
  `--namespace-isolation-probe` option in an isolated short-lived child
  with fixed minimal environment (only test authorization and
  namespace policy) and timeout; validates **strict JSON** with the
  full `user/net/ipc/uts` kernel proof, original UID/GID mapping and
  seccomp=2. A nonzero child exit, stale schema, missing namespace,
  duplicate key or denial is **NOT** a positive proof.
- Calls the SAME original Linux cgroup admission's
  `CoreLinuxCgroupV2Admission._verify_root`, which checks original
  actual kernel cgroup2 mount, nonroot directory owner, memory/cpu/pids
  delegation; does not create, kill or modify cgroups. A fake
  owner-owned tmpfs populated with `cgroup.controllers` names is denied.
- Emits safe bounded booleans and exact missing-prerequisite names.
  An incomplete test exits 2, not success. Even if all prerequisites
  pass, the JSON always says
  `actual_independent_plugin_cgroup_and_landlock_worker_attested=false`,
  `native_untrusted_plugin_execution_admitted=false` and
  `portainer_deployment_ready=false`. A separate signed real
  Runner's SO_PEERCRED, PIDs and Landlock proofs, owner permissions,
  real Core-controlled network, UI/MCP and signed production OCI
  are still required.

Example ONLY inside the independently created, disposable original
v10 test image (not in Portainer):

```bash
python -m postmaster.plugin_kernel_host_preflight_v10 \
  --development-only-strict-preflight \
  --runner-binary /usr/local/bin/postmaster-plugin-runner \
  --expected-runner-sha256 <INDEPENDENTLY_RETAINED_BUILD_SHA256> \
  --delegated-cgroup-root /sys/fs/cgroup
```

The existing `.github/workflows/v10-compose-real-kernel-ci.yml`
builds the real Rust binary, checks the host CI binary SHA against the
exact copied Docker image binary, physically runs the kernel probe
inside a separate disposable **network:none** OCI container, and
requires a truthful denial of nonroot cgroup delegation. The same
image executes original signed Ed25519 two-WIT-service Rust guest
fixtures under the previously tested limited DEV-only mode; its
separate **strict full isolation** admission remains blocked.

`tests/test_v10_kernel_host_preflight.py` contains adversarial
missing/duplicate /proc fields, forged caps, UID/GID elevation, all
four denied individual namespaces, seccomp downgrade, fake Rust JSON,
simulated nonzero actual syscall exit/timeout, unpinned binary,
writable executable, symlinks, fake cgroup2 tmpfs, all independently
missing requirements and the invariant that even four passing
prechecks NEVER authorize release or an active plugin.

The original Rust `plugin-runner/src/namespaces_v10.rs` now
independently checks **ALL FOUR** new namespace inode identities
`user/net/ipc/uts` after real unshare, validates exact original
nonroot UID/GID mappings and `setgroups=deny`; any mismatch refuses
the signed worker *before WASM bytes*. The Rust
`--namespace-isolation-probe` now reports these four separate
properties to the same actual Docker CI witness.

## Remaining production blocker

This is concrete measured proof toward
[issue #136](https://github.com/the-code-learner/mail-task-mcp-server/issues/136),
**not closure** of that issue. A real Portainer-ready one-YAML installer
still must provide a networked production Core while independently
containing each guest plugin, trusted caller/owner approvals,
resource/file/network/SQLite isolation, immutable OCI signing and
complete legacy v9 functionality. It must reject hosts without
actual rootless delegation and namespace support, never silently
degrade to shared-process/host-network execution. No testing or
deployment on the owner's existing machine is authorized before
the entire v10 is feature complete and passes integrated CI.
