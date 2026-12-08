# v10 Core-supervised signed Runner — actual Compose kernel proof

**Only a test. It is not the deployed v9 bootstrap, not the new v10
Portainer release YAML and not a way to install arbitrary external ZIPs.**

An earlier real Docker/OCI test proved the original Core Python can supervise
the authenticated Rust/Wasmtime Runner as its genuine Linux child if the
container uses Docker `--init`, leaving the Core PID greater than 1. This
step validates the same boundary through a **genuine Docker Compose v2
service definition**, instead of only manually assembling Docker CLI flags.

## Synthetic source, physical container and actual guest

The sole development fixture lives in
`.github/ci/v10-signed-runner-kernel.compose.yml` to prevent confusion
with the official deployment. It starts only one synthetic test entrypoint:

- `init: true`, original Core PID greater than 1; Rust worker continues to
  check exact parent PID, `PR_SET_PDEATHSIG(SIGKILL)`, and `SO_PEERCRED`
  for both sides;
- numeric nonroot 10001:10001, `privileged: false`, read-only rootfs,
  all Linux capabilities dropped, and `no-new-privileges`;
- `network_mode: none`, `cgroup: private`, fixed process, memory and CPU
  limits, one 0700 owned noexec/nosuid/nodev private IPC tmpfs;
- no ports, network, Docker socket, host mounts, original persistent v9/v10
  volumes, real account configuration, SMTP or environment secrets;
- image built **locally** from the reviewed development Core-parent
  Dockerfile with a previously compiled exact Rust Runner executable.
  This image is never pushed or attached to Portainer.

The CI builds the compiled Rust Runner, uses actual `docker compose config`
and `docker compose create`, then inspects the resulting container's
**real** Docker `HostConfig`, not just the intended YAML text. A fail-closed
Python inspector checks the Compose project/service label, original init,
cgroup namespace, UID/GID, caps, NNP, tmpfs, PID/memory/CPU quotas and
absence of extra hosts, exposed ports, network and persistent mounts.

The created one-service Compose stack is then actually started. The real
Python Core fixture verifies Ed25519 publisher signature and canonical
WIT contract, starts its Rust child using a private stdin/socket handshake,
checks the kernel parent/UID, requires Landlock, calls two separately
approved native Core WIT services, and refuses a same-UID sibling trying
to impersonate the original Core. Permission revocation, tampered signed
packages and disabled installation paths are also covered.

`tests/test_v10_compose_kernel_admission.py` independently changes every
important Compose setting or effective Docker HostConfig to verify a
privileged/networked/root/without-init/unbounded or mounted instance is
**rejected**, including source mismatch and wrong Compose project.

The runner's separate real OCI seccomp regression has already verified
twenty denied kernel syscall classes, including process signals. This
actual Compose exercise adds a useful independent bridge from bare
`docker run` testing to the final one-YAML distribution, and catches
a configuration that accidentally re-enables Docker privileges.

## What is not yet demonstrated

The real Portainer v10 deployment file does **not** yet exist. Portainer
version and its Docker/Compose features, independently signed/pinned
release image digests, real external provider networks, original v9
volumes migration/rollback, automatic release feed segregation, and
per-plugin rootless delegated cgroup+namespace isolation on the user's
actual server are separate gates.

A **shared-container** signed worker still has to prove it cannot
interfere with other signed workers, cannot access Core private state
under the true production filesystem and cannot abuse Core network or
raw descriptors, even if its own Rust/JIT is compromised. The synthetic
image runs with **no network at all**; the real Core will eventually
need authenticated IMAP/SMTP/HTTPS egress, isolated from guest WIT.

Portainer may normalize or omit Compose options differently. CI proves
the local Linux Docker Compose v2 runtime, **not Portainer acceptance**.
On an operator-controlled test host, rerun the same kernel inspector
against the exact container created by Portainer, after checking that no
real data/secrets are attached. A missing `init`, cgroup budget or
Landlock must refuse signed plugin activation.

**No prod cutover, arbitrary community plugin or release publication.**
Issue #136 remains an open blocker.

## Minimal Docker build context and normalized false values

The synthetic Compose build uses the Dockerfile-specific allowlist
`docker/Dockerfile.v10.core-runner-parent.dev.dockerignore`, not the
repository's general Docker context. By default it excludes **everything**;
only the signed Rust binary, the reviewed `plugin_*_v10.py` modules,
`__init__.py`, original signed package test and the development Dockerfile
may enter the build. Accidental local account settings, `.env`, the legacy
YAML, Git metadata and unknown private files cannot be sent to a builder.
Docker documents the filename-specific build-context precedence. This
reduces source exposure, though it does not replace signed immutable
production image, SBOM, or verified source provenance.

Docker Compose v2 can normalize an explicitly declared `privileged: false`
out of its rendered config. The test allows the **omitted default** but not
`true`, numeric `0` or string `false`; it always independently inspects
the actual container's `HostConfig.Privileged == false`. Consequently
normalization does not weaken the kernel admission requirements.
