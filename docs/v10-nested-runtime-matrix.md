# v10 nested container runtime — zero host-change compatibility matrix

**Status: development experiment, NOT an approved Plugin Runner or deployment YAML.**
**Requirement:** a normal user who can paste a **single Compose YAML in Portainer** must not be required to install an OCI runtime, enable sysctls, modify `daemon.json`, reload kernel modules, mount the host Docker socket, or run Postmaster with `privileged: true`.

CI: `.github/workflows/v10-nested-runtime-matrix.yml`
Probe: `tests/v10_nested_runtime_probe.py`
Fixture image: `docker/Dockerfile.nested-podman-ci`

## The three candidates and what is tested

| Candidate | Probe | No host modification? | Criterion |
|---|---|---|---|
| Official `docker:29-dind-rootless` | Start rootless dockerd in a standard outer container, use **only its private Unix socket**, create two inner Alpine containers | Yes; does **not** use `--privileged` | Both inner containers start and their ephemeral filesystems are separate |
| Rootless Podman (custom disposable image from `quay.io/podman/stable`) | Start as non-root with subuid/subgid configured **inside its own image**, run two nested Alpine containers in the same outer container | Yes; neither host sysctls nor runtime changes | Both inner containers start and remain separated |
| Sysbox | Check the Docker host's already registered `sysbox-runc` runtime, attempt to use it if installed | Only if the provider installed it **beforehand** | On a normal host without Sysbox: `host_runtime_missing`, **not** compatible with our unconditional no-host-changes requirement |

The two execution configurations are:
- **baseline:** Docker's default unprivileged container security policy, no host socket or privileged flags; outer networking remains enabled ONLY so test runtimes can pull their Alpine image.
- **hardened:** all the above plus read-only outer rootfs, `--cap-drop ALL`, `no-new-privileges`, bounded RAM/PIDs, and only private writable tmpfs for image/runtime state.

Nested worker runs specify `--network none`, and the probes reject a missing isolation marker boundary, inherited `/data`, inherited `/host`, or inherited Docker socket. These checks are a **minimal functional smoke**, not proof of complete kernel sandbox security or adversarial cross-plugin isolation.

The test deliberately **does not** use `--privileged`, `--security-opt seccomp=unconfined`, host sysctl writes, `/dev/fuse` device pass-through, Docker socket mounts, Portainer admin tokens, any Postmaster persistent volume, or real credentials.

**Interpreting results:** A GitHub Actions job can be green while `status: daemon_unavailable`, `nested_launch_failed`, `host_runtime_missing`, etc. Green means the *test harness completed*, NOT that the nested engine works. ONLY `nested_containers_verified: true` means the runtime really started both inner containers on that runner. A missing external image or registry issue is an inconclusive environment failure, not proof of intrinsic incompatibility.

### Important: Docker official DinD entrypoint can add a TCP listener

The stock `dockerd-entrypoint.sh` automatically inserts `tcp://0.0.0.0:2375` (when TLS is off), even if the command begins with `--host=unix:///...`. A daemon listening on an outer container's network may be accessible to **other containers on the same Compose network**, bypassing the intended privileged API boundary.

**The CI probe explicitly invokes `dockerd` as its first command**, which bypasses those added default listeners; it supplies **only** `--host=unix:///run/user/1000/docker.sock`. The resulting private Docker API Unix socket is not mounted into any inner plugin. In production, the Runner must similarly ensure it does not expose a TCP Docker API.

## Measured GitHub Actions results — 2026-12-05

Workflow run **[47569580846](https://github.com/the-code-learner/mail-task-mcp-server/actions/runs/47569580846)**, head `46b637f678a1fcd5e020e33e9e526a38712a5afb`, all five probe jobs **completed successfully as tests**; all reported `nested_containers_verified:false`.

| Runtime/profile | Measured result | Concrete diagnostic | User-host requirement |
|---|---|---|---|
| Docker DinD rootless / baseline | `daemon_unavailable` | `rootlesskit: failed to start child ... operation not permitted` | **Not portable without further host/runtime support** |
| Docker DinD rootless / hardened | `daemon_unavailable` | Same RootlessKit kernel permission denial | **Not portable** |
| Podman rootless / baseline | `nested_launch_failed` | `cannot clone: Operation not permitted`; cannot re-exec | **Not portable** |
| Podman rootless / hardened | `nested_launch_failed` | Same denied clone/re-exec | **Not portable** |
| Sysbox on unchanged host | `host_runtime_missing` | `sysbox-runc` not registered with Docker | **Needs prior host installation; ineligible as universal default** |

The earlier hardened DinD attempt initially failed because a temporary runtime directory was owned incorrectly **in the test fixture**. We corrected the fixture to give the rootless UID ownership of its private `/run` tmpfs; the final failure was still a kernel/LSM permission denial, like the baseline. The official DinD entrypoint was also invoked with explicit `dockerd` to avoid its default TCP listener, leaving only a private Unix socket.

**Conclusion supported by this run:** none of these candidates worked out of the box on a stock GitHub-hosted Docker runner without host setup, elevated privileges or unsafe socket exposure. This does **not** prove none can ever work with default Docker on a different kernel/distribution, or that every host with Docker is identical. In particular, Sysbox is an alternate **host** OCI runtime, not an image-only feature.

**Do not confuse green workflow status with runtime success:** successful probes collected and classified these failures. No nested process was launched successfully in this matrix, so isolation between actively running nested plugins has **not** been demonstrated.

## What an inner container CAN and CANNOT do

The nested container **shares the host Linux kernel**; a container is not a VM. Rules differ by the privileges of BOTH outer and inner layers.

| Area | Typically CAN do if allowed | Cannot assume / must restrict |
|---|---|---|
| Processes | Start and terminate its **own** processes, spawn further child processes within resource quotas | Cannot normally signal the host's or other namespaces' processes; process isolation depends on PID namespace and capabilities |
| Files | Create/read files in the **filesystems mounted into it**, including private tmpfs volumes | No automatic access to Core `/data`, other plugin storage, the host filesystem or Docker socket. **But accidentally shared mounts defeat this boundary** |
| Users | Run as apparent root inside **its own user namespace**, remapped to unprivileged IDs where supported | Root inside userns does not become host root or acquire missing kernel capabilities |
| System calls | Use syscalls allowed by the host kernel, outer seccomp/AppArmor/SELinux and inner profile | Cannot override denied syscall or obtain `CAP_SYS_ADMIN` from nowhere; nested `clone/unshare/mount` may be blocked |
| Networking | Can access the networks/routes allowed to its inner/outer namespaces; a bridge-connected outer may give it outbound Internet | No automatic network/Internet denial! Require default-deny egress and an allowlisted Core network proxy for WhatsApp/WebSocket |
| Devices | Access explicitly exposed character/block devices if allowed by LSM/permissions | Cannot assume `/dev/fuse`, `/dev/kvm`, Docker daemon, raw disks or host devices. Never pass them through by default |
| Cgroups/quotas | Consume CPU, memory, processes up to the **outer** container's enforced maximum | Inner per-plugin cgroup management needs delegation; nested quotas may not be enforceable on normal Compose hosts |
| Overlay/mount | With adequate permissions, use `overlayfs`/`fuse-overlayfs` or simple copy-on-write storage | Overlay nesting may fail. `vfs` fallback is much slower and uses much more disk; mounts may need disallowed syscalls |
| Kubernetes/Portainer/Docker host | Operate the **inner** runtime API, if its own namespace/daemon starts | Does not receive the host Docker Engine API unless its socket/TCP endpoint is deliberately supplied |
| Identity/IPC | Call an authenticated API exposed by the Core and request narrowly scoped broker capabilities | It must NOT choose its trusted plugin ID, grant itself permissions, read other tenants, or query Core SQLite directly |
| Secrets | Read credentials deliberately supplied to that worker | Without mounts/environment injection it should never see IMAP/SMTP OAuth tokens, encryption keys or another plugin's secrets |
| Updates/reboots | Restart or recreate its own nested instances when its runtime supports it | Portainer sees the **outer** Runner, not necessarily every inner worker; persistence/backup/reconciliation must be implemented |

**Principle of least privilege:** An inner container cannot generally *gain* capabilities denied to the outer container, but rootless and nested namespaces are not an unconditional security guarantee. Kernel vulnerabilities, permissive mounts, default outbound network or a compromised highly privileged supervisor can still break the intended isolation. Running an inner container with `--privileged` is never an acceptable shortcut even when outer restrictions exist.

## Where the Permission Broker fits

The proposed single-YAML deployment has **two services**: (1) Postmaster Core (existing MCP, mail, storage, memory, tracking, UI) plus typed Permission Broker; (2) a Plugin Runner with **no shared Core data/credentials/host Docker socket**. Any nested engine would be internal to the second service, and plugin-to-Core calls would be constrained through a trusted, authenticated transport.

Core checks: verified plugin ID + **exact installed artifact digest** + caller/account/project consent + requested operation + resource ID + selected resource ACL + audit/revocation. A plugin that gets `files.shared.read` for one `file_id` must not be able to read a second file, discover the DB path or send email. Even an approved network permission must pass an egress proxy with host/domain/IP validation and WebSocket restrictions.

The existing `SO_PEERCRED` demo in draft PR #138 authenticates local Linux socket peers, but **it is not automatically enough across two independently isolated Compose services**. The production transport needs a properly constrained Unix socket/shared IPC identity model or mTLS/service identities with replay protection and artifact-bound plugin identity. Neither localhost TCP nor a plugin-provided `plugin_id` is authentication.

## Hard acceptance gates before choosing a runtime

1. **Works on unchanged Docker/Portainer host:** no operator `sudo`, no Sysbox installation, no `daemon.json` editing, no host sysctl/userns/module changes.
2. **No `privileged: true` and no host Docker socket**. We do not silently relax host seccomp/AppArmor or expose `/dev/fuse` merely to make a test green.
3. **Two simultaneously running workers:** isolate files, processes, identity, network, credentials and resource quotas; survive one crash without affecting the other.
4. **No direct plugin egress:** outbound HTTPS/WhatsApp WebSockets only through an explicit allowlist proxy, hardened against DNS rebinding/SSRF.
5. **Compatibility and reliability:** restart/recovery, shutdown/revocation, software updates, rollback, persistence and host resource visibility.
6. **Core safety:** no access to legacy v9 `/data`/Docker socket; actual per-account and per-file ACLs checked after capability grants.
7. **Security testing:** kernel/LSM constraints, syscall audit, sandbox escape attempts within reasonable CI safety limits, denial paths and concurrent workers.
8. **Migration:** independent v9→v10 YAML/data-preservation tests and safe release-feed gate #133 before any deployment.

If no nested engine meets the first two criteria, **do not** weaken permissions to force it. Use a predeclared two-container Core + Runner design with verified in-process sandboxing for trusted modules first, or reconsider optional host-supported dedicated plugin containers. **Arbitrary community ZIP execution stays disabled until isolation is proven.**

## Authoritative technical references

- Docker's own `dind-rootless` documentation: https://hub.docker.com/_/docker (documents `--privileged` for the standard supported setup)
- Docker rootless restrictions: https://docs.docker.com/engine/security/rootless/
- Podman rootless/storage: https://docs.podman.io/en/stable/markdown/podman.1.html
- Sysbox prerequisite and OCI runtime install: https://github.com/nestybox/sysbox/blob/master/docs/user-guide/install-package.md
- Sysbox nested container restrictions: https://github.com/nestybox/sysbox/blob/master/docs/user-guide/limitations.md
- Linux namespaces: https://man7.org/linux/man-pages/man7/user_namespaces.7.html

**No deployment changes** to the user's existing Postmaster beta, Portainer YAML, database, mail accounts, files, MCP memories or credentials. This PR is purely a non-publishing compatibility experiment.
