# v10 OSS — optional rootless network/IPC/UTS namespace fence

**Development-only stacked draft after seccomp PR #167; no deployed mail/MCP/WebGUI or Portainer delta.**

## Why namespace isolation complements seccomp

Seccomp's signed-worker policy denies IP and non-AF_UNIX socket creation, but as a negative syscall filter it cannot alone prove that a process is on a different network stack. With `require_network_namespace=True`, the trusted Core launcher now sets a single fixed child-environment marker. The signed Rust worker responds by calling Linux `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS)` **before reading WASM bytes**, pins a one-UID/GID mapping to the original unprivileged invoking user, and denies `setgroups`. It verifies that the namespace inode actually changed, then installs existing rlimits, `no_new_privs`, and the seccomp policy.

There is **no silent fallback** if Linux user namespaces are disabled by container, AppArmor or sysctl policy. Missing `/proc`, an invalid marker, failed UID/GID mapping or failed kernel `unshare` ends the worker before Wasmtime sees the verified component. Default constructor behavior remains unchanged: no attempt to create namespaces and no host settings touched. The launcher must still run as a nonroot Core user.

After verified-bytes compilation, Rust's WIT ABI validation, and exact Unix `SO_PEERCRED` PID+UID receipt, the Core independently compares `/proc/<child-PID>/ns/net` against its **own** `/proc/self/ns/net` inode before activating a signed installation. The Rust probe is not accepted as a substitute for this host-side kernel check.

## Host API and tests

`CoreSignedExternalRunnerLauncher(runner_binary=..., private_socket_dir=..., require_network_namespace=True)` is an explicit host-only opt-in. The guest cannot set the policy through WIT, manifest metadata, MCP tool arguments or a plugin capability. Signed package trust, generation fencing and capability checks are unchanged.

`postmaster-plugin-runner --namespace-isolation-probe` is a throwaway developer-gated command using the same Rust entry path, returning the observed network namespace change and kernel seccomp mode. `tests/test_v10_signed_worker_network_namespace.py` always checks default-off and malformed policy denial; its real isolated-kernel acceptance test runs **only** if a nonroot operator explicitly sets `POSTMASTER_V10_TEST_USERNS=1`. Standard GitHub CI does **not** assert namespace support on runners where user namespaces are disabled; all signed-Runner and seccomp tests still execute.

## Deliberate security limits

- This creates a separate **network, IPC and UTS** namespace and unprivileged user namespace, but does **not** restrict filesystem view. A mount-namespace/rootfs confinement layer, dedicated plugin UID, cgroup v2 and a true seccomp syscall allowlist remain separate blockers.
- Unix-domain IPC remains in the same mounted filesystem for the Core to connect, and kernel `SO_PEERCRED` plus exact PID and SHA/generation checks remain mandatory.
- A private network namespace is not an entitlement to direct internet access. Eventual WhatsApp/LinkedIn/CRM egress must go through **Core-brokered, separately approved** tools with destinations, API credentials and audit scope; plugin WASM must not receive host-wide environment/network privileges.
- This is not a generally deployable sandbox, and it is not enabled in the production server or Portainer Compose.
