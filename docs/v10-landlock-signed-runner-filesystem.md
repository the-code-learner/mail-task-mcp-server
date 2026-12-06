# Postmaster MCP v10 OSS — signed Rust WASM Landlock filesystem confinement

**Development-only stacked draft after PR #169. This does not enable any installed plugin, production MCP/WebGUI/mail path, Portainer Compose change or SaaS capability.**

## Scope and trust boundary

The external signed WASM worker already receives the verified component over a bounded anonymous stdin pipe, has a fixed WIT ABI, an authenticated Unix-domain Core socket, Rust Wasmtime resource limits, Linux seccomp deny policy and optional rootless network namespaces/cgroup v2. A private **Landlock** filesystem policy adds a kernel-enforced restriction on the trusted Rust host worker's own path-based filesystem accesses. This is separate from Wasmtime's default **no-WASI** guest isolation.

The trusted Core may explicitly construct:

```python
CoreSignedExternalRunnerLauncher(
    runner_binary=trusted_rust_binary,
    private_socket_dir=private_core_owned_mode_0700_dir,
    require_landlock=True,
)
```

The Python launcher passes only a fixed `POSTMASTER_V10_REQUIRE_LANDLOCK=1` process environment marker (no inherited Core secrets). The plugin manifest, guest WIT component and MCP client cannot request or disable the policy. Without this opt-in the existing development Runner behavior remains unchanged. Invalid direct marker values fail closed.

## What the actual Rust process enforces

For Linux x86_64/aarch64 with Landlock **ABI >=3**, before receiving a single signed guest WASM byte from stdin:

1. Verify the nonroot process identity and the absolute, canonical, **owned 0700, nonsymlink** IPC directory selected by the Core host.
2. Require the existing `PR_SET_NO_NEW_PRIVS` state set earlier in the signed Runner's hardening path.
3. Create a Landlock ruleset handling filesystem execute/read/write/remove/create rights plus `REFER` and `TRUNCATE`; ABI >=5 additionally handles `IOCTL_DEV`. Deny all covered rights unless explicitly granted.
4. Pin the exact already-owned IPC directory inode with `O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, add a narrow `PATH_BENEATH` exception permitting **only** `READ_DIR | MAKE_SOCK | REMOVE_FILE` for the private socket directory.
5. Call `landlock_restrict_self`. Any failure terminates the worker before Wasmtime is allowed to see the signed component. Existing seccomp, rlimits and Core SO_PEERCRED checks remain in force.

A signed plugin is NOT automatically granted host filesystem access. File resources must eventually be accessed through separate broker-authorized Core WIT services. Arbitrary host-path grant requests are not supported here.

## Real acceptance tests

`tests/test_v10_signed_worker_landlock.py` runs the **actual Rust executable** in a throwaway subprocess, with a Core-owned private socket directory and a secret file outside it. With Landlock selected, the kernel must deny reading that external file while allowing creation/cleanup of a Unix listener in the selected directory. Without the option, baseline developer probe behavior is unchanged; malformed markers are rejected. The opt-in positive test also creates and executes a genuine *Ed25519-signed* Wasmtime Component Model through the existing Core installer, verifies the Unix IPC bridge, and confirms that independently approved Core contact permissions are still required for WIT imports.

The dedicated `v10-landlock-filesystem-ci.yml` workflow compiles Rust and runs the existing signed/IPC/seccomp/namespace regressions. It queries the runner's actual Landlock ABI via kernel syscall. If ABI >=3 is available, the real Landlock denial and signed-component test become **mandatory**, failing CI if confinement is not applied. On kernels that do not support it, these two tests explicitly skip rather than claiming the feature was validated. On an externally managed host the positive test may be explicitly enabled with `POSTMASTER_V10_TEST_LANDLOCK=1`, in which case failure is a real test failure.

## Important limits and prerequisites for production

- Landlock is **path-based**; it does not prevent reading a file descriptor opened **before** the restriction. The launcher creates the child with `close_fds=True`, no passed secrets, a bounded stdin pipe, a suppressed stdout and a diagnostic stderr pipe; the guest has no default WASI, filesystem or raw FD imports. File descriptors introduced by future host integrations must be reviewed.
- Landlock is not a mount namespace, chroot or replacement for dedicated plugin users, seccomp allowlists, network namespace confinement, cgroup budgets or Core capability ACLs. `stat` metadata and some non-path interfaces are not fully mediated; never call this total filesystem invisibility.
- Core verifies the signed component, exact WIT catalog, publisher trust, process PID+UID and installation generation. A positive kernel Landlock runtime proof is needed to claim OS-level filesystem restrictions; an IPC self-report alone would not prove it.
- The current plugin world remains the limited synthetic two-slot Component Model, not the general extensible plugin ecosystem or a deployed plugin marketplace.
- The rootless namespace mode was corrected in the same stacked development branch to preserve the **original nonroot numeric UID/GID inside and outside** the new namespace, avoiding UID 0 inside a user namespace and preserving Unix SO_PEERCRED expectations. Genuine namespace tests must run on a host with user namespaces enabled.
- Further work: isolated mount/rootfs namespaces, immutable plugin runtime image and execution files, true seccomp syscall allowlists, destination-scoped network service brokers and crash reconciliation.

Do not merge or deploy this draft without kernel-backed acceptance and a complete reviewed sandbox design.
