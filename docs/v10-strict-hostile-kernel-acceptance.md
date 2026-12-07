# Postmaster v10 — strict hostile Linux kernel acceptance

This is an opt-in kernel integration test for security issue #136, **NOT** a production sandbox attestation or release switch.

The test sends one fixed host admission byte only AFTER the test-owned Rust process has been admitted to a delegated Linux cgroup v2. After that it runs exactly the security profile of externally signed Wasmtime: rootless user/net/IPC/UTS namespaces, OS rlimits, no_new_privs, seccomp and ABI3+ Landlock. No guest WASM or credentials are loaded.

An adversarial probe verifies Linux denies reads of synthetic Core/foreign-plugin secrets, file creation outside the private IPC area, proc environment/mount access, IPv4 and IPv6 sockets, connect(), fork-like clone(), and that the Core-owned Unix socket creation still succeeds.

Run ONLY on an ephemeral nonroot Linux host (not the deployed v9) with Rust Runner compiled and an **already delegated** cgroup v2 subtree with memory/cpu/pids controller delegation. The test never creates a host cgroup mount or changes a system-wide delegation. Set:

- POSTMASTER_V10_RUNNER_BIN to the compiled Rust Runner absolute path
- POSTMASTER_V10_TEST_STRICT_CGROUP_ROOT to the existing owned, delegated cgroup v2 root
- PYTHONPATH to the repository src directory

Then run:

    python -m unittest discover -s tests -p test_v10_strict_hostile_kernel_acceptance.py -v

The real hostile test is explicitly SKIPPED if the cgroup root/binary is absent. If the root is specified but the kernel rejects a required control, the real test FAILS rather than falsely reporting success. The test cannot close #136 until identical hostile behaviour is proven under the actual v10 Portainer deployment, including raw file descriptors, socket families, app permissions, mount semantics, cgroup cleanup and crash containment.
