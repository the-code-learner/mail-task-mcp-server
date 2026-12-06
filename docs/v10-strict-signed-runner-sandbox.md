# Postmaster MCP v10 OSS — strict signed Runner sandbox admission

This is an **opt-in, development-only strict profile**, not a production
sandbox attestation or deployment switch. The original signed-component
fixture path and v9 Portainer deployment remain unchanged.

## Why this matters

The original v10 Core launcher could independently request cgroup v2,
network/user/IPC/UTS namespaces and Landlock. A test fixture or future
host integration could inadvertently request only one or two of them
and misreport a signed component as fully isolated.

The new host-only option
`CoreSignedExternalRunnerLauncher(require_complete_sandbox=True)` is
accepted **only** if all three other original requirements are present:

1. A `CoreLinuxCgroupV2Admission` with kernel delegated
   memory/cpu/pids controllers. The gate's actual `_verify_root()` runs
   **before spawning a worker**. Its original `admit_before_wasm` still
   places the exact PID inside a budgeted cgroup before any guest bytes.
2. `require_network_namespace=True`, which uses the original rootless
   `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS` entry,
   with nonroot identity-preserving UID/GID mappings. The Core checks the
   child and host net namespace inodes differ before accepting IPC.
3. `require_landlock=True`, which invokes the actual Landlock ABI3+
   kernel restrictions to deny all paths except Core-owned Unix IPC
   directory operations, before WASM input.

The Python launcher passes a **new Core-owned fixed marker** only in the
complete profile; it cannot be selected by a plugin manifest, guest WIT
argument, MCP agent or browser. The Rust worker independently verifies
that its kernel namespace and Landlock calls succeeded and that Linux
`PR_SET_NO_NEW_PRIVS` and seccomp filter mode 2 are in force, **before
reading any external component bytes**. An invalid marker, missing
Landlock, unavailable user namespaces or a partial profile fail closed.

The Core also reads `/proc/<pid>/status` for exactly the authenticated
worker PID, checks that real/effective/saved/FS UIDs match the expected
nonroot Core identity, and requires `NoNewPrivs=1`,
`Seccomp=2` and at least one kernel seccomp filter. Duplicates,
truncated/oversized evidence, unexpected values or vanished children are
denied. It checks the exact PID remains in the original admitted cgroup
before returning a signed Runner session.

**Scope note:** `/proc` alone does not prove a specific Landlock
ruleset, denial of all network access, host deployment suitability,
cgroup delegation safety or safety of arbitrary Python/native plugin
execution. The Rust Landlock call and Core-held original cgroup records
provide the separate components. All actual isolation properties still
require an adversarial test on the final Linux/Portainer host, including
syscall allowlist, cgroup permissions, filesystem, network/IPv6, file
descriptors and hostile child-process attempts. This profile does **not**
close security blocker #136.

## Tests and no-budget execution

`tests/test_v10_strict_signed_runner_profile.py` checks missing
components, boolean-only host marker, exact PID/UID kernel status parsing,
duplicate evidence and ordering of every guest-before-boundary step.
Rust includes pure default-off/invalid-marker tests. These can be
executed in the consolidated Kaggle CPU suite, not by opening a new
GitHub PR or consuming GitHub Actions minutes.

No automatic plugin start, sandbox activation or release update occurs.
