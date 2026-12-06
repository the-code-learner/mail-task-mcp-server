# v10 OSS — crash-safe partial cgroup admission cleanup

**Stacked security draft after PR #168. No production runtime activation, deployment or SaaS work.**

## Failure that was addressed

The Core's signed external WASM launcher stages a new trusted Rust subprocess and moves its exact PID to a kernel cgroup **before sending guest bytes**. A partially successful `cgroup.procs` write can move the PID successfully while a following read-back of controllers or PID membership fails. The former admission method tried to `rmdir` immediately and then raised; if tasks were still present, `rmdir` failed and the launcher never received the cgroup path. It could kill the process group but leak an orphaned cgroup and descendants.

## Exact staged cleanup

`CoreLinuxCgroupV2Admission` now tracks two distinct Core-owned sets: `_pending` for directories successfully created but not fully admitted, and `_active` for fully verified admissions. After creating the cgroup, every intermediate failure retains the random token for explicit cleanup. The signed launcher generates **one token before admission** and keeps it through the complete startup/exception path. It always terminates and reaps the trusted child before calling `abort_admission_by_host(token=...)`, even if `admit_before_wasm` never returned.

The abort operation only touches directories created by **the same** Core admission instance. An absent/foreign token does nothing. For a tracked token it issues Linux `cgroup.kill`, verifies `cgroup.procs` is empty, then removes the cgroup and its pending/active ownership record. If cleanup is incomplete, it returns false and the caller reports a **separate fail-closed error** instead of silently claiming successful cleanup. No future guest or plugin can request this host-only cleanup.

The normal successful Runner shutdown also uses a bounded 20-check teardown loop after kernel `cgroup.kill`, and reports a hard failure if the exact owned cgroup remains occupied instead of silently ignoring failed `rmdir`. Signed worker shutdown is also serialized with a per-session host lock, marks successful cleanup as complete, and is idempotent under repeated or concurrent supervisor/installer calls. If cgroup cleanup fails, the session remains retryable instead of incorrectly marking cleanup complete. The Runner stderr pipe is closed even when cgroup teardown fails.

This is an exception safety and resource ownership improvement, not a distributed crash recovery facility: if the Core process itself crashes before cleanup, the in-memory token registry is lost, and operator-supervised stale cgroup reconciliation remains a production blocker.

## Tests

`tests/test_v10_cgroup_stage_abort.py` injects a synthetic kernel membership read-back failure *after PID placement*, verifies the stage remains registered, rejects foreign tokens, and tests fail-closed abort and successful simulated post-reap cleanup. The real-kernel opt-in suite adds a second test on a genuinely delegated nonroot cgroup v2 host: admit, kill/reap child, issue exact abort, verify the cgroup is gone. Standard CI executes deterministic synthetic coverage and skips actual delegated-kernel tests without a specifically configured host.

The existing signed Rust Wasmtime, seccomp and namespace tests remain enabled, and this work does not change any live mail, MCP tool or WebGUI behavior.
