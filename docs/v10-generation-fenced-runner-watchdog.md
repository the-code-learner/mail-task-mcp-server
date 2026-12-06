# v10 OSS — generation-fenced failure isolation and opt-in signed Runner watchdog

**Stacked development-only draft on PR #164. Not production enabled.** No server/runtime/Portainer integration and no SaaS/closed-source code.

## Why this matters

A signed rollback intentionally loads an *old binary hash* into a *new generation*. The previous supervisor used a check followed by a disable operation based on tenant, plugin and SHA alone. A concurrent cutover to the same SHA could pass the earlier check and wrongly disable the newly rolled-back worker.

`CoreAuthorityLedger.disable_installation_by_host(..., expected_generation=N)` now performs **one atomic SQL UPDATE** with the generation predicate. If the exact generation is no longer enabled, the operation fails before touching any grant or writing an audit event. Existing callers without a generation retain their API. The signed Runner supervisor always supplies its own immutable generation. The durable journal additionally checks tenant, installation, SHA and generation for worker failure, so an old watcher cannot disable a newer signed package.

## Opt-in watchdog API

`CoreSignedRunnerWatchdog(supervisor=..., interval_seconds=1.0)` provides trusted host-only explicit enrollment and lifecycle:

- `enroll_by_host(install, authorized_actor=..., user_confirmed=True)` reuses supervisor verification of the currently active authority, signed journal and pinned WIT contract. A new generation requires a new enrollment; no auto-adoption.
- `poll_once_by_host()` performs an immediate deterministic pass. `start_by_host(authorized_actor=..., user_confirmed=True)` starts an opt-in daemon thread that periodically performs this pass. It never bootstraps itself on import or startup.
- A dead/invalid child is quarantined by the existing signed supervisor, which revokes exact authority/grants, disables the signed journal record, retires WIT imports and kills the original process group. Its status becomes `quarantined`.
- `stop_by_host()` stops **only monitoring**. `unenroll_by_host(install)` removes only the exact watched incarnation; neither operation terminates a healthy worker or revokes grants.
- The watchdog never reinstalls packages, restarts workers, retries failed calls, restores previous generations or issues permissions. Status is diagnostic and in-memory, not an authorization source.
- Generation replacement is identity-guarded: late results from an old poll cannot overwrite the status of the newer enrolled worker.

## Tests

`tests/test_v10_signed_upgrade_supervised_runner.py` adds real Wasmtime regression coverage for same-SHA rollback generation 1→2→3, rejected stale SQL disable with generation 1 against active generation 3, valid current-generation disable, opt-in/consent enforcement, periodic detection of a killed Rust process and clean stop retaining a healthy worker. The existing upgrade-supervisor CI compiles these modules and runs this suite after building Rust, plus prior authority/trust/WIT tests.

## Remaining production blockers

This is not a full sandbox or unattended production service. No dedicated UID, Linux namespaces, cgroup budgets, seccomp, systemd/Kubernetes supervision, durable watchdog enrollment or distributed cross-process signing-key revocation atomicity. A host crash still requires explicit recovery with prior signing and Core installation checks; no grant renewal. The watchdog is kept deliberately disconnected from the deployed mail/MCP/WebGUI paths.
