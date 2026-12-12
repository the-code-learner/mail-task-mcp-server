# Postmaster MCP v10 — signed upgrade, explicit rollback, atomic grant cutover and supervised Rust Runner

**Development-only OSS stacked draft after durable signed package journal #163.** No production MCP, WebGUI, mail, tenant SaaS, deployed Portainer YAML or live plugin activation.

## Full installed-plugin upgrade path

The `CoreSignedUpgradeCoordinator` implements a two-phase upgrade for already signed, trusted, persistent installations. The new archive is fully reverified (Ed25519, original trusted publisher key revision, exact component and WIT contract hashes, requested capabilities, publisher allowlist), then staged inside a Core-only SQLite table with a random one-time ticket. Upgrades must have strictly greater signed semver; changing signer keys requires a separate explicit host choice. The installed plugin identity and publisher ID cannot change. A version downgrade is never an ordinary upgrade.

Before touching the active plugin, the Core starts a **new isolated Rust/Wasmtime subprocess** with only the newly verified component bytes piped through stdin. Rust independently hashes, compiles and validates exact WIT imports/exports against its closed typed linker, and confirms the requested **higher installation generation** over its authenticated SO_PEERCRED PID/UID socket. Any load or WIT ABI failure terminates ONLY the candidate worker; the original authority, signed archive and grants remain active.

After successful staging and compilation, ONE `BEGIN IMMEDIATE` broker SQLite transaction:
1. Rechecks the exact previously active tenant/installation/plugin/artifact SHA/generation, original signed package revision and stage identity.
2. Revalidates current original Ed25519 publisher trust (including rejection of revoked/newly-retrusted keys).
3. Archives the previous signed ZIP and signer trust revision to durable history, for **explicit** future rollback only.
4. Revokes all previous legacy + tenant/install/generation-scoped plugin grants.
5. Updates the Core authority ledger to the new SHA256/component generation, bumps its revision and appends auditable `upgrade`/`rollback` event.
6. Replaces the installed signed ZIP BLOB, signature metadata and published version in the same SQLite transaction, and marks the stage committed.

Old Core tickets fail because the authority generation/revision and original grants changed *atomically*. The host then retires the previous in-memory WIT catalog contract, pins the new current signed contract, rechecks signer provenance and stops the entire old Runner process group. Only the new worker is reachable; **no grant or actor ACL is automatically created** for the new generation.

Failures before SQL commit keep the previous active install and its grants intact and mark the stage failed; failures after commit **disable** the new installed incarnation (fail closed), retire sockets and stop both workers. The old generation is never silently re-enabled.

## Signed rollback and anti-rollback

`rollback_by_host(current, target_generation, authorized_actor, user_confirmed=True)` looks up only a previously archived **signed** package version, checks its original publisher key trust revision against the durable trust store, re-verifies entire ZIP/Ed25519 bytes and starts the trusted binary in a **NEW generation**, e.g. gen 1 → upgrade gen 2 → rollback of signed package 1 becomes gen 3. It does NOT restore prior grants, previous authority generations or old session tickets. Downgrades through normal upgrade are denied.

The signed package history retains exact original package bytes with SHA, signer ID/revision and semver for independent review. Rollback to a package whose publisher key has been revoked, replaced or disabled fails closed.

## Rust worker hardening and Core supervision

The external signed Rust process sets OS hard limits **before reading WASM**:
- `RLIMIT_AS`: 4 GiB maximum virtual memory; `RLIMIT_CPU`: 30 seconds; `RLIMIT_NOFILE`: 64; `RLIMIT_FSIZE`: 8 MiB; `RLIMIT_CORE`: 0.
- Linux `PR_SET_NO_NEW_PRIVS` prevents elevation through child process exec. No default WASI, filesystem, HTTP, environment or subprocess imports are made available to guest WASM.
- The Core launcher uses `start_new_session=True` and `os.killpg` with SIGTERM → SIGKILL escalation, so child process-group cleanup does not leave a subprocess behind.
- Signed workers are loaded into a fresh empty Wasmtime `RunnerEngine`, with exactly Core-selected current generation. Failed binary digest/WIT verification cannot leave a partial Runner loaded.

`CoreSignedRunnerSupervisor` is an explicit **host-triggered poll-and-quarantine** supervisor (NOT an unattended daemon). It observes an exact signed installed Runner, checks that the original child is alive and its Core ledger generation active, and if the process dies or its IPC is compromised, retires only that generation's WIT contract, disables its Core authority and signed journal entry, revokes grants through the authority ledger and audits `worker_failed`. A stale previous-generation Runner cannot disable a newer signed upgrade.

`SupervisedRunnerMultiServiceClient` wraps authenticated WIT IPC and quarantines an invalid/failed transport. A normal Core permission denial remains a denial, not a worker crash.

## CI test acceptance

`tests/test_v10_signed_upgrade_supervised_runner.py` exercises actual Ed25519 signed packages, a genuine **different binary hash** created by a valid WASM Component Model custom section, real Rust subprocess upgrade gen 1→2, separate Core-granted WIT callbacks, old grant revocation and no automatic new grants, explicit signed rollback 2→3, signer rotation policy, revoked signer staged upgrade refusal, failed WIT ABI candidate leaving old plugin active, replayed/stale stages, source/outbox nonmutation, Linux `resource.prlimit` / `/proc/PID/status` no-new-privs inspection, and crash/quarantine that cannot disable later generations.

The dedicated `.github/workflows/v10-signed-upgrade-supervisor-ci.yml` compiles the real Rust Runner and reruns the durable Ed25519 key store, signed package loader, exact WIT contract, SQLite broker/authority and prior security regressions.

## Explicit non-production blockers

- The component-world ABI remains the fixed development 2-slot `postmaster:core-services/scalar-services@0.1.0` and a single allowlisted plugin ID. This is not a general dynamic signed plugin installer or plugin manager for live contacts/mail.
- Signer trust is committed in a separate private SQLite DB from the Core broker. A key revoked by another process just after cutover will deny later calls; this model does not make signer revocation atomic with remote effects or claw back scalars already disclosed to WASM.
- A crash **after** SQLite version cutover but **before** in-memory WIT re-pin leaves the signed inventory active but no process; explicit signed restart from the current durable journal is required and issues no grants. Staged precommit entries cannot execute. No automatic crash recovery or background service checks.
- Kernel rlimits and process-group kill are NOT a full sandbox: no cgroup v2 memory/CPU controller, Linux namespaces, seccomp profile, dedicated UID per plugin, network namespace, dynamic WIT import catalog or untrusted package upload UI. No claim of production isolation until these exist.
- No live deployment, merge, beta, release or Portainer single YAML changes.
