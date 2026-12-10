# v10 — original source-backed STATEFUL Compose first install + migration/rollback rehearsal

**OSS PREPRODUCTION DRAFT; isolated GitHub Actions only.** This does NOT
install, replace, stop or restart a Postmaster v9 instance, and does NOT
authorize deployment to any operator machine. It is stacked on #367's
verified signed OCI monotonic FULL WAL, #366 actual process crash recovery
and #365 whole signed executable OCI archive.

## What becomes executable

Earlier #364 executed one finite Docker Compose Core supervision cycle with
**no storage**. Earlier independent CI `docker create` invocations proved
five distinct isolated OCI executions could share a disposable named volume
and re-open real v9 application stores, but this was **not a declarative
Compose multi-phase installation/migration path**.

This PR adds actual
`ci/v10-offline-stateful-operator-compose-rehearsal.yml` and strict
`scripts/v10_ci_stateful_compose_isolation_audit.py`:

- A preverified `postmaster-v10-local-ci-only:smoke` image whose full
  source SHA, runnable OCI manifest SHA, image archive SHA256 and original
  isolated Wasmtime/MCP/SMTP/runtime tests were validated before use.
  `pull_policy: never`; no registry, re-build, release, auto-update
  or production entrypoint can be selected.
- ONE **new, CI-run-and-attempt-unique, labelled Docker named volume**,
  created on the GitHub host only after a negative existence probe. It is
  declared `external: true` in Compose. Using any historical v9 user
  storage, any host bind, any second mount, host port, Compose network,
  privileged mode, exposed credentials or added service is a fatal denial.
- A nonroot 65532:65532 readonly-rootfs Core, all Linux capabilities dropped,
  no-new-privileges, `network_mode: none`, private tmpfs, bounded CPU,
  memory and PIDs, and forced `restart: no`.
- **Actual** `docker compose config --format json` normalizes the source
  YAML for EVERY phase; the independent stdlib auditor rejects extra JSON
  keys (including duplicates), any altered service, network, volume,
  command, secret, image or mount. The CI host then **separately verifies
  `docker inspect` HostConfig/actual Mounts** against the external volume
  name and isolation policy *before starting* the container.
- Real `docker compose create --no-build`, `start`, `docker wait`, typed
  original JSON receipt validation and `rm -sf` for each phase. A
  **different OCI process/container ID** must run every phase, with the
  shared volume retaining original v9 synthetic state.
- The original `ci/v10_container_cross_restart_rehearsal.py` uses real
  first-party v9 MailAccountStore/FileStore/Analytics/Scheduler constructors
  and raw encrypted fixture key/SQLite files, complete v3 original data+code
  backup and original source SHA manifest audit. Its five **fixed** phases:
  `v9-seed` → `v10-stage` → `v9-reopen` → `stage-tamper` →
  `fresh`. The external CI host saves the seeded v9 manifest digest
  outside the writable named volume and passes it back only to later
  phases. A maliciously edited volume cannot update that independent pin.
- Original v9 restored encrypted account IMAP/SMTP tokens, stored file
  bytes and owners, delivery tracking identity and pending scheduler
  mail jobs are re-opened in another process with **no mail workers**.
  Deliberate modification of the *staged v10* original stored blob must
  cause the **original complete v10 preflight** to refuse use, while
  the frozen v9 source/backup/rollback remains recoverable.
- A totally **disjoint, empty fresh installation** is staged afterwards
  and audited using the first-party `preflight_fresh` rather than
  fabricated migration credentials.

The **existing fast, read-only Compose** workflow
`.github/workflows/v10-ci-isolated-compose-config-gate.yml`
runs `docker compose config --format json` for **all five actual YAML
phase substitutions** before the full CPython/Rust OCI job. It exercises
the exact same independent auditor and the 42 mutation + 9 wiring tests,
with a fixture-only synthetic 64-hex manifest pin, without creating any
Docker image, volume or container. The full OCI workflow then repeats the
same checks against a real independently seeded original v9 backup pin,
checks actual Docker mounts and starts the five separate containers.

The independent host source tests require the real five phase commands,
exact external volume, actual Compose normalization, SHA pin inheritance,
container HostConfig verification and unconditional cleanup. The 42
source-independent Compose JSON mutation tests cover unauthorized extra
services/networks/host mounts, ghost/legacy volumes, environment secrets,
privileges and incorrect original source manifest pins.

## Exact safety boundary

A green five-phase CI rehearsal is **not a complete v10 installer**:
the candidate still has a finite synthetic preproduction entrypoint,
no durable live Core and isolated Runner/Ingress/Egress production stack,
no independent release publisher registry provenance, no complete original
custom-plugin migration adapters or operator-approved activation. This does
not read *your* v9 volumes, emails, credentials or Portainer configuration.

No v10 Compose resource can be started without explicit CI-only environment;
all output carries `complete_deployable_v10_installer=false`,
`real_user_v9_data_loaded=false`, `production_ready=false`,
`live_cutover_authorized=false`. The user machine must remain untouched
until a complete, verified and rollback-safe v10 implementation is available.
