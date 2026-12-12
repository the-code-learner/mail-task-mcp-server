# Postmaster v10 deployment and v9 latest-beta migration — DEVELOPMENT DRAFT

**Not a production upgrade procedure. Do not apply a v10 YAML to a running v9 stack.**
Tracking: issue #130; plugin architecture #128; WhatsApp source PR #48.

## Hard guarantee

The currently installed **latest beta** (precise running build must be verified before migration) has existing persistent state. The clean break is **only deployment/runtime architecture**. No DB, account, encrypted credential/key, Stored File, memory, skill, project, contact, tracking history, structured data, scheduler task, pending email, or update preference is expendable.

The v9 Compose file defines:
- `mcp_data:/data` — live DBs, crypto keys, Stored Files, caches and other data.
- `mcp_code:/opt/postmaster` — downloaded core source **and some state** such as `.postmaster-runtime-control.json` with release-channel/selector preferences.
- `mcp_venv:/opt/venv` — rebuildable Python environment (not normally application state).

**Actual Docker volume names are Compose-stack-scoped** (e.g. the prefix may differ from `mcp_data`); check Portainer/Compose and actual container Mounts, not just the YAML names.

Do not create a new empty volume under a different name then assume user data was migrated. Do not run `docker compose down -v`, `docker volume prune`, remove stacks with volume deletion, or overwrite existing DBs.

## Stage 0: identify live state (no changes)

Before finalizing deployment or migrations, document:
- Exact running Postmaster version and release channel, and whether code is pinned or latest.
- Portainer stack/project, container identity, effective config, absolute source mounts and actual named volumes.
- `/data` file tree, database schema versions, SQLite WAL/SHM state, key files, Stored Files and metadata; paths/contents of all state outside `/data` (especially `/opt/postmaster/.postmaster-runtime-control.json`).
- Scheduler execution state and pending deliveries; do **not** have v9 and v10 workers running simultaneously against one writable dataset.
- Existing secrets supplied via private Portainer stack/environment that cannot be reconstructed from exported database files. Do not print them in reports.

**Safe inspection of actual Docker volume names** (do not share full Docker inspect output: it includes environment secrets):

```bash
docker inspect --format '{{json .Mounts}}' postmaster-mcp > mounts-only.json
python scripts/v10_discover_volumes.py --mounts-json mounts-only.json
```

This reports the actual named volumes for `/data`, `/opt/postmaster` and `/opt/venv` without host bind paths. It refuses to recommend migration if either the data or code persistent mount is missing/unrecognized. The container name may be different in Portainer: inspect the correct running beta container. Treat `mounts-only.json` as local diagnostic material; it is not a full migration approval or a backup.

The first script in this development PR provides a read-only **summary** (not a complete independent migration proof):

```bash
python scripts/v10_migration_safety.py \
  --data-root /data --code-root /opt/postmaster --inventory
```

It prints aggregate counts only, without exposing file names, IPs, credentials or message contents. It does read files to hash them and runs SQLite integrity checks, so run in a maintenance window when practical. Verify all DBs are readable before proceeding. Never share its private detailed manifest publicly.

## Stage 1: take a consistent, verified offline backup

1. Stop/disable all Postmaster writers, scheduled-email workers, mail synchronizers and competing v9/v10 instances **under explicit maintainer approval**.
2. Run the backup tool in an **offline maintenance environment** with the correct v9 data and code volumes mounted, and a **separate, secured destination** not nested in either source volume. Ensure enough disk space and protect the destination from untrusted users.
3. Example conceptual CLI, not a preconfigured Docker/Portainer command:

```bash
python scripts/v10_migration_safety.py \
  --data-root /data --code-root /opt/postmaster \
  --offline-backup /backup/postmaster-v9-before-v10 \
  --stopped-confirmed
```

The original v9 YAML creates `/opt/postmaster/current` as a symlink into `/opt/postmaster/releases`. The backup tool preserves **internal-volume symlinks** as relocated relative symlinks and refuses links that escape source volumes. Never follow the old absolute symlink into the live source after restoring.

4. **Independently verify** the offline backup (with the same secured offline access) before migrating:

```bash
python scripts/v10_migration_safety.py \\
  --verify-backup /backup/postmaster-v9-before-v10
```

This re-hashes every backed-up regular file, runs SQLite integrity checks, compares the full recorded file set and structural database metadata with the private backup manifest. It fails on missing/modified content and does not print file paths or sensitive values. This verification is necessary but **not sufficient**: an isolated application-level restore test must also pass.
5. Operator confirmation is NOT an automatic lock/stop mechanism. The tool refuses backup without `--stopped-confirmed`; it cannot itself detect external writers. For SQLite databases it creates consistent logical backups through `sqlite3.Connection.backup`, runs `PRAGMA quick_check`, and includes ordinary files and crypto keys byte-for-byte, guarding against modification while copied. It does not copy transient SQLite WAL/SHM/journal files as if they were standalone recoverable database snapshots.
6. The backup manifest is **sensitive** and stored privately in the backup directory: contains file paths, hashes and DB counts, not plaintext DB rows. The CLI outputs only summary counts. Backup dir and manifest must not be uploaded as GitHub/CI artifacts.
7. Verify restoration on another isolated copy. Compare file set, file hashes, SQLite table counts and application-level invariants, then prove cryptographic keys can still decrypt relevant records. A successful copy is **not** by itself a verified restore.

The current script implements stages 0/1 **only**. A complete application-aware v9→v10 migrator and restore-verification harness remain follow-up work.

## Stage 2: new single-file v10 YAML (design direction)

The draft file `docs/examples/postmaster-v10.compose.example.yml` is **illustrative only**. A final version will use a published, verified immutable OCI core image (prefer pinned digest), normal SemVer beta tags, and optionally a plugin runner isolated from the core.

There is **no plan to keep the legacy runtime source-download + numeric-beta-transport-tag mechanism** in the new YAML. Image replacement needs a secure deployment controller (Portainer/GitOps or a dedicated narrowly scoped helper), not an unconstrained Docker socket mounted into the core or plugin worker. WebGUI/MCP may preview/approve an update; an approved controller performs the actual image transition.

The example binds the original data volume using explicit external volume name resolved from live inspection. If copying to new volumes is selected instead, preserve old volumes and use a tested backup/restore procedure.

The v10 deployment must also migrate the **runtime-control settings** from legacy `mcp_code` into a persistent v10 data/config location. Do not just discard the legacy `mcp_code` volume because source code is now supplied by an image.

## Stage 3: dry-run, rollback and cutover

- Run v10 migrations on a fully isolated copy, never against live v9 volumes while v9 is active.
- Compare first-party account identities, credentials/key decryptability, contacts, tasks, scheduler state, memory/skill inventories, file IDs/blob hashes, tracking totals, structured tables, project associations, and preference values.
- Test both v10 normal start and the old-v9 rollback **using separate snapshots**. If the schema becomes non-reversible, rollback means restoring the pre-v10 backup, not merely switching the container image.
- Run healthchecks AND data-integrity checks; a WebGUI that is healthy but displays an empty database is **not** a success.
- Only after a reviewed migration plan and specific maintainer approval, apply final v10 YAML to live Portainer.
- On any unexpected missing DB/key, wrong volume identity, schema mismatch or incomplete data comparison: **fail closed and do not cut over**.

## Standalone WhatsApp plugin

WhatsApp is **not** part of the v10 core image. Extract PR #48 into its own plugin repository and adapters after Plugin API v1 exists. Preserve WhatsApp tests/controlled acceptance requirements and separately review calendar, email-search and tracking changes in the original PR.

## Test coverage to build beyond the foundation

- Fixture created from v9 latest-beta schemas and encrypted keys (without real secrets).
- Live-volumes discovery report and detection of incorrect/empty volumes.
- Full application-level v9 snapshot → v10 migration → restore/rollback comparison.
- SQLite WAL, interrupted copy, checksum mismatch, wrong decryption key, concurrent-writer rejection.
- Version-channel preference recovery from old code volume.
- Task/SMTP idempotency around cutover (no duplicate sends).
- Plugin data lifecycle and v10 plugin upgrades with permission reapproval.

## Quiescence and metadata hardening

The operator's stopped-writers confirmation is not a kernel lock. The v10
backup now re-inventories and SHA-256 hashes **every original source file**,
including raw SQLite DBs and WAL/SHM sidecars, and all directory modes
AFTER copying; if a writer changed anything during snapshotting it does
not issue a success manifest. This is a conservative race detector, NOT
proof that other processes cannot write after the check: all v9 writers
must still be stopped under an approved maintenance window.

Every ordinary regular file and logical SQLite backup retains its original
POSIX mode; a private `0600` account DB must not silently become `0644`
when copied with SQLite's backup API. The verifier and final stage compare
original/source/staged permissions. Legacy hardlinked files are rejected
rather than silently split into unrelated files by a normal copy; these
require a dedicated preservation adapter.

## Stable snapshot journals for real v9 WAL databases

The production v9 MailAccountStore, FileStore, EmailAnalyticsStore and
SchedulerEngine default to SQLite `journal_mode=WAL`. A logical backup can
inherit that journal mode and create transient `-wal`/`-shm` files during
read-only verification, leading to inconsistent inventories. The offline
snapshot database is now explicitly normalized to `journal_mode=DELETE`
AFTER SQLite's backup API has copied the data. The original source DB's
journal mode and live files are NEVER altered. This applies only to the
separate frozen snapshot; a v10 runtime can later enable WAL on its
own verified data copy. Tests re-verify the copied DB repeatedly and
assert its original source remains in WAL mode.

## Version 3: WAL-aware full logical consistency

SQLite's own WAL checkpoint/journal cleanup can modify raw page hashes
or ephemeral WAL/SHM files during `mode=ro` inspection even with no
Postmaster writer. The previous all-raw-byte before/after comparison
could falsely reject a complete snapshot from the real v9 stores.
Source inventories now include full read-only WAL-aware logical SQL
SHA-256 digests and compare ALL original rows and schema before and
after copying. Raw non-SQLite files, permissions and directories remain
byte-for-byte/metadata checked; only journal sidecars backed by known
SQLite database files can vary. Orphan sidecars fail. The logical backup
DB is separately normalized to DELETE journal mode. Source DB is NOT
checkpointed by the tool. A live concurrent writer with changed logical
rows still fails, but stopping all actual writers remains mandatory.

## Extended Linux metadata and ACL fail-closed policy

Original volumes may contain `user.*` extended filesystem attributes
on database files, binary blobs, empty folders or the volume roots.
These are business data too. The version-3 snapshot now preserves them
(including SQLite logical backups), records opaque SHA-256 metadata
fingerprints in the private manifest, and independently verifies them
after backup, staging and the isolated original-v9 rollback rehearsal.
Any dropped/changed `user.*` attribute blocks candidate acceptance.

Linux `system.posix_acl_*`, `security.capability`, `trusted.*` and any other
non-user attributes can change process rights or owner access. They are
NOT silently discarded, translated or copied; the migration fails closed
and requires an audited ACL/label-specific adapter. No actual user
attribute values/names are emitted through the CLI or Actions logs.

## SQLite WAL/SHM transient sidecar inventory (version-3)

When SQLite's final read-only connection closes, it may checkpoint and
remove its owned -wal/-shm sidecars *between* os.walk and the subsequent
stat/open. They are NOT independent durable application files: the backed
SQLite DB is verified with WAL-aware `mode=ro`, the full logical SQL digest
and SQLite backup API. We therefore do not raw-open or raw-hash owned
journal sidecars, nor include their ephemeral POSIX mode/xattrs in the
original record parity. A journal is treated as transient **only when**
its matching regular `.db`, `.sqlite` or `.sqlite3` database exists;
unknown/orphan journals and any owned journal bearing extended attributes
fail closed. Ordinary original files that vanish still fail the snapshot.
Regression tests synthesize the exact missing-WAL enumeration race and
require stable DB logical hashes plus rejection of orphan sidecars.
