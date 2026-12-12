# Postmaster v10 — real v9 synthetic state into first isolated v10 OCI: fresh, staging and rollback

**Draft stacked on #330 → #329 → #328 → #327. Not a release or live migration.**

PR #330 demonstrated a genuine compiled Wasmtime Runner, original Core v10
ASGI lifespan, SDK MCP read-only FileStore and brokered Unix IPC inside a
Python 3.12.16 / Debian trixie **immutable digest-pinned** OCI container,
built with all **66 source-locked Python wheels** and **no Docker build RUN
network**. This step adds real *application-store state tests* inside the
**same OCI runtime**, rather than assuming old host-only migration tests
guarantee the new Python/glibc/container environment preserves everything.

## What actually runs

The CI stays a *development-only* GitHub Actions runner. It builds the same
source-locked image and keeps the original six nonroot Core/Runner tests. A
second fresh temporary container starts from the same OCI image using only the
test-specific `--ci-synthetic-migration` mode and explicitly sets
`POSTMASTER_V10_DEV_ONLY=1`. Its Docker configuration is verified:
`--init --network=none --read-only --cap-drop=ALL
--security-opt=no-new-privileges:true`, UID/GID 65532, bounded CPU/memory/PIDs,
a **private `/tmp` tmpfs** and **zero bind mounts**. No `/data`, v9 volume,
real Portainer environment or mail secret is present.

Before running, the entrypoint checks actual CPython ABI, pinned wheel versions,
immutable original Git revision, Linux distro, nonroot identity, absence of
SMTP/IMAP credentials, network interfaces restricted to `lo`, absence of
`/data`, no writable source and the *real compiled* Rust Wasmtime self-test.
It never imports legacy `postmaster.runtime` or `postmaster.server` (which
would bootstrap the full v9 networked app).

`ci/v10_container_migration_probe.py` loads exactly **70 original
application-store and upgrade/rollback test cases across 8 already existing
source files** from inside the container (fixed per-module counts; if any are
removed the gate fails):

| Original test module | Cases | What is exercised |
|---|---:|---|
| `test_v10_full_real_app_upgrade_pipeline` | 11 | Original v9 encrypted accounts, stored files, analytics/tracking, scheduler, full private synthetic environment, unified fresh/upgrade preflight, backup and rollback |
| `test_v10_real_v9_services_roundtrip` | 2 | Actual v9 account/file/analytics/scheduler APIs reopen a cloned backup, real encrypted secret and pending-mail rows, fresh installation |
| `test_v10_state_transition` | 10 | Entire data+code migration, source hashes and empty directories, owner/modes/xattrs, absolute path/symlink/overlap protections, wrong pin/tamper rejection |
| `test_v10_v9_restore_rehearsal` | 5 | Isolated v9 rollback clone of code and data, original immutable SQLite and stored files |
| `test_v10_legacy_v7_v8_app_migrations` | 3 | Original early-version encrypted account/mail and scheduler schema compatibility |
| `test_v10_scheduled_mail_cutover_audit` | 10 | Pending queued SMTP job preservation, dangerous resends and in-doubt handoff refusal |
| `test_v10_install_preflight` | 6 | Unified fresh installation vs legacy migration admission with unsafe paths/credentials refused |
| `test_v10_original_db_secret_inventory_gate` | 23 | Unknown original SQLite/secret inventory guard against silently dropping plugin/custom stores |

All input files and fake credentials are constructed *at test time* in the
disposable nonroot container /tmp, using original first-party constructors.
The fixture calls the explicitly operator-gated offline backup only for its
**own synthetic, already stopped** test state. The original source and backup
are verified unchanged after staging and restore; intentionally tampered
copies, keys, environmental values, missing original files and pending email
in-doubt conditions must fail.

## Explicit nonclaims

A green CI means *this exact container's synthetic fixtures and original
application test assertions* survived; it is **not** evidence that the actual
deployed v9 production volumes, every historical release schema, custom
third-party plugin data, external Portainer secret reconciliation or the
entire future v10 operational daemon have been migrated. This probe cannot
read production data by design. It does not open mail network sockets, perform
full HTTP ingress integration, run production scheduler workers, publish an
image or authorize a cutover.

Result flags remain `production_ready=false`,
`full_v10_daemon_operational=false`,
`external_portainer_secrets_verified=false`,
`real_user_v9_data_migrated=false`,
`live_cutover_authorized=false`. The user machine and v9 stay untouched.

**Later release gates** need full real-service startup/supervision (including
SMTP/IMAP offline default, queue recovery, consent), cryptographically
verified upstream image provenance, genuine first-install v10 setup and
fail-safe migration adapters/rollback validation against anonymized or
operator-approved external source inventories — before any actual user-machine
test, and with independent explicit user authorization for live activity.
