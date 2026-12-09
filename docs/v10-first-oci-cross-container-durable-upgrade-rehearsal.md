# v10 — actual persistent Docker volume across five isolated original v9/v10 processes

**OSS draft, source-built CI-only. Stacked on #334 → #333 → #332 → #331 → #330.**
The v9 production service, its files and its Portainer configuration are never
mounted, accessed, stopped, deployed, upgraded or restarted by this test.

## Why this step follows the real signed plugin acceptance

#334 proved **125/125 genuine original signed Rust/Wasmtime WIT/owner-grant
integration cases** in the Python3.12.16/66-locked-wheel/128-locked-crate
offline OCI; #333 proved actual Linux seccomp+Landlock enforced on the
original eight-service Core; #331 proved **70/70 original v9 app-store
synthetic migration cases**. Those datasets were entirely generated inside
one Docker container's disposable /tmp. A successful same-process test
cannot prove that a new container correctly sees its predecessor's data.

This step creates ONE **new, explicitly CI-labeled, run-unique Docker named
volume** and launches **five NEW independent disposable containers** using
the same reviewed digest-pinned original source-built OCI image. No host
bind mounts. Every container is `--init --network=none --read-only
--cap-drop=ALL --security-opt=no-new-privileges:true`, UID/GID 65532,
CPU/memory/PIDs bounded, private `/tmp` and exactly one shared writable
test-only named mount at `/mnt/postmaster-v10-fixture-state`. No `/data`
or network email credentials are present. The host checks both Docker's
`HostConfig.Binds` and actual `Mounts` for exactly the created volume,
revalidating the fresh Core/Runner image's immutable source and 66 original
Python wheel versions in EVERY container before any test-only state action.

All five phases are strictly opt-in commands, not production operations:

| Distinct disposable container | What actually happens to the new synthetic volume |
| --- | --- |
| 1 — `v9-seed` | Original v9 MailAccountStore/FileStore/Analytics/Scheduler constructors create actual SQLite DBs, source code tree, account key, two encrypted SMTP/IMAP secret tokens, stored file bytes, campaign delivery and tracking token, scheduled future email with original idempotency key and synthetic Portainer env. Source original data/code and full WAL-aware v3 offline backup are copied to the CI-only volume. |
| 2 — `v10-stage` | A **different process and rootfs mount namespace** receives an original snapshot manifest SHA256 pinned by the GitHub host *outside the writable volume*. It independently compares original full file bytes, file/empty-folder mode and key hashes, runs `stage_verified_upgrade`, `rehearse_v9_restore` and unified `preflight_upgrade`. No activation or mail. |
| 3 — `v9-reopen` | Yet another fresh container rechecks staged v10 and rollback copies, reopens cloned original v9 SQLite via the real MailAccountStore, FileStore, EmailAnalyticsStore and SchedulerEngine, decrypts original synthetic IMAP/SMTP secrets, checks file content/hash/owner, campaign delivery and tracking identity, preserved pending scheduler job, ensures no autonomous workers and verifies the original snapshots remain unchanged. |
| 4 — `stage-tamper` | Corrupts **only a staged v10 stored-file blob** and demands genuine unified migration admission rejection from the original application, then proves original backup and v9 rollback remain available. No partial activation. |
| 5 — `fresh` | Uses the same private Docker volume only to stage a **new disjoint, empty** v10 installation and execute the original `preflight_fresh` with disabled mail. No phantom imported legacy keys. The original source volumes are untouched. |

The first container's SHA256 manifest pin is returned as a bounded one-line
JSON receipt and saved by the trusted CI shell outside the writable test
volume; each later container accepts that exact value via a separate
environment variable and compares it in constant time against the stored
snapshot manifest. A maliciously edited volume cannot update both the
backup and the independent host pin. The test refuses symlinks, unexpectedly
owned/mode-unsafe volumes and files, duplicate stage names or corrupt
original state. It preserves SQLite logical state and verifies keys/files
with actual original app APIs and source manifests — not a synthetic
database mock. Each phase runs as a new process and is checked for exit code
zero and a bounded canonical JSON receipt by the independent CI shell.

The named test volume is deleted when the job exits, including failed or
timed-out CI runs. The entire chain is limited to GitHub Actions' runner,
does not need Portainer, actual user emails, authenticated external network,
Cloudflare settings or an existing Postmaster installation.

## Remaining production blockers

This is real **cross-container synthetically persisted state** and real
first-party v9 application reconstruction, NOT a test against the user's
actual original volume, custom plugins, external Portainer secrets, mailbox
providers or every historical configuration. A future complete v10 service
requires reviewed operational startup, real installer/uninstaller upgrade
gates, external TLS/Access, production mail/scheduler reconciliation,
delegated guest kernel isolation, publisher-trusted image provenance,
redacted operator backup inventory and rollback authorization; only then
may a separate user-approved machine rehearsal occur.

Result flags remain `actual_customer_v9_data_loaded=false`,
`external_portainer_secrets_verified=false`,
`full_v10_daemon_operational=false`,
`production_ready=false`, `live_cutover_authorized=false`. A successful
synthetic CI cannot authorize a production cutover.
