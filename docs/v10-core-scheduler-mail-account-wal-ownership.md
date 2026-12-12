# v10 Core scheduler and encrypted mail account SQLite WAL source ownership

**Preproduction OSS Core, stacked draft PR only.** No deployment, installed v9/Portainer, real user DATA/CODE, personal mail secrets, SMTP/IMAP, operator cutover, plugin/provider Core code or `main`.

## Why another original-source repair is necessary

The v10 source-migration safety chain has shown that the final close of an SQLite WAL-owner can checkpoint pages into the main database **after** it was pinned as immutable, altering raw SHA-256 without changing logical rows (#405, #414). The legacy Core `EmailAnalyticsStore` and `ReliabilityStore` now own and close their SQLite handles deterministically (#415, #416). But original v9 `SchedulerEngine` and `MailAccountStore` had the same `with sqlite3.Connection` pattern, and those databases carry distinct critical state: job schedules, owner/project grouping, scheduled-email idempotency decisions, encrypted mailbox credentials and account defaults. They must be preserved exactly in full v9→v10 migration and rollback.

## Implemented source boundaries

- `SchedulerEngine._connect(read_only=False)` retains its existing writer WAL, `foreign_keys=ON`, timeout, constraints and BEGIN IMMEDIATE/commit/rollback semantics but uses the shared `OwnedSQLiteConnection` that always closes its handle when the `with` block exits. Database/schema initialization and allowed registry mutations still write normally. Pure status, owners/projects/profiles listing, job/due-job lookup and audit history use `mode=ro` and `PRAGMA query_only=ON`, not `journal_mode=WAL`.
- `MailAccountStore` similarly uses the deterministic owned transaction; list accounts, resolve active account and get encrypted-account records use `mode=ro` and query-only. Password encryption/decryption, saved mail configuration, account enable/disable, AMP state, default-account changes, legacy-env import and safe rollback retain their original semantics. No actual credential may appear in test logs. A missing read-only database is never created as a side effect.
- Any failure during connection initialization closes the partially opened SQLite file descriptor before raising. Readers cannot become a last writer-capable source handle and trigger a WAL checkpoint while another process has committed uncheckpointed rows.

## Mandatory isolated acceptance

Sixteen synthetic SQLite tests exercise scheduler/account schema FD closure, shared owned connection type, query-only mutation denial, original owner persistence, no autonomous SMTP worker launched by registry `start()`, account encryption and public listing without private credentials, both stores' transaction rollback, physical source SHA unchanged under independent real SQLite writers with uncheckpointed WAL, and no last-owner checkpoint deferred until `gc.collect()` after the apparent source freeze.

The same disposable nonroot, networkless and read-only OCI executes all 4 original task/date backward compatibility tests and 15 original scheduled email tests (fake SMTP client only) in addition to the 16 new tests (35 total, no skips). Every existing 31 analytics+tracking, 37 reliability, 98 kernel/fork/pidfd/inotify/WAL and independent original nine-service/eight-SQLite database V3 DATA+CODE staging check remains mandatory. Other original Core plugin and deployment candidate workflows must also pass.

## Remaining blockers

This work does **not** make a real scheduler job read-only or prevent legitimate writes from a running source v9 process. It does not discover every host process or stop external Portainer supervisors, replace a signed installer, prove all remaining SQLite databases safe or eliminate the need for independent physical rollback of DATA+CODE+secrets. The exact original TLS/asyncio/fork incident remains not fully proven causally identical to a last-WAL-close checkpoint. No production migration is authorized and the v9 installation remains untouched. Keep #405/#130/#381 open.
