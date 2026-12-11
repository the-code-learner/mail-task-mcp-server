# v10 Core `FileStore` — deterministic SQLite WAL ownership and nonmutating metadata audits

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA/CODE, mail credentials, SMTP, operator deployment, release or change to `main`.

## Why `FileStore` is part of the migration integrity boundary

Original v9 `FileStore` persists per-file metadata, owner and project scope, digest references, cross-process quota reservation leases and pending digest-GC tombstones in `files.db`. Its binary blob tree is separate but shares the same consistency guarantee. Existing methods opened `sqlite3.connect(...)` under Python `with` contexts; Python automatically commits/rolls back transactions but **does not close ordinary SQLite connections**. A last owner closed later by GC can checkpoint unflushed WAL into main `files.db` **after** the original DATA snapshot has been pinned as physically immutable, creating byte-level drift even if logical metadata did not change (#405/#414).

## Changes implemented without weakening blob safety

- `FileStore._conn(read_only=False)` now creates a per-transaction `OwnedSQLiteConnection`, the shared internal v10 Core subclass already used by analytics, reliability, scheduler and encrypted accounts. `__exit__` commits/rolls back with standard SQLite rules and unconditionally closes its owned file descriptor. The original `BEGIN IMMEDIATE`, `RLock`, Core-authority guard order, cross-process reservation, digest pin, atomic metadata/GC tombstone, file unlink and crash-recovery semantics **stay intact**.
- `_conn(read_only=True)` opens the exact local SQLite path in URI `mode=ro` with `PRAGMA query_only=ON`, never executing `PRAGMA journal_mode=WAL` in a metadata reader. Failed initialization closes the partially opened handle. A missing source database is not created by a read.
- The strictly SELECT-only paths `get_info()`, both paginated and tag-filtered `list_files()`, `status()`, and the **read stage only** of `_recover_pending_gc()` now use that read-only connection. The actual GC recovery/refcount and blob deletion remain behind their original writer transaction and lock. An early return from the paginated cursor closes the SQLite handle before returning to MCP/UI.
- It does not change file hash calculation, signed URL scope/expiry, streaming IO, private blob paths, quota limits, upload commit authority checks, historical file links, or any ability to access external resources.

## Mandatory independent evidence

Eighteen actual Linux SQLite/FileStore tests include constructor FD retirement; shared owned connection type; commit, rollback and early-return close; SQL mutation denied from query-only metadata view; nonexistent source is never created; inventory and tag-filtered pagination returning without lingering SQLite descriptors; exact status/quotas; pending-GC inventory using read-only SQLite; **no raw `files.db` SHA drift across repeated metadata/status reads while a separate SQLite writer holds an uncheckpointed WAL**; no last-owner checkpoint deferred until `gc.collect()`; identical blob deduplication, deletion of one shared reference without unlinking data, durable pending-GC cleanup of the last reference, and failed digest-precondition deletion preserving physical original bytes and blob contents.

The same disposable networkless nonroot read-only OCI executes all 3 historical `test_file_store` cases, 4 original v9.7.1 signed/durable download link cases and 8 original v9.4.6 stored attachment cases (15 regressions, fake send clients only). **33 mandatory tests**, no skips; earlier 201 original source/mount/owner/analytics/tracking/scheduler/account tests, native Runner, crypto/SMTP owner and nine-service/eight-original-SQLite-store independent RO V3 migration remain required.

## Important limits

Read-only SQLite mode does not make an installed live source directory globally immutable; SQLite readers may still interact with WAL-index sidecars on an otherwise writable filesystem. The migration freeze therefore continues to depend on authoritative shutdown and an independent kernel-VFS read-only mount plus exact metadata/inode/raw-byte parity. Legitimate writes and GC recovery are *not* permitted after a production source freeze.

This PR fixes only the first-party `FileStore` connection lifetime and SELECT admission, **not** a host-wide no-new-writer lifecycle policy, signed installer, complete DATA+CODE+secrets rollback, every other Core/plugin SQLite database or the exact historic TLS/fork root cause. Keep #405/#130/#381 open, do not attempt live migration based on this evidence.
