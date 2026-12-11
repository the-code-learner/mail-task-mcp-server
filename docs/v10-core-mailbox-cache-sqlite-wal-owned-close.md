# v10 Core `MailboxCacheStore` — deterministic SQLite WAL ownership and nonmutating inbox reads

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA/CODE, mail credentials, SMTP/IMAP/network, operator approval, release or change to `main`.

## Why inbox cache is a migration-sensitive original data store

The original v9 `MailboxCacheStore` owns SQLite `mailbox_cache.db` with mailbox and UIDVALIDITY metadata, offline message headers/body bytes, read flags, synchronization state and the privacy cache of external resources. Ordinary SQLite `with connection` commits/rolls back but does not close that connection. A later garbage collection could close the final original WAL owner and checkpoint the physical main DB **after** a v10 migration has already pinned the supposedly frozen DATA source (#405/#414). This is a byte-level difference even if the cached messages remain logically equal.

## Code changes: no IMAP or read-side writes

- `_connect(read_only=False)` retains original WAL, `foreign_keys=ON`, timeout, schema, transaction and `RLock` semantics but now creates the shared `OwnedSQLiteConnection`. Every exited `with` block retires its own SQLite file descriptor in `finally`, after standard commit/rollback. Failed SQLite initialization also closes the FD.
- `_connect(read_only=True)` uses local `file:...?mode=ro` and `PRAGMA query_only=ON`, without `PRAGMA journal_mode=WAL`.
- Eight pure cache reader paths—`list_mailboxes`, `state`, `cached_uids`, `query_messages`, `query_messages_across_accounts`, `get_message`, `raw_message`, and `get_resource`—use the query-only handle. This does **not** disable actual authoritative IMAP sync, header/flag/body writes, cache UIDVALIDITY resets, resource fetch insertion, or message eviction. It does not expose additional sensitive message content or change account ACLs.

## Required isolated acceptance

Fourteen actual Linux SQLite tests verify schema FD retirement, per-transaction owned connection type/close, query-only mutation denial, read-only missing database non-creation, rollback without partial mailbox insertion, mailbox role sorting, UIDVALIDITY reset, cached UID consistency, unread paging, authorized account/mailbox scoped cross-account query, cached raw/body message reads, private remote resource retrieval without network, source main DB SHA unchanged under repeated reads while an independent SQLite writer holds committed uncheckpointed WAL pages, and no last-owner checkpoint deferred until `gc.collect()` after the apparent source freeze.

The same disposable networkless nonroot read-only OCI executes six existing original all-account mailbox tests and nine historical folder/draft UI regressions (29 total mandatory, no skips). Earlier 234 core/SQLite/physical/dedup/owner regressions (201 through #418 plus 33 `FileStore` tests in #419), actual original nine-service/eight-original-SQLite-store cross-OCI RO V3 source+CODE backup/migration, no-SMTP replay and signed native Wasmtime Runner packaging remain required.

## Important limits

Read-only SQLite mode cannot prevent another privileged host process from writing the original cache DB or creating/changing WAL/SHM sidecars on an independently writable source filesystem; all writers must be stopped before a physical freeze. This is a first-party connection-lifetime fix, **not** a production-atomic host-wide source lock, complete audit of every Core/plugin database, signed original data+code+secrets installer/rollback, or proven cause of the earlier exact TLS/asyncio/fork incident. Keep #405/#130/#381 open, never deploy based on this isolated CI alone.
