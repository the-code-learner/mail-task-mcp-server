# v10 Core `KnowledgeStore` and `KnowledgeScopeStore` — original memory, skill and project-scope SQLite WAL ownership

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA/CODE, personal memories, skill contents, credentials, SMTP, release or change to `main`.

## Why knowledge and scope history must be preserved together

Original v9 `KnowledgeStore` persists durable memory and skill items with content, owner/project grouping, tags, embedding chunks, FTS5 index, revision history and audit log in `knowledge.db`. `KnowledgeScopeStore` maintains the many-to-many project/owner relation and its access audit in the **same database**. Ordinary Python SQLite `with connection` does not close a connection at exit. A late GC last-owner close can checkpoint pending WAL pages into physical main DB **after** v10 pinned its supposedly immutable original source (#405/#414). Losing or mismigrating a scope association could also expose or hide entire classes of knowledge.

## Minimal first-party Core correction

- Both stores use the shared `OwnedSQLiteConnection` subclass, preserving standard SQLite commit/rollback behavior but guaranteeing `close()` in `finally` at each `with` exit. Partial SQLite initialization fails closed and retires the FD.
- `KnowledgeStore` pure reads (`get_item`, `list_items`, FTS5 `lexical_search`, `always_items`, chunks awaiting embedding, revisions, restore revision *lookup*, audit and status) use `file:...?mode=ro` and `PRAGMA query_only=ON`, never executing `PRAGMA journal_mode=WAL` in a reader. FTS indexes, tags and embedding storage are neither erased nor rebuilt by these queries; the true revision restore still calls its original authorized write transaction.
- `KnowledgeScopeStore` queries (`scopes_for`, `item_ids_for`, `has_scope`, scope audit) likewise use query-only SQLite. New scope associations, primary-scope reconciliation and scope change audit remain original locked write transactions with the existing foreign-key constraints and owner/project filtering.
- No changes to memory/skill JSON schemas, priorities, import/export conventions, plugin permission semantics, scope ownership or lookup authorization; all historical data and revisions must remain lossless.

## Required isolated CI

Fifteen actual Linux SQLite tests prove both schema initializers retire original descriptors; shared owned context type; read-only SQL mutation denial; source file never created by a reader if missing; rollback of both knowledge item and scope writes; persisted tags, chunks, FTS5 search, revision history, audit and primary scope; cross-owner and cross-project scope filtering; restoring an earlier revision still performs a *real* transaction; exact **main `knowledge.db` raw SHA unchanged while a second SQLite writer holds an uncheckpointed WAL** and these stores repeatedly query all knowledge/scope histories; and no deferred last WAL checkpoint after `gc.collect()` beyond a hypothetical physical freeze.

The same disposable networkless nonroot read-only OCI executes the original `test_knowledge_store.py` smoke test and all seven original v9.6.0 scopes/unsubscribe/UI regressions (23 mandatory, no skips). Every previously proved 263 original FileStore, mailbox cache, analytics/tracking, scheduler/account, reliability and kernel/source watcher regressions plus actual original nine-service/eight-original-SQLite-store cross-OCI RO V3 backup+upgrade and native Rust Wasmtime packaging remain mandatory.

## Limits

This is first-party SQLite connection ownership and source-read purity, **not** a production-atomic host-global freeze, a new knowledge access-control model, an independent rollback proof or a signed installer. Source-wide review of other SQLite stores and plugin databases remains necessary, and the original exact TLS/fork drift mechanism is still not causally verified. Do not treat logical equivalence as raw physical invariance, and do not touch installed v9. Keep #405/#130/#381 open.
