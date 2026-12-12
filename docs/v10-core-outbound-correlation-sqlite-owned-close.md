# v10 Core `OutboundOperationStore` — durable real delivery-ID and reply-mapping SQLite ownership

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA/CODE, mail credentials, SMTP/IMAP/network, operator approval, release or change to `main`.

## Why original recipient/message correlation must be preserved

Original v9 `OutboundOperationStore` persists authoritative logical sends, canonical archived Message-IDs, **real individualized delivery IDs**, and recipient/role mapping rows for a normal one-MIME message with several addressees. Earlier v9.6.9 corrective development explicitly removed fabricated pseudo-delivery IDs; a future v10 migration must never recreate them or mistakenly treat a shared Message-ID as proof of a uniquely identified recipient delivery.

The store used plain `sqlite3.connect(...)` under Python `with` contexts. Those blocks commit/rollback but **do not close ordinary SQLite handles**. A late GC last-owner WAL checkpoint can modify original `outbound_operations_v969.db` raw bytes **after** the v10 migration pins DATA as immutable, even if logical mapping rows are unchanged (#405/#414). This is separate from the critical idempotency/no-replay register in `OutboundSafetyStore` (#422); both are preserved.

## Narrow first-party code change

- The private `_connect(read_only=False)` retains schema setup, WAL journal, busy timeout, original transaction and `RLock` semantics but uses the common `OwnedSQLiteConnection` factory. Every exit from a `with` block now explicitly closes the owned descriptor after SQLite commit or rollback; failed PRAGMA initialization also closes it.
- `_connect(read_only=True)` opens the same path using URI `mode=ro` and `PRAGMA query_only=ON`, never executing `PRAGMA journal_mode=WAL` in a reader.
- Four pure lookup methods `get_operation`, `deliveries_by_message_id`, `recipient_mappings_by_message_id`, and `by_message_id` use query-only SQLite. `delivery_by_message_id` and reply correlation inherit those reader boundaries through their existing public methods.
- Real writer `record_operation`, its two child-table replacements and the branch-local legacy pseudo-delivery migration remain the existing authorized WAL transactions. **No imagined public delivery IDs** are created, and account scoping, ambiguous Message-ID refusal, archived status and correct reply correlation semantics are unchanged.

## Mandatory independent evidence

Fourteen actual Linux SQLite tests prove source FD retirement, SQL mutation denied from query-only, absent database never created by lookup, exact real tracking delivery-ID round-trip, **normal group send represented as recipient mappings without fake delivery IDs**, strict account isolation and ambiguity when two real deliveries share a Message-ID, replacing stale mappings without leaking earlier recipients, rollback without partial mappings, canonical message lookup, all readers opening query-only SQLite, main `outbound_operations_v969.db` raw SHA unchanged while another genuine SQLite writer holds an uncheckpointed WAL, and no deferred source checkpoint after `gc.collect()` beyond a hypothetical physical freeze.

The same disposable networkless nonroot read-only OCI executes all 8 original v9.6.9 reply correlation tests, 2 original public delivery contract tests and 4 original normal-send integration tests (all synthetic fake clients); **28 mandatory tests, zero skips**. Prior 315 first-party SQLite/mailbox/FileStore/knowledge/SMTP owner and kernel/physical-mount/inotify/WAL tests plus the original nine-service/eight-original-SQLite-store independent RO V3 DATA+CODE staging, Core/provider fence and native signed Wasmtime Runner packaging remain required.

## Limits

This is **not** a host-global writer stop, production-signed installer, complete DATA+CODE+secrets rollback, a new capability to resend uncertain mail, nor causal proof of the earlier exact TLS/asyncio/fork incident. It strengthens original logical send metadata source integrity and allows detection of a late write; real original writers must still be authoritatively stopped before physical freeze. Keep #381/#405/#130 open; do not touch installed v9.
