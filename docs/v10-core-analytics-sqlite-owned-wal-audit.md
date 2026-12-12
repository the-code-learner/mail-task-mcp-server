# v10 Core analytics SQLite ownership: connection close + non-mutating reads

**Scope: staged OSS v10 change only. No `main`, deployed v9, Portainer, real user DATA/CODE, SMTP, release or account credentials.**

## Why the migration audit exposed another risk

The earlier genuine `analytics.db` WAL last-owner checkpoint evidence (#414) and the controlled `ReliabilityStore` lifecycle repair (#415) established that ordinary `with sqlite3.Connection` commits/rolls back but does *not* guarantee connection closure. A later Python GC finalizer can close the final WAL-owning connection and checkpoint pages into the main database **after** a host has pinned original v9 DATA as bitwise immutable. This is a physical integrity violation even if logical SQL rows remain equal.

An additional source-wide review found that the original `EmailAnalyticsStore` uses that same pattern in its constructor, tracking writers and reader methods, including Core delivery identity, AMP/tracking tokens and status. Since `ReliabilityStore` shares this exact analytics database, correcting one store but not the other leaves a late WAL-owner path open.

## Implemented first-party Core changes

1. New `src/postmaster/sqlite_owned_connection_v10.py` exports a small internal `OwnedSQLiteConnection(sqlite3.Connection)` context owner. Its `__exit__` preserves standard SQLite commit/rollback behavior and **always** closes its own handle in a `finally` block.
2. Both `EmailAnalyticsStore` and `ReliabilityStore` use the **same** small factory contract for their private transaction-scoped connections. Existing schema, delivery classification, suppression, tracking and mail semantics are unchanged.
3. All side-effect-free `EmailAnalyticsStore` public reader paths—campaign/delivery lookup, tracking/AMP-token lookup, campaign and delivery listings, open-event listings and status—now use SQLite `file:...?mode=ro` with `PRAGMA query_only=ON`, never executing `PRAGMA journal_mode=WAL` to initialize a supposedly read-only connection. They close on exit and cannot initiate a main-file checkpoint as a last *writable* WAL owner. Mutating paths still explicitly open and close regular WAL transactions.
4. An incomplete SQLite initialization now closes the half-open handle before propagating its exception, preventing a failed PRAGMA from leaking an original source descriptor.

Fifteen new actual Linux tests cover owned FD closure on constructor/commit/rollback/early return, read-only write denial, immutable absent-file behavior, campaign/delivery/tracking semantics, token-redacted listings, Core `ReliabilityStore` cross-store persistence, and **no main-DB byte drift through repeated real read-only calls while a second SQLite writer retains committed uncheckpointed WAL pages**. A separate GC test confirms that no deferred analytics-owned close changes physical `analytics.db` after the apparent source freeze.

The same disposable networkless nonroot read-only OCI executes six existing legacy link/generic tracking tests **without skips**, while the previous 37 reliability/transaction tests, 98 kernel/physical/WAL forensic tests, original nine-service/eight-SQLite-store cross-OCI RO DATA+CODE upgrade and other Core staging jobs remain mandatory.

## Remaining safety blockers

This is **not** a blanket guarantee for every Core or plugin SQLite store. Some ancillary tracking extensions call `analytics._connect()` directly for mixed read/write or lazy schema upgrades; those are now deterministically closed but must be audited for operation-specific read-only entry where safe. Future work must also review scheduler, account store, file store, privacy and approval database lifecycle, plus the installer-controlled authoritative stop/restart fence.

The original TLS/asyncio/fork `analytics.db` physical drift #405 is not yet proven identical to the final WAL-owner checkpoint mechanism. **No production migration is authorized.** Keep #405, #130 and #381 open until host-wide quiescence, exact original data+code migration, independent rollback and signed operator approval are demonstrated.
