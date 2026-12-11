# v10 Core `OutboundSafetyStore` — deterministic SQLite WAL ownership without weakening SMTP at-most-once

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA/CODE, personal mail credentials, SMTP/IMAP/network, operator approval, release or change to `main`.

## Why SMTP owner state is a special source-integrity requirement

Original v9 `OutboundSafetyStore` records process-safe explicit idempotency keys, near-duplicate fingerprints, and durable `in_progress`, `sent`, `failed` and `delivery_uncertain` states in the shared original analytics SQLite database. Its reservation and finalization paths deliberately use **`isolation_level=None` plus `BEGIN IMMEDIATE`, explicit `COMMIT` and explicit `ROLLBACK`**. Those transactions are a safety boundary that prevents a second SMTP submission after an ambiguous result.

However its ordinary Python `with connection` blocks did not close the SQLite file descriptor on exit. A late GC last-owner close could checkpoint physically into `analytics.db` **after** the original v9 DATA was pinned as immutable (#405/#414). Merely switching query results to logical equivalence is forbidden, because a physical source drift may hide an unsafe writer lifecycle.

## Narrow Core correction

- `_connect(read_only=False)` retains `sqlite3.connect(..., isolation_level=None)`, original WAL journal semantics, busy timeout, `RLock`, `BEGIN IMMEDIATE` and all explicit reserve/finalize transaction commands, but uses the common `OwnedSQLiteConnection` factory to **always close the connection on block exit**. Any failure during SQLite initialization also closes the FD.
- `get_operation` is a pure ledger lookup and now uses SQLite `file:...?mode=ro` with `PRAGMA query_only=ON`, never executing `PRAGMA journal_mode=WAL` in a reader. A reader cannot be the last writer-capable source handle checkpointing another process's uncheckpointed WAL pages.
- The existing `execute()`, `_reserve()`, `_finish()`, idempotency-key hash mismatch rejection, heuristic duplicate guard, explicit failure blocking and `delivery_uncertain` no-replay policies stay unchanged. No SMTP send is introduced, removed or automatically retried.
- No changes to delivery/click analytics, tracking, credential storage, plugin routing or Core/project owner semantics.

## Required isolated evidence

Fourteen actual Linux SQLite tests prove original schema FD retirement, per-transaction `isolation_level=None`/WAL plus context closing, `query_only` mutation denial and absent DB non-creation; first synthetic success with durable `sent` state; explicit idempotency and near-duplicate replay **without executing the local fake sender a second time**; force-send cannot override an existing explicit key, changed-payload-key mismatch and `in_progress` state prevent submission; both callback-return and callback-exception `delivery_uncertain` remain blocked; a failed explicit-key attempt cannot be resent; real `analytics.db` main SHA remains unchanged while a distinct SQLite writer holds committed uncheckpointed WAL and the operation state is repeatedly read; and no delayed last-owner checkpoint occurs after `gc.collect()` beyond a hypothetical physical freeze.

A separate networkless, nonroot read-only OCI executes those 14 alongside all original v9.6.9 two delivery contract tests, nine outbound WebGUI tests and four normal-send-integration tests (fake SMTP clients and no real network): **29 mandatory cases, no skips**. The previously proven 286 source-safe SQLite/mailbox/FileStore/knowledge/pidfd/inotify/WAL physical tests, original nine-service/eight-original-SQLite-store independent RO V3 DATA+CODE staging, native signed Wasmtime Runner and other Core admission gates remain required.

## Limits

This is **not** a production-atomic host-wide v9 writer stop, signed installer, independent full DATA+CODE+secrets rollback, complete audit of every Core/plugin database, or proof of the exact old TLS+asyncio+fork incident. It strengthens the original first-party SMTP-owner SQLite lifecycle but never authorizes autonomous resend of an ambiguous mail attempt or a live migration. Keep #405/#130/#381 open, and never touch installed v9 from these tests.
