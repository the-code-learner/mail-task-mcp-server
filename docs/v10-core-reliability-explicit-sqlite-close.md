# v10 Core `ReliabilityStore` — deterministic SQLite transaction + connection close

**OSS Core change proposed in a draft v10-only PR.** Not merged to `main`, not deployed to installed v9, no operator DATA or CODE, credentials, SMTP, Portainer or release.

## Root of the lifecycle risk

The existing `ReliabilityStore._connect()` opens `sqlite3.connect(...)` and its approximately fourteen methods use `with self._connect() as conn`. Standard Python `sqlite3.Connection.__exit__` commits or rolls back but **does not close the SQLite connection**. Garbage collection can therefore close the last owner of a live WAL database much later, even after an unrelated component has captured the expected physical original DATA snapshot.

The independent real SQLite tests in [#414](https://github.com/the-code-learner/mail-task-mcp-server/pull/414) prove that a WAL last-connection close can checkpoint pages into the main `analytics.db`, causing a different raw SHA-256 while the independently copied SQL logical data remains unchanged. This mechanism is concrete, even though its role in the earlier TLS/fork incident #405 is not yet demonstrated.

## Minimal Core behavioral correction

The v10 candidate now opens Core-owned `ReliabilityStore` handles using a private `sqlite3.Connection` subclass whose `__exit__` delegates transaction commit/rollback to SQLite and then **always calls `close()` in `finally`**. This retains the real `sqlite3.Connection` return type and normal `with` transactional behavior, including early-return and exception paths. It does not convert an uncertain SMTP attempt into an automatic resend, change delivery schema or tracking semantics, checkpoint a frozen source, or add any provider-specific Core feature.

The normal method call returns **only after its owned connection has closed**, eliminating deferred unowned connections as a cause of post-operation WAL final-checkpoint drift. It does not solve all third-party connections or other SQLite stores automatically; the full v9 stop barrier must still ensure every writer is quiescent before freezing.

## Mandatory compatibility and safety

Nine additional real SQLite tests verify that: the constructor retires its schema connection; the owned connection works normally inside `with`; successful commit and early return close it; exception rollback still restores transaction state and closes it; suppression rows survive reopening; read methods retire handles; `gc.collect()` after the apparent source freeze cannot trigger a late main-file checkpoint; and 20 sequential suppression writes leave no original SQLite descriptor.

The same isolated networkless nonroot read-only temporary OCI must also run **all 26 original v9.5 reliability tests** (SMTP failure semantics, retry classification, throttle policy, correlation, suppression/unsubscribe, delivery/reply tracking and KPI semantics) with no skips. All original nine-service/eight-SQLite-store source+rollback/no-replay, native process, Docker restart, inotify and WAL-close CI checks remain required.

A larger source-wide audit of non-ReliabilityStore SQLite handle ownership remains necessary before a real install. This PR is preproduction work only, and #405 / #130 / #381 remain release blockers.
