# v10 Core tracking readers — shared analytics WAL-safe readonly lifecycle

**OSS Core candidate, preproduction only.** No `main`, deployed v9, Portainer, real user DATA/CODE, externally fetched tracking URL, mail credentials, SMTP, release or third-party Core integrations.

## Additional source-wide audit of the shared analytics database

The staged v10 Core now gives its `EmailAnalyticsStore` and `ReliabilityStore` transaction-scoped SQLite handles deterministic close and their public read paths `mode=ro` + `PRAGMA query_only=ON`. Several real first-party tracking extension classes also **share that same original `analytics.db`**. Their supposedly read-only operations previously opened the default writer-capable connection, setting `journal_mode=WAL` before reading. Closing that *last writable owner* while another original process's WAL was uncheckpointed can checkpoint the raw main DB at a point where the v10 migration considers its source immutable (#405/#414).

## Changes implemented without altering any write path

- `LinkTrackingStore` accepts `_connect(read_only=True)` forwarding to its existing analytics owner; **token lookup** and **status reporting** now open a query-only SQLite handle. Link creation, click recording, delivery-message mapping and schema init remain genuine WAL transactions.
- `GenericTrackedLinkStore` makes **scoped link lookup, event aggregation, list queries, token resolution and status** query-only. The initial idempotency-key lookup and unique-index conflict recheck are read-only; the actual INSERT and REVOKE/record_click paths retain WAL writes and retry/unique-index atomicity. A synthetic owner/project ID never grants access to other owners.
- `tracking_geoip_v984.generic_details`, `tracking_telemetry_v971._latest_open_event_id`, `runtime_tracking_v984.get_tracking_network_event` and `open_origin_evidence_v98112._read_context` now explicitly request query-only SQLite for their actual SELECT-only audit blocks. Necessary first-use schema creation, GeoIP/event writes and telemetry retention deletion remain writable; the change never hides or suppresses those operations.
- All these readers inherit the already tested owned SQLite context contract and close their FD when leaving the SELECT block.

Nine new actual Linux SQLite tests cover original source FD closure, deterministic link/generic token lookup, project-scoped idempotency replay, token and event listings, live `analytics.db` physical SHA unchanged under uncheckpointed WAL held by a separate SQLite writer, GeoIP and telemetry SELECT-only operations, and origin-inference data read without a source write. The CI also runs 15 existing new Core analytics tests and seven original link/generic tracking regressions together (31 mandatory, no skips), then executes the prior reliability tests, kernel mount/writer/inotify gates, and complete original nine-service/eight-SQLite-store cross-OCI read-only V3 migration.

## Limitations

Existing legacy tracking module schema/setup helpers are still effectful by design, as are legitimate click events. This work does **not** make real click tracking read-only, alter permissioned owner/project behavior, fix unrelated SQLite modules automatically, or prove that a privileged host writer cannot modify the original source. External restart supervisors, the source-wide all-writer shutdown fence, WAL-aware physical backup, independent rollback and operator-approved signed fresh-install/migration pipeline remain blockers #405/#130/#381. WhatsApp/provider integrations are separate plugins/repositories.
