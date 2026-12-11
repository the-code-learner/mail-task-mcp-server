# v10 Core `EnhancedMailClient` — recipient authorization policy SQLite ownership and original v7.2 migration safety

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA+CODE, contact addresses, account credentials, SMTP/IMAP/network, operator approval, release or change to `main`.

## An important exception to the usual read-only SQLite refactor

The legacy `mail_extensions.EnhancedMailClient._policy_connect` method is *not* a pure connection initializer. At its first use, including a seemingly read-only recipient lookup, it performs the existing v7.2 policy schema upgrade, idempotent indexes and seeding from `SEND_RECIPIENT_ALLOWLIST`. It also performs defensive `CREATE TABLE IF NOT EXISTS` and env seed checks on later opens.

**It is therefore unsafe to casually convert `list_authorized_domains`, `list_authorized_recipients`, or the SMTP recipient gate to `mode=ro` without separately bootstrapping/upgrading the recipient-policy database.** Doing so would break legacy fresh installations that rely on first access to initialize their explicit allowlist, potentially rejecting legitimate sends or silently changing recipient authority. This draft intentionally retains all existing writer-capable schema/seed semantics and adds only deterministic owner closure.

## Implemented code change

- The policy connector now opens `sqlite3.connect(path, factory=OwnedSQLiteConnection)`, preserving original `journal_mode=WAL`, busy timeout, row mapping, v7.2 schema, original `_POLICY_MIGRATION_LOCK`, allowlist seed and all existing explicit recipient authorization/revocation paths.
- The *complete* schema migration/seed/CREATE sequence is wrapped in `try/except BaseException`, closing its handle on any failure before re-raising. All existing `with self._policy_connect() as conn` operations now commit/rollback **and close** deterministically, even after early return.
- No change to domain/subdomain matching, case normalization, exact-recipient authorization, historical sent-address policy, invalid recipient rejection, automatic sender gate, recipient UI, or any transport call.
- Unlike other audited stores, a policy `SELECT` may still initialize/seed the DB at first access. **This path is not a no-mutation original v9 DATA audit.** That remaining limitation must be handled during explicit installer migration/freeze, never by assuming the policy getter is observationally pure.

## Mandatory independent evidence

Twelve real Linux tests cover first-run schema upgrade and clean FD retirement, current v7.2 schema marker, original static allowlist seeding only once and restart persistence, unknown recipient denial without SMTP, exact address authorization without broad domain escalation, revocation of exact addresses and subdomain authorization, fail-closed invalid domain handling, forced schema migration exception leaving no SQLite source FD, all policy list paths closing after success, early return closing, and no last owner deferred `analytics.db`-like main-file checkpoint after GC source pin.

The same disposable networkless nonroot read-only OCI executes all 16 original v9.5 fake-SMTP transport/inbound tests alongside 12 new policy tests (**28 mandatory, no skips**). Previously proven 52 one-use approval/confirmation, 35 privacy/contacts, 343 earlier physical/pidfd/inotify/SQLite/SMTP/knowledge/FileStore source tests, full original nine-service/eight-original-SQLite-store cross-OCI RO V3 DATA+CODE staging, Core/provider fence and signed Rust Wasmtime/ELF/OCI packaging remain gates.

## Limits

This is **not** a production-safe no-restart/no-new-writer source freeze. The legacy policy first-read schema mutation is explicitly retained for behavioral compatibility and must be prevented on *original* immutable source during a real upgrade by a quiesced read-only source boundary. Full original DATA+CODE+secrets migration, original host writer fence, permissioned plugin boundaries and signed independent rollback remain open. No autonomous mail sending or live v9 interaction is authorized. Keep #405/#130/#381 open.
