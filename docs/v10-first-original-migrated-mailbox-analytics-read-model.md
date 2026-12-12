# v10 original migrated IMAP cache and analytics: host-only read model

**Scope:** nonproduction integration branch, disposable nonroot OCI only.
No deployed v9/Portainer/SMTP/IMAP/network, no real user source, no official
signed release or source cutover.

This introduces the original staged mailbox/analytics Core binding script.
It reuses the actual v9 MailboxCacheStore and EmailAnalyticsStore class
read methods directly on two of the eight independent source-pinned
databases from the complete original v9 DATA+CODE V3 migration stage.
Neither mutating constructor runs. Both database connections require
mode=ro&immutable=1, PRAGMA query_only=ON and first-party
OwnedSQLiteConnection, and each read verifies stage owner, kernel PID,
inode, mode, nlink, size, ctime/mtime, full file SHA-256, sidecars and the
original eight-DB mounted source witness before opening SQLite.

The mailbox object can use first-party folder, UID, pagination and
cached-body READ queries. Sync, flag updates, body inserts and remote
resource downloads are expressly denied; no IMAP client or synchronizer
is created. The analytics object can use first-party aggregate campaign,
delivery and open-event read queries without ever generating a tracking
token, opening the key file, issuing an AMP URL, or recording a beacon.
Token-bearing delivery getters, render and all writes are denied.
status() deliberately redacts physical DB paths and does not require
a configured public tracking host.

The host binds the two objects to the same signed-stage FileStore and
Knowledge Core readiness, so a failed physical source audit fences live
signed HTTPS/MCP ingress and its exact Core-parent Rust Runner. This is
**not** permission to expose mail contents/tracking or even mailbox routes
to MCP/HTTP clients: original v9 principal/account mapping and per-project
authorization remain unresolved, and such routes are intentionally absent.
No new SMTP or auto replay path exists.

The real original staged FileStore + Knowledge services remain wired.
MailboxCache and Analytics are additional HOST-ONLY source-backed Core
objects and source readiness checks; original scheduler, mail-account,
contacts and approval service APIs are not rebound. Full production app
assembly, real sandbox acceptance, original v9 supervisor writer fence,
safe Portainer transition/rollback and signed release are still blocked.
All release readiness booleans stay false.
