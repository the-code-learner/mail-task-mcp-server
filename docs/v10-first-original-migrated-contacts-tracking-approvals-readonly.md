# v10: original ContactBook and TrackingApprovalStore bound without granting mail consent

CI-only original v9 DATA+CODE staging; zero production, SMTP, IMAP,
Portainer, real user DATA, guest MCP/HTTP, or v9 cutover access.

The host constructs actual first-party ContactBook readers and a historical
TrackingApprovalStore state reader over the TWO remaining original eight
source-pinned SQLite stores: contacts-v984.db and tracking-approvals-v990.db.
The ContactBook constructor, save and ignore mutators are bypassed/denied.
list/status_map reuse the original first-party code using only new thread-local
mode=ro&immutable=1, query_only, OwnedSQLiteConnection handles.

TrackingApprovalStore historically has CREATE/CONSUME APIs and a writer
connection that could checkpoint WAL or consume a one-use approval.
The migrated host-only binding overrides that connection to immutable read-only;
both issue and consume always refuse before they can use an old approval.
Historical approval rows are preserved exactly, but never treated as fresh
consent; contact records do not authorize recipient mailing either.
Only aggregate counts, never historical email addresses, intent summaries,
approval IDs or tokens, leave the same-owner host Core readiness witness.

All eight original SQLite store classes now have a read-only staged-source
host binding, although this DOES NOT make the full v10 daemon operational.
Only FileStore is wired into the authenticated MCP/HTTPS read tool, and
the other sources serve host-only readiness without guest endpoints.
Original owner/project ACL translation, live writable v10 database migration,
plugin policy, SMTP at-most-once/no-replay, signed production trust and
Portainer cutover/rollback remain release blockers.

Seven extra original signed OCI cases raise the hard zero-skip long-lived
Core/Runner stage proof from 45 to 52, including refused tracking approval
consumption, physical no-write parity, WAL injection, inode replacement and
real HTTPS/Rust fail-closed on source drift. Production-ready stays false.
