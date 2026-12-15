# Single-tenant project organization: first implementation

Approved by the product contract, not a new feature or security principal.
The legacy scheduler projects and knowledge_item_scopes are read from
the existing verified immutable source mount. The preview covers
memories, skills, files and jobs. All original IDs are preserved, original
owner/project pairs become deterministic independent project IDs, even
if old project IDs collide across owners. Both primary and secondary
Knowledge associations are retained; null/empty unassigned scopes remain
in provenance. Unknown nonempty project pairs block staging instead of
being discarded or guessed. Original owners survive only as migration
provenance in the new organization tables.

The private stage uses one atomic transaction in the existing private
Scheduler SQLite database; no parallel native content stores and no
rewriting original tables. The new v10_org_* metadata tables implement
project creation/deletion, tags, many-to-many links, distinct resource
queries, explicit unassigned filters and revision-checked mutations. The
private stage requires a host-verified plan hash, quiescence, matching
original scheduler project/job IDs, FK enforcement and FULL synchronous
mode. It refuses to overwrite an existing stage. Removing a project
deletes only its links and tags, never native records, job schedules,
file blobs or provenance. A shared task remains one scheduler row.

This is an internal development service, NOT a signed MCP/WebGUI endpoint
or an active migration switch. The host-supplied authorization callback
must be bound to the actual verified Access session, private lease and
resource grants before runtime use. Currently only the original source
preview is connected to the genuine original-source CI fixture; the
metadata transaction tests use disposable SQLite fixtures with original
column shapes. The existing active owner/project security mapping is
not changed. No public catalog entry is added for unfinished operations.

Still required: remaining native resource domains (structured data,
calendar, email/contact/tracking), orphan resolution with owner-approved
mapping, source/target cross-store readback, runtime authorization and
event-journal/recovery integration, transactional association lifecycle
for new native resource creation/deletion, full native service adapters,
fresh boot, and actual migration/rollback activation. A separate commit
of native content plus a metadata association is NOT claimed atomic;
must use existing durable reconciliation or a single transaction where
possible. Do not remove legacy ownership columns or original audit
history before successful migration and restore. No live v9 changes.

## Extended association preview

The original verified eight-DB mount now also contributes contact IDs and
legacy project scopes (source_account_id is not ownership), and generic
tracked URL/file IDs and scopes from the actual analytics database. No
tracking tokens, destination URLs, mail payloads or account credentials
enter the organization plan. Old URL-only schema, absent table and empty
current schema are distinguished. Global contacts without owner/project
are preserved as unassigned. Multiline project descriptions remain exact.

The original structured data service uses a ninth, separate database
(POSTMASTER_STRUCTURED_DATA_DB, default /data/structured-data-v980.db),
not one of the eight verified mounted databases. A strictly read-only
optional preview adapter maps sd_tables.id and original scope to native
resource kind database, without touching physical rows. The mounted
original path deliberately reports structured_data=not_supplied until
that source is independently verified and admitted. Fixture tests cover
this adapter, not actual backup or migration of the ninth DB.

Email identity must not be derived from account_id alone or a bare IMAP
UID (mailbox + UIDVALIDITY matters), and calendar items may be derived
from jobs/invites rather than a standalone table. Those two kinds remain
explicitly not_mapped. The plan carries per-domain coverage and remains
full_migration_verified=false; absence does not prove zero resources.

## Native ninth-store physical migration evidence

The new scripts/v10_original_structured_data_backup.py adapter verifies the
original native Structured Data database against the same independently
pinned V3 DATA+CODE backup and staged copy. It checks configured path
identity, manifest physical and logical parity, separate regular inodes,
no sidecars, read-only SQLite integrity, original eight metadata tables,
physical table names derived by the original service, column identity and
row counts. It refuses unknown schemas even at the expected filename.
It distinguishes an implicit never-created default from an explicitly
configured missing store. The real original service fixture creates data,
backs up, stages and independently restores it, reads and writes only the
restored copy, then verifies original parity again. Reports contain no
row content, table names, credentials or paths.

The existing eight-store inventory/activation gate intentionally remains
unchanged until the ninth store is bound to the private derivative and
runtime. This read-only proof is not authorization to start the current
Core while ignoring Structured Data. The 21 real native operations and
shared table identity remain required.
