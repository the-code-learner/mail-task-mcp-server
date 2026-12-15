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
