# v10: REAL writable migrated Knowledge/Skill + Project Scopes (second first-party service)

**Candidate-only, same private kernel owner as writable FileStore; not deployable.**

Previous signed Core v10 stages could read historical knowledge/skills,
scope relations and embedding BLOBs through the original immutable
v9→v10 source. The first writable private FileStore opened the exact
first-party original FileStore over the physically separate HMAC-sealed
8-SQLite database and StoredFile blob derivatives. This second
application-service integration extends that already held OS kernel
generation lease to the first-party KnowledgeStore + KnowledgeScopeStore.

`attach_original_v10_private_working_knowledge` accepts ONLY the already
live first-party `OriginalV10FirstWorkingFileRuntime` (not a caller path).
It rechecks all eight original pinned DATA inodes, owner process and
source SHA256, then computes the exact candidate's private `knowledge`
SQLite path from the existing FileStore cloned `files.db` sibling tree.
The SHA256 and size must match the pinned original source **before**
running any original first-party constructor. An original KnowledgeStore
is then constructed on the PRIVATE v10 SQLite. Its normal FTS5,
chunk/embedding, revisions and audit SQL become writable; same-file
KnowledgeScopeStore runs its actual first-party primary and many-to-many
project/owner scope SQL without remapping historical principals.

Both services check the SAME original private FileStore owner PID and
OS-exclusive kernel lease before EVERY SQLite connection. Closing the
owner lease disables all future FileStore and Knowledge/Scope DB writes.
Neither service has a new public MCP tool or unauthenticated WebUI
writer in this PR. No plugin or SMTP service may call either directly.

Five additional real nonroot/source-signed original nine-service OCI
cases cover: original historical memory/skill+scope readback; actual
first-party create, update, FTS5 lexical search, revision increment,
delete, audit; actual primary+two-group owner scope CRUD; refusal
after kernel lease close; and rejection of missing opt-in or altered
private knowledge database before second admission. In all cases
the historical v9 DATA+CODE, independent v9 rollback and SMTP WAL
remain untouched. Combined stage requires 64 signed Core/Rust +
10 private SQLite + 7 blobs + 7 writable FileStore/Access/MCP/WebUI
+ 5 writable Knowledge/Scopes = 93 dedicated cases, zero skipped.

**Not a production installation yet.** The original HMAC initial
byte-parity receipt is invalid after any private SQLite write;
writable restart must be handled by a separate fsynced monotonic
generation journal with crash recovery; first-party domain service
MCP/GUI writer routing must be authenticated and integrated;
five other original source-backed SQLite services (scheduler,
mail accounts, tracking/analytics, contacts/approvals, mailbox cache)
still need explicit versioned migration/worker/credential policies.
No live v9 stop/restart exclusion, Portainer, production plugin
sandbox, legacy secret adoption or automatic SMTP approval exists
here. `production_ready=false`, `live_cutover_authorized=false`.
