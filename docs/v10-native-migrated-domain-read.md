# Postmaster v10 native Core: original migrated Files, memories and scheduler

First actual **native v10 domain services**, not v9 Store constructors.
The real original v9 app data is copied offline from two-volume
SHA-pinned source snapshots. A Core origin admission, full independent
rollback and the private original-vs-candidate Portainer env audit
must pass before any service is instantiated. The original source
volumes remain unchanged; this reader opens only the NEW copied stage
with SQLite `mode=ro&immutable=1`, `PRAGMA query_only=ON` and
bounded projections. It does NOT start v9 mail or scheduler code.

The trusted *local stdio launch identity* binds both original project
group (OSS tenant, NOT a SaaS user identity) and original actor to
every query. There are NO owner_id/project_id tool arguments, no
plugin/WIT dispatch, no HTTP endpoint and no ability for any caller
to choose the original DB path. The path is derived exclusively from
the candidate's already-admitted private env settings; custom files
outside /data reject the reader until a separate reviewed mount adapter.

Core now exposes five more always-visible native MCP tools:
`postmaster_files_list`, `postmaster_file_read_text`,
`postmaster_scheduler_list`, `postmaster_knowledge_list`,
`postmaster_knowledge_get`. Files must match original owner AND
project, and exact SHA-256 is checked on every text-file read.
Only 64 KiB valid UTF-8 text and JSON may be returned; binary,
oversized, malformed, symlink/hardlink blobs and cross-project
references fail closed. Native memory/skills metadata are bounded
to 100 items/page; full text is returned only by an exact owner/project
lookup. Scheduler lists OMIT payload_json, recipients, authorization,
SMTP bodies, tokens and idempotency keys; it never sends or starts jobs.

Actual earlier v7/v8 installs may not have optional stores: those
yield empty results rather than generating databases. Corrupted,
unexpected or unavailable existing SQLite schemas fail closed,
not auto-migrated in place. Fresh installs leave the empty staged
state untouched: only the separate Core-owned private Broker DB is
created. Arbitrary community plugins remain disabled pending #136.

CI uses genuine original v9 FileStore and KnowledgeStore constructors
to populate temporary old volume data before a NEW complete v3
offline backup and independent rollback. Positive tests recover
file text/sha, original memories+skills and scheduled jobs;
negative tests refuse other actors, other groups, binary/changed
blobs, invalid paths/filters, secrets and unbounded pages.

**Development only**: The stdio identity is a host launch boundary;
a remote MCP service must use real per-request verified Access JWT and
Core sessions. A full email/Files/analytics/scheduler write-capable
runtime, atomic SMTP handoff, Portainer deployment/rollback and
kernel plugin proof still block production release.

## No mocked original-v9 read-only domain smoke in real Docker

The no-publish OCI workflow now expands its temporary actual old v9
FileStore with scoped UTF-8 files (including two intentional foreign
owner/project records) and its real KnowledgeStore with memory + skill
and foreign records. It then creates an ENTIRELY NEW pinned complete
v3 original data+code backup. An earlier original backup is not
overwritten or reused after old data changed.

Real MCP SDK subprocesses verify text content/digest, memory and skill
scope, per-file project isolation and denied foreign access after
restoring the new v10 stage; a distinct trusted local actor/project
performs an independent scheduler-only MCP read and verifies the
original queued outgoing email is retained **without payload, tokens
or autonomous execution**. The pre-existing default-UID 10001 native
OCI upgrade proof repeats the enriched data tests on the copied backup
and copied private configuration, all mounted read-only. Same Docker
image, same no-network workflow and no production volumes.
