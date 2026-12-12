# v10: one actual original Core app with THREE writable migrated domains and grouped MCP tools

**Preproduction source-backed nonroot OCI, NOT a deployable service.**

Previously the first private copied databases were verified separately
and the first-party FileStore, Knowledge/Scopes, and Scheduler were
constructed in standalone host-only test objects. This PR adds the first
unified source-migrated **APPLICATION** constructor. One invocation of
`assemble_first_original_three_domain_signed_core` now:

1. source-verifies the original nine-service v9 DATA+CODE, independent
   v9 rollback, all eight originally readonly SQLite descriptors, all
   StoredFile content-addressed SHA256 physical blob clones and their
   private HMAC signatures, and retains exclusive OS kernel locks on
   the private v10 database/blob roots;
2. runs original first-party `FileStore`, `KnowledgeStore`,
   `KnowledgeScopeStore`, and `SchedulerEngine` on the one private
   process-owned candidate, preserving historical owner, project,
   mail and knowledge IDs;
3. attaches EXACTLY one real original signed Cloudflare JWT Access
   gateway and official FastMCP session manager; reuses the already
   authenticated FileStore WebUI/MCP and adds two grouped first-party
   MCP domain tools, `v10_core_knowledge` and `v10_core_projects_tasks`;
4. admits every MCP request only while all 8 historical originals
   still match their original source, all three first-party mutable
   domains are alive and one exact private kernel lease is active.
   On drift or close the ASGI ingress returns 503 before the SDK.

The new Knowledge tool provides original first-party create/list/
inspect/search/update/delete for the **EXACT verified owner and tenant**
from the SDK's current JWT/SQLite Core session; revision-conditional
update and delete run under the existing owner session revoke lock.
The Project/Tasks tool provides original first-party project and
manual reminder creation and scoped list. It never lets an MCP caller
select `owner_id`, `project_id`, provider account, mail transport or
an historical v9 queued email job. The original owner mapping must
first have been authorized by trusted Core host and preserved;
no silent principal migration or old CRM owner takeover.

The old official MCP SDK can ignore unknown JSON arguments. Therefore
the unified Core wraps the actual ASGI request with a strict bounded
duplicate-key-rejecting JSON-RPC parser and per-tool exact field
allowlist BEFORE SDK decoding; forged owner, action_type, unknown
provider URL, JWT, or tenant fields receive 403. The original
Access/CSRF gateway remains the actual host, not a bypassing demo.

Seven new genuine original source/OID/SQLite/KDF/Ed25519 networkless
tests must prove: one full three-domain app and 3 signed MCP tools;
real Knowledge FTS5 create→search→revision CAS update→delete;
second Access principal/tenant cannot enumerate another owner's
knowledge; original owner/project creation and signed manual task
execution policy; shutdown immediately returns 503; staged source
tamper disables all Core ingress; missing development consent denied.
All original v9 DATA+CODE, rollback, SMTP holds and installed stack
remain untouched. Dedicated true signed stage count after this PR:
64 original HTTPS/Rust + 10 eight-DB + 7 blob + 7 FileStore
+ 5 Knowledge/Scopes + 6 Scheduler + 7 unified signed Core = 106.

**Release blockers remain intentionally explicit:** this is a single
ASGI in-process service on synthetic isolated OCI, not yet linked to
the TRUE production Core-parent HTTPS/Rust supervisor for mutable
DATA; no certified monotonic crash/restartable writable generation,
external provider secret adoption, IMAP sync, production install/update
or Portainer cutover. Signed JWT test principals are NOT automatically
mapped to historical v9 owners. No startup worker or automatic email
attempt is ever enabled and no arbitrary community plugin is started.
`production_ready=false`, `live_cutover_authorized=false`.
