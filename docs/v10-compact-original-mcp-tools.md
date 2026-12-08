# Optional v9 compatibility compact MCP tool presentation (v10 development)

**No change to the deployed 9.8.11-beta.2 instance.** Existing v9 tool
names and original handlers are retained, the default mode is `full`, and
the Portainer single YAML is intentionally unchanged. This branch is a
candidate for a separately tested future v9 maintenance build or v10
migration bridge; do not hot-apply it to the live stack.

## Why this matters

The currently connected original Postmaster MCP v9.8.11-beta.2 advertises
134 MCP tools. These include mail, contacts, files, memories, projects,
jobs, tracking, structured data and privileged configuration. Descriptions
and schemas for every advertised tool can consume unnecessary context and
cause the agent to choose a similar but incorrect tool.

## Explicit server-wide modes

- `POSTMASTER_MCP_TOOL_EXPOSURE=full` (default): exact original full list,
  same tool contracts, the optional module is not even imported.
- `POSTMASTER_MCP_TOOL_EXPOSURE=compact` (opt-in **at process startup**):
  only `postmaster_compact_find`, `postmaster_compact_describe`,
  `postmaster_compact_invoke` plus original `runtime_status` (when present)
  appear in `tools/list`. Original handlers are STILL registered and
  callable by their historical exact names, so older pinned clients are
  not broken by a name change. A new client that refreshes its tool list
  can benefit from much smaller up-front tool schemas.

`postmaster_compact_find` accepts a short query, domain filter, bounded limit
and opaque revision-bound page cursor. It returns names, short summaries,
category and coarse risk only. It never outputs complete input schemas.
`postmaster_compact_describe` returns the EXACT current registered original
JSON input schema and digest. `postmaster_compact_invoke` demands that unchanged
schema digest and forwards arguments to the SAME original SDK
`MCPServer.call_tool` handler with the **original authenticated MCP Context**.
Original send/DB/delete/permission/confirmation checks remain inside their
original handlers, including their input schema validation and side-effect
authorization; discovery does not grant anything. No proxy credentials,
module imports from model input, new network endpoints or privilege grants.

This is a **presentation option**, NOT a new security boundary or approval
bypass. A host should still protect MCP access (e.g. original Cloudflare
Access session) exactly as before. The original guest-visible tools must
NOT be exposed through an unauthenticated second endpoint.

## UX and categories

Category labels are `mail`, `contacts`, `files`, `knowledge`,
`projects`, `scheduler`, `tracking`, `database`, `security` and
`system`. The catalog supports Italian/English words and pagination.
Typical agent flow:

1. Search for `posta`, `contatti`, `tracking`, `progetto` or the intent.
2. Describe only the actual intended tool.
3. Invoke with the returned digest and real arguments. Original permissions,
   send confirmations and account scopes still decide whether the action
   is allowed.

The content improvement requires an MCP client that actually consumes the
shortened `tools/list`, or refreshes it upon reconnection. Calling find
while a client continues preloading all 134 original tool definitions will
**not** itself save context. This opt-in mode applies consistently to the
entire server process (not per request/session), so clients that depend on
complete discovery should remain on `full`.

## Release gates

Dedicated CI uses the genuine MCP SDK to check a synthetic 134-tool registry
shrinks to three gateway definitions (or four with runtime status), while
all original handlers can still be found, described and called with the same
Context. It rejects missing names, digest races, invalid schema, self-
recursion, changed tools, stale page cursors and unauthorized side effects.

Before release, run the real connected client smoke with the actual 134-tool
v9 registry and an isolated copy of all original account/permission data.
Confirm multi-project and read/write/SMTP permissions, header/attachment
returns and SDK CallToolResult propagation. The synthetic 134 scale test
**is not** proof that every original production tool works in compact mode.

Do not change the live v9 instance, v9 latest release feed or YAML as part
of this unmerged development branch.

## Unified native v10 Core compact mode

The standalone native Core now accepts a host-only `--compact-tools` CLI flag
**only together with `--stdio`**. Its default remains the full original
Core tool list in existing tests. The opt-in mode exposes the three exact
find/describe/run tools plus `postmaster_core_status`, while retaining the
same Core service handlers (including the existing v10 plugin catalog tools)
for on-demand description and dispatch. The status identifies mode and
continues to say SMTP/cutover are disabled. The native OCI development
image contains this single optional catalog module.

This is one presentation layer for the preserved v9 operations and the new
v10 Core/WIT services, not two incompatible ways to name tool capabilities.
No host identity, project, Runner generation or permission grant is accepted
from metadata results. Full-to-compact changes are server-wide and explicit;
never vary tools/list per connection as a side effect of a search.
