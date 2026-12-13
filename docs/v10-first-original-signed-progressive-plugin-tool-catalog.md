# v10 original signed Core: progressive plugin metadata catalog, NO execution

**Preproduction only; no plugin ZIP, guest Wasmtime export, provider or
SMTP execution is authorized by this milestone.**

The real source-migrated original nine-service v9→v10 Core now offers an
opt-in metadata-only bridge into the existing, separately implemented
`postmaster.plugin_tool_catalog_v10.ToolCatalog` inside the **same
signed RS256 JWT/ASGI/MCP SDK host** used for original FileStore,
Knowledge, Scheduler and optionally approved cached mailbox reading.

This directly addresses the need to keep plugin tools discoverable
without dumping every plugin's tools and schemas into the agent
context. A host-reviewed catalog may hold hundreds of *metadata*
declarations but only TWO stable grouped core discovery tools are
added to the agent's tool list:

- `v10_core_plugins_search(query, category, plugin_id, limit, cursor)`:
  bounded (max 25) keyword/purpose/category search, tenant-scoped
  deterministic ordering, signed pagination cursor and only the
  tool's names, title, purpose, category, risk and schema digest.
- `v10_core_plugins_describe(tool_id)`: exact host-reviewed
  input JSON schema with explicit permission requirements and
  schema digest for a currently visible metadata entry.

These tools are **NOT installed by default**. The first-party
original Core assembler needs an explicit **host-supplied**
multi-tenant `ToolCatalog` object with trusted `can_discover`
policy. This is a trusted host/installer input, never a guest/MCP
provided catalog, metadata registration or callback. With no catalog,
the original 3/4 first-party tool set remains exactly unchanged.

## Protection and no execution

1. The original strict ASGI ingress checks *all* JSON-RPC argument
   names **before** the MCP SDK can drop unknown fields. Explicit
   `tenant_id`, `owner_id`, guest principal, arbitrary search
   parameters and unknown tool names are rejected with HTTP 403.
   The same ingress denies catalog requests entirely if no host
   catalog was enabled.
2. On each catalog request the same verified Cloudflare Access
   JWT and original durable Core Access session are authenticated
   and checked using the same original private ACL/session guard
   as the other first-party domain tools. The caller's actual
   tenant/principal is obtained solely from that signed context.
3. The existing `ToolCatalog` enforces tenant-specific immutable
   tool IDs, normalized collision rejection, host review policy,
   bounded strict JSON schemas, query limits, signed tenant/
   principal pagination cursors and atomic retire/update revisions.
   The list only includes metadata for entries passing its
   trusted host `can_discover` callback; a disabled or retired
   contribution immediately disappears.
4. Plugin implementations are NEVER imported, loaded or executed
   through these routes. There is deliberately **NO**
   `v10_core_plugins_invoke`, ZIP installer, grants/settings editor,
   WIT event producer, task dispatcher or automatic outbound URL.
   An agent's attempted invocation is refused before reaching
   the MCP SDK. This metadata route cannot silently install a
   plugin or allocate permissions.
5. The host still needs to attest each artifact and independently
   consult its persistent `CoreAuthorityLedger`, per-resource ACL
   and `ScopedPermissionBroker` when building the catalog's
   `can_discover` policy. Merely returning plugin metadata is
   never a capability grant. Real WIT dispatch must also verify
   the *current* permission epoch, installed artifact SHA and
   generation before any effect; **that integration is incomplete**.

## Offline actual original source acceptance

Two mandatory zero-skip tests on a real ORIGINAL nine-service
v9→v10 private DATA+CODE clone and true RS256 signed MCP SDK
transport extend original staged acceptance from **144 to 146**:

1. Under a signed original Core JWT, opt-in host-reviewed metadata
   exposes exactly 2 fixed discovery tools in addition to the 3
   genuine first-party tools; no individual plugin export appears
   in MCP `tools/list`. Bounded search and exact schema description
   work for one host-only synthetic metadata fixture; forged
   tenant/owner inputs and attempted invoke return HTTP 403.
   No plugin installation or execution callback runs.
2. A separately signed Access JWT bound to another tenant never
   sees the metadata; revoking the trusted visibility callback
   or retiring the exact tenant-specific artifact removes the
   entry without any Core restart, no plugin side effects and
   no source-v9 byte change.

All original 8 SQL/StoredFile clone proof, eventual signed HMAC
generation + independent host HEAD, run/stop/sigkill source
preservation, first-party Knowledge/Scheduler atomic event tests,
SMTP no-replay, real Rust sandbox and Core JWT tests remain
mandatory. No original data or operator Portainer user volumes
are mounted or modified.

**Important remaining v10 work:** user-authorized real plugin ZIP
installer and artifact attestation/rollback, exact persistent
CoreAuthorityLedger and owner-scoped per-resource discovery policy,
true dynamic add/remove change notifications for negotiated MCP
clients, full host-gated **invoke** through genuine Wasmtime WIT with
revocable grants and no-replay, WebGUI plugin management and safe
outbound services. A metadata listing is neither an installed
plugin nor a successful real invocation.

The only allowed state in this code candidate is
`production_ready=false`, `live_cutover_authorized=false`.
The original operating v9 installation and SMTP providers are
untouched.
