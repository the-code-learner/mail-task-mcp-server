# Postmaster OSS v10 — actual native Core process, real MCP stdio (development)

Unlike the older v10-labelled Docker packaging prototype that still runs
the v9 runtime, `postmaster.v10_core_standalone` imports and instantiates
the **actual new v10 PermissionBroker, CoreAuthorityLedger,
ScopedPermissionBroker and progressive tenant-scoped ToolCatalog**.

The exact same trusted Core source-admission gate used by migration tests
must pass before ANY new Core security database is created. Fresh
installs require a genuinely new staged state. Existing installations
require the complete, SHA-pinned original v9 v3 snapshot, both original
Portainer env comparisons and a verified independent v9 rollback clone.

The broker has its own existing owner-private directory and .sqlite file
outside ALL staged/backup/rollback/secret trees. It runs under the
configured exact nonroot UID, requires a 0700 parent and private 0600
database, verifies existing SQLite integrity and refuses symlinks,
unexpected ownership or user-state overlap. It reopens the same durable
broker after restart, never modifying original v9 FileStore or mail DBs.

An operator-controlled **local stdio MCP transport** uses the official
MCP SDK and four stable tools: `postmaster_core_status`,
`postmaster_tool_search`, `postmaster_tool_describe` and
`postmaster_tool_invoke`. The final tool currently FAILS CLOSED.
The original catalog is empty until a host-verified installation, and
the Core never makes unsigned/untrusted plugins executable merely by
registering tool metadata. SDK integration tests perform a real
MCP initialize, tools/list and tools/call handshake via stdio.

The principal and tenant are explicit **local process-launch policy**,
not values extracted from a plugin argument. This is safe only while
the stdio channel itself is owned by a trusted local MCP client;
no public HTTP endpoint, Cloudflare identity, OAuth or bearer auth is
available in this entrypoint. A future remote MCP service MUST bind
every request to the actual verified Access session and run independent
owner grant checks. No email send, v9 runtime/WebGUI or scheduler is
started here.

This Core *proves a source-level native v10 Core boot and MCP protocol*
but does NOT yet deliver the final v10 mail/file/scheduler functionality
or Portainer Docker/OCI image. No arbitrary community ZIPs until the
real Linux kernel isolation blocker #136 is closed after deployment tests.

Use only offline synthetic data. This entrypoint must NOT be selected
as the production v9 boot command, nor should its developmental metadata
status be interpreted as permission for live cutover.
## SDK v2 compatibility

The project pins `mcp>=2,<3`. The Python SDK 2.x removed
`mcp.server.fastmcp` and renamed the high-level server to
`mcp.server.mcpserver.MCPServer` while retaining `@app.tool()` and
`run(transport="stdio")`. The native entrypoint uses the v2 API.
