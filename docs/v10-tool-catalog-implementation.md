# v10 MCP tool catalog — first executable foundation

**Status:** draft development prototype, not enabled in the production v9 MCP runtime.
Tracks [ecosystem MCP/hooks/Android-permissions RFC #143](https://github.com/the-code-learner/mail-task-mcp-server/pull/143), [full capabilities RFC #142](https://github.com/the-code-learner/mail-task-mcp-server/pull/142), and Plugin API issue #128.

## Implemented code

`src/postmaster/plugin_tool_catalog_v10.py` is a compact **Python Core-owned** in-memory registry that can be used without Wasmtime, a running plugin or additional dependencies:

- Atomically register/replace/retire an entire plugin tool manifest, tied to a **host-attested** `plugin_id`, installation ID and exact artifact SHA-256. A retiring old artifact cannot disable the new artifact's tool incarnation.
- Namespace exported tool names and reject normalized-name collisions and duplicate export names; never shadow existing Postmaster `postmaster_*` commands.
- Validate a **deliberately restricted JSON Schema subset**, with bounded size, nesting, controlled properties and concrete types. Unsupported keywords (`$ref`, `pattern`, open `additionalProperties`, etc.) fail closed rather than silently bypassing validation.
- Include only minimal searchable metadata in `search`; `describe` retrieves exact input schema, risk level, capability metadata and schema digest; `invoke` requires the caller-supplied digest and checks **separate host-provided discovery and invocation policies** before executing.
- Freeze a private copy of each schema, so an installer cannot modify the schema after registration by mutating the original Python dictionaries.
- Immutable tool-entry generation and current-entry check can reject stale calls. Real Runner dispatch will need a **second** generation + Core broker/grant check at point of side effect, especially across awaits and revocations.
- Provide an **opt-in** `attach_to_mcp(mcp, catalog, trusted_caller_provider)` adapter publishing three stable search/describe/invoke host tools. No user/tenant identity is accepted from untrusted tool parameters.

**Critical:** No production runtime calls `attach_to_mcp`. The current Postmaster v9 MCP authentication binding has not yet been adapted to securely construct `TrustedCaller` from real verified request context; enabling the adapter without that is forbidden. There is deliberately **no default allow-all** policy and **no plugin execution or grant-mutation API** in the registry.

## CI test

`.github/workflows/v10-tool-catalog-ci.yml`: Python 3.12 stdlib unit test suite for atomic manifests, discovery/execute independence, tenant isolation, tool name collision, strict schema argument rejection, artifact generation/revocation, stale schema digests, cursor consistency and opt-in MCP adapter registration. Existing v9 tests continue to run on the PR; no release/deploy.

## What this milestone does NOT yet implement

- Rust/Wasmtime unified Plugin Runner, signed installation ZIP validation, persistent registry SQLite, actual ACL and exact per-operation Permission Broker integration.
- Real MCP caller authentication, production protocol `tools/list_changed`, migration/compatibility of existing hundreds of Core tools, configured pinned direct tools, unified Core+plugin search index.
- Plugin-owned Core data adapters, cross-plugin read/write, network/credential egress, live WIT contracts, UI hooks, transactional event outbox or a CRM end-to-end.
- Dynamic installation WebGUI, stable release packaging or Portainer v10 YAML.

The next vertical slice should connect **host-authenticated MCP caller context → registry → Permission Broker exact scope → mocked Rust runner IPC**, then test real FastMCP protocol behavior and update notifications without changing the existing beta.

Do not merge or deploy this standalone foundation as a complete v10 plugin system.
