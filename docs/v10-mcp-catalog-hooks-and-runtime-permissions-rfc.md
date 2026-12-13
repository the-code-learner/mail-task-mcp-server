# Postmaster v10 — unified MCP tool catalog, WordPress-style extension hooks, Android-style permissions

**Status: architectural RFC / draft, no implementation or release.**
Complements [capability + network RFC draft PR #142](https://github.com/the-code-learner/mail-task-mcp-server/pull/142), Permission Broker #135, security issue #136, Plugin API issue #128. The architecture is **one Portainer YAML** launching Python Core + **one Rust/Tokio/Wasmtime Plugin Runner**, one shared Wasmtime engine; no nested Docker, host modifications, arbitrary native ZIP execution or per-language runtime bloat.

## User-facing goals

1. An installed plugin can add MCP tools, UI surfaces, event handlers, data/resource adapters and capability-limited Core/other-plugin mutations without restarting the Core or reconfiguring YAML.
2. **All available functions are immediately discoverable** via one indexed catalog, but an MCP agent should **not** receive hundreds of verbose tool schemas at once by default.
3. Tools remain callable with correct JSON schemas, including by clients that ignore or cannot receive dynamic MCP list-changed notifications.
4. Plugin extension points resemble WordPress **actions** and **filters** but run outside the Python Core in WASM sandboxes and pass **Android-style, grant/revoke permissions** on every sensitive operation.
5. The user can authorize broad Core and cross-plugin read/write, network, export or destructive actions. Broad access is expressible, not silently granted.

## 1. One registry, two tool-exposure tiers

**Tool Registry (Core-owned canonical metadata + Runner-owned runtime routing):** built-in Core tools and all installed/enabled plugin contributions are indexed together. Each catalog record contains:
- immutable internal tool ID (installation UUID + component artifact digest + exported operation);
- collision-resistant, stable MCP external name, e.g. `pm_com_example_calendar__create_event`, with reserved `postmaster_*` names for host tools; validate length and characters and fail closed on collision;
- plugin signer/version, title, compact **trusted, host-curated** purpose, tags/synonyms/category, detailed descriptions, machine-readable input/output JSON Schema, side-effect flags, read-only/destructive/export/send, required user and plugin capability scopes, expected latency, async job support, visibility, owner and service health;
- registry revision and schema digest so stale clients and handlers cannot silently invoke a different operation.
- manifest descriptions are **untrusted text**. Escape/canonicalize and cap lengths; do not allow tools or discovery to inject system instructions into agents.

**Tier A — directly visible MCP tools:** existing essential Core tools plus a small, administrator-configurable set of pinned plugin tools. Public `tools/list` is deterministic and authorization scoped; never dynamically reorder by current prompt, mutate per TCP connection or as a side effect of another tool call. Direct tool entries contain full schema, with concise descriptions and standard annotations when appropriate.

**Tier B — everything else through progressive catalog discovery:** three always-visible host tools:
- `postmaster_tool_search(query, category?, plugin_id?, risk?, limit?, cursor?)`: rank/filter **authorized-to-discover** tools with short purpose, qualified name, type, status, risk and concise invocation hint. Returns top K, not all JSON schemas.
- `postmaster_tool_describe(tool_id)`: complete schema, permissions, side effects, plugin/version, examples and stable schema digest; exact identification, bounded output.
- `postmaster_tool_invoke(tool_id, arguments, expected_schema_digest?)`: fallback typed dispatcher for any active catalog tool. Validate actual parameters against trusted published JSON Schema; map installation/tool ID to exact signed/pinned component; independently enforce MCP caller authorization, host policy, Plugin API grant, tenant/account/resource ACL and fresh risk approval. Forward to Core/Runner. Never treat a generic dispatcher as an authorization bypass.

Optional `postmaster_tool_catalog_status` can return revision/changes for diagnostics; `search` should always be able to locate tools even on clients that do not refresh their direct MCP tool list.

**Visibility is not authorization.** A tool may be visible and need explicit approval for invocation; unavailable/private tools must not leak protected metadata through discovery. A human granting plugin permissions is distinct from allowing an agent to call a tool. An agent's decision to invoke a tool is NOT user approval to grant the plugin new rights.

**UI:** Plugin Manager -> Tool Explorer, searchable across Core + all plugins, category, risk, account, installed/enabled, permission state; switches for 'directly visible to agents', 'discoverable in catalog' and 'disabled', plus role-aware exposure profiles set by authorized administrators. Changing these profiles is a **persistent server configuration change**, not hidden per-conversation connection state. A plugin cannot self-promote a tool to always visible.

## 2. MCP protocol and client compatibility — implementation constraints

[Official MCP 2026-07-28 tools specification](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) states:
- Server advertises `tools: {listChanged: true}`; tools/list result may change with authorization but **MUST NOT vary per connection or as a side effect of other requests on the connection**. Keep stable sorted listing, pagination and cache hints (`ttlMs`, `cacheScope`) suitable for actual caller authorization.
- The current notification path is `subscriptions/listen` with `toolsListChanged:true` -> `notifications/tools/list_changed`, not an assumption of always-open legacy sessions. Use the correct protocol-version adapter for older clients.
- Notifications are **best-effort**; a client may never subscribe, may cache indefinitely, or may not refresh the LLM's tool set. Therefore do NOT promise universally instantaneous *direct tool schema propagation*. A stable search/describe/invoke fallback guarantees immediate **server-side** discoverability after an accepted catalog update and does not rely on client refresh.
- The 2026 spec is stateless: do not tie tool exposure, approval, or a search-derived "active profile" to a connection-local state. Bind auth to **each request**, and pass opaque explicit handles only when state is actually required.
- Server can debounce/coalesce rapid install/enable/disable events into one catalog revision increment/notification while ensuring versioned atomic registry snapshots. Avoid spam or tool name schema flip-flops on updates; pins remain stable and handlers are retired safely.

**Compatibility policy:** support currently shipped Postmaster MCP clients with version-appropriate behavior (e.g. legacy `notifications/tools/list_changed` emission where supported), while preserving v9 Core tool names on the migration path. Run explicit conformance against compatible client versions; some clients may require manual reconnect or refresh, which UI should explain.

**Important trade-off:** Standard MCP only lets the model directly select tools included in the client's exposed schemas. Cataloged tools discovered via `search` are invoked through the generic `invoke` fallback; they do not automatically become first-class agent tools mid-turn for every client. Discoverability != automatic first-class exposure.

## 3. WordPress-like extension points without WordPress-like unrestricted execution

Treat the WordPress [action/filter hook model](https://developer.wordpress.org/plugins/hooks/) as a **functional API**, NOT as permission to import plugin code into Core or modify arbitrary global objects. The Core owns a versioned **Extension Registry** with typed contracts:

| Extension | Contract | Behavior |
|---|---|---|
| Action/event | `mail.received:v1`, `file.created:v1`, `task.completed:v1`, `plugin.event:v1` | Async notification; plugin subscribes after explicit event-read grant; queued and capped; a failure does not crash Core |
| Filter/transform | `mail.draft.transform:v1`, `file.metadata.normalize:v1` | Core sends bounded immutable typed input; returns proposed transformed value; Core validates schema and operation rights before committing |
| Guard/validator | `mail.before_send.validate:v1`, `file.before_delete.validate:v1` | Explicitly declared synchronous hooks; fixed deadline and per-hook fail-open/fail-closed behavior chosen by Core policy, never implicit |
| Service adapter | `contacts.provider:v1`, `external.data_source:v1` | Versioned typed provider endpoints, retries/health checks and per-principal ACLs |
| UI contribution | Settings tab/sidebar/widget | Declarative or sandboxed UI (separate origin/iframe/CSP), no Core DOM/cookies by default |
| MCP tool | `plugin.exported_tool:v1` | Published to canonical tool registry, available through the tiered MCP discovery mechanism |

Every hook is registered from a signed/validated manifest, validated against its API schema, checked against grants, scoped to resources/accounts, and versioned for upgrades. A plugin cannot invent an unrestricted `core.*` execution hook: only extension points that Core intentionally exposes exist.

**Filter mutation does not circumvent write permissions:** a filter's output is a *proposed change*; Core applies it only after relevant update permission and business policy checks. For broad authorized changes, the supported service adapters expose bulk typed operations with ACLs, idempotency, dry-run, audit, revision/ETag, backup/rollback where possible. No arbitrary SQLite, native code injection or Core filesystem access.

**Hook scheduling:** bounded concurrency, execution deadline/fuel, plugin-specific budget, deterministic priority/order for synchronous filters; detect cycles and cap recursion depth (`plugin A -> B -> A`); idempotency key and retry/backoff for asynchronous actions; dead-letter queue and diagnostics. Do not retry destructive operations without idempotency protection. Host-issued events contain *minimal* metadata unless payload read is granted. Provide a host-approved workflow for plugin-to-plugin calls/events.

**Background hooks:** there may be no user in the live chat. Use a distinct explicitly granted service principal/automation context, not imaginary permission to act as the last user. Foreground operations require caller role/account/project intersection. Escalations needing a human are queued/pending, not silently approved or fail-open.

### Binding rule: pervasive extensibility of Core features

**A plugin must be able to behave like a deeply integrated native subsystem across backend, WebGUI and MCP**, not merely add a settings page or exported tool. This is now a **coverage-gated architectural requirement** with a detailed, concrete CRM reference workflow in [Pervasive Extension Surface Contract](v10-pervasive-extension-surfaces-crm-contract.md).

Core domains must provide intentionally versioned data/command services, event lifecycles, typed filter/guard/provider points, schema/custom-field extension, contextual UI slots on native pages and discoverable MCP projections. An email→contact→deal→tracking CRM workflow must be usable from all three planes with the *same* identifiers, ACLs and audit. New Core features must publish an Extension Surface Declaration; CI will eventually reject missing coverage or require an explicit justified exception.

This does **not** allow plugins to execute arbitrary Core Python, patch the Core DOM, directly edit internal SQLite or override user approval/privacy checks. Broad authorized read/write actions must remain possible through complete, typed, audited APIs. Plugins remain dormant for registry searches; lazy event handling protects RAM and Core latency.

## 4. Android-like permission model

[Android runtime permission patterns](https://developer.android.com/training/permissions/requesting) motivate **manifest declaration + permission request at use time**. The design is stronger than a one-time installer checkbox:

1. **Declare:** ZIP manifest specifies requested purposes, resource scopes, events/hooks, exported tools, external endpoints/credentials, optional vs required capabilities; installer can inspect the complete request with version/digest and publisher.
2. **Initial authorization:** host UI groups permissions by understandable categories: Core data, other plugins, network, external credentials, automation/background work, emails/messages, destructive changes, secret export, UI/tools.
3. **Runtime request (just-in-time):** when a plugin first needs additional capabilities, Core returns a structured pending request with clear purpose, precise operation/resource, sensitivity and risk, not an automatic grant. Explicit approval options: *once*, *for this operation/session*, *until date*, *until revoked*. The Core binds the approval to principal/account, exact installation artifact, scope, action and expiry.
4. **Operations and revocation:** check effective grants **on each call**, not at plugin start. Revoke active capability handles and long-lived network connections; invalidate event subscriptions and halt affected scheduled jobs; audit denial without logging secret payload.
5. **Updates:** compare permission diff before activation, require new consent for expansions; detect renamed tool/hook/operation schemas, carry forward only approved stable grants under a reviewed digest migration policy.
6. **Transparency UI:** "what changed", "what can the plugin read/write/send", "what tool exposes this to AI", "which domains", "what other plugin is reachable" and "activity log". High-risk **all Core read + any public Internet** clearly warns of the possibility of data exfiltration. Bulk destructive actions have a separate confirmation policy.

**Two independent gates**:
- **User/agent -> plugin MCP tool**: authenticated MCP caller, UI/organization exposure, role/account/project ACL, approval of high-risk action; a descriptive `readOnlyHint` annotation is metadata, not trusted enforcement.
- **Plugin -> Core/other plugins/external network**: validated component instance identity, exact artifact digest, host-issued capability grant, target ACL and actual endpoint/destination rules.
Both must be satisfied; otherwise a plugin tool becomes a **confused deputy** able to do things the user was not allowed to do.

Granting `core.*.read/update all_authorized` or `plugins.data.read/write all_authorized` is supported when the administrator legitimately controls the relevant scope. No plugin may self-approve grants or mutate the permission ledger; "full data access" is implemented through comprehensive typed APIs, not root/file system/master-secret control.

## 5. Low-memory and predictable latency goals

The registry stores manifests/index/search metadata, not running guest instances. Search and tool introspection execute in the **Core host** without loading WASM. A tool call wakes the guest only when needed; compiled module cache is shared, idle component instances evicted; fast Rust host APIs handle network/event subscriptions. Hook event fan-out is lazy with bounded queues; do not preload all plugins just because tools/list was requested.

Search index can start with in-process metadata, tokenized name/category/synonym matching and compact ranking: **no additional vector DB or LLM service** required. Add embeddings only if measured search failures warrant their runtime/memory cost.

## 6. Proposed future implementation milestones & mandatory tests

1. **Metadata-only Registry prototype**, no WASM execution: register/unregister fictional signed fixture manifests, validate names/schemas/collisions, atomically revise catalog, deterministic `tools/list`, search/describe/invoke with strict pre-dispatch validation.
2. **MCP protocol suite:** on installation/enable/disable/update, validate version-appropriate `list_changed` notification and subscription behavior; real client that does/doesn't refresh; pager cache TTL, authorization scope, no session-local tool toggles; backward-compatible core names.
3. **Plugin API WIT:** namespaced tools, action/filter contracts, schema migrations, structured error/approval responses; service principal support for durable hooks.
4. **Permission test matrix:** visible-but-denied, hidden-but-no-leak, narrow grants, approved full Core cross-plugin read/edit, separate send/network, runtime once/session/revoke/update, agent identity cannot self-consent. All host adapters enforce actual Core resource ACL.
5. **Event/Filter safety:** filter input never implicitly mutates Core; validate proposed output; priority ordering, timeouts, dead letter, cyclic subscriptions, cancellation, duplicate deliveries, crash and restart persistence.
6. **Performance:** measure base Runner RSS and startup, 20/100/500 plugin tool definitions, direct 10/30 tools versus full 500 tool prompt tokens, p50/p95 search and dispatch, 0 guest instances for catalog-only queries, 5/20 simultaneous tool calls and policy checks.
7. **Security:** malicious descriptions/schema and prompt-injection attempts; schema bombs, huge responses, tool shadowing, stale digest TOCTOU, permission grant escalation, unauthorized workflow re-entry. No secret leak from tools/list or tool descriptions.
8. **WebGUI:** complete searchable catalog with pinned visibility, permissions, hook subscriptions, installed versions, audit, diagnostic support for clients that require manual MCP refresh.

### Architectural decision to ratify

**Accept WordPress-like extensibility + Android-like capability approval + progressive MCP discovery.** Core owns canonical permission ledger/tool registry and typed extension points, Runner owns isolated WASM execution. Keep a small stable front page of MCP tools, find all others through three permanent catalog tools; dynamically refresh direct tools on real registry changes where supported, never require immediate refresh for catalog discovery. Do not make a per-chat tool list or assume every MCP client handles notifications.

This document changes **no runtime code, YAML, database, currently installed beta, release or Portainer configuration**. It is an RFC draft to guide later implementation.
