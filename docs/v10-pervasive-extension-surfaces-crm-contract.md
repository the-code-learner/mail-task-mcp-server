# Postmaster v10 — Pervasive Extension Surface Contract (CRM reference)

**Status:** architecture RFC, not implemented. Companion to [MCP tool catalog/hooks/permissions RFC](v10-mcp-catalog-hooks-and-runtime-permissions-rfc.md), [Runner+permissions+egress RFC](v10-unified-runner-capabilities-and-egress-rfc.md) (on separate draft branch, PR #142), and Plugin API issue #128.

## Binding requirement

**Every meaningful Postmaster domain function must have an intentional, versioned extension surface.** Plugins must be able to integrate not just into MCP tools but also into the **backend lifecycle, domain data/services, WebGUI navigation and contextual views, automation and other plugins**. A CRM is the reference integration test: it should be able to behave like a deeply integrated native feature *without patching Core Python, reading private Core SQLite, mounting Core files, or requiring a dedicated container*.

The WordPress analogy is **pervasive events, filters, service providers, UI slots and storage extensions**; the security difference is **Android-style requested/granted per-operation resource permissions**, authenticated caller context, sandboxed WASM execution and Core-owned typed adapters. Plugins may receive explicit broad Core/other-plugin read/write and network rights, but no implicit grants.

### Coverage means capabilities in all three planes

1. **Domain/backend plane:** first-class typed resource CRUD/search/query/relationships, consistent Core business invariants, lifecycle events, pre/post hooks, host-owned transaction boundaries, background tasks, data extensions and provider replacements.
2. **WebGUI plane:** menu/routes, navigation, contextual actions in Core screens, fields/columns, filters, tabs, cards, charts, sidebars, timeline entries, compose and tracking views, forms/validation and notification contributions. Plugins must be able to enrich native screens, not just offer a separate plugin iframe.
3. **MCP/AI plane:** fully described discoverable plugin tools, pinned tools, and extension of Core workflows/tools through dedicated service adapters and hooks. Plugin tools are indexed in the unified dynamic Tool Catalog and available through stable search/describe/invoke even when clients do not refresh tools/list.

These are projections of a **single domain service/event model**, not three independent implementations duplicating business logic. A backend event and the data it references must use the same permission policy and canonical identifiers across all surfaces.

## 1. Domain service contract

Each domain publishes (as applicable, with documented exclusions):
- **Resource API:** namespaced entity/relationship IDs, read/list/search/paginate, create/update/delete, optimistic revisions, batch and partial result behavior, selected and all-authorized scope, export/import, observability and type/schema extension.
- **Command API:** typed operations (e.g. email draft/send/schedule, track link, move contact) beyond raw CRUD; idempotency tokens, dry-run where meaningful, transaction and approval semantics.
- **Lifecycle:** typed `before_validate`, `before_commit`, `after_commit` and `on_failure` events, where applicable; explicit owner, stable event ordering and payload schema; avoid sending sensitive data without an event-read capability.
- **Typed filters and guards:** bounded, declared synchronous transformers on explicit extension points; plugin supplies a **proposal**, not arbitrary core code; Core validates it and enforces the final write ACL and invariants.
- **UI contribution slots:** well-defined data/interaction contracts per native screen; Core routes actions to verified plugin handlers, never lets plugin HTML execute in Core DOM with Core cookies.
- **MCP projection:** documented discoverable operation/tool with concise metadata, JSON Schema and side-effect annotations, plus caller/permission restrictions. Do not multiply near-identical generated MCP tools when one typed dynamic adapter plus search/describe can cover them.
- **Resource-schema extensions:** plugin-defined custom fields, references, annotations and relationships attached to Core entities, stored in plugin-owned namespaced tables or Core-managed extension records. Migrations and field indexing need explicit quotas and Core consistency safeguards.
- **Provider/strategy overrides:** a plugin may replace or augment a *specific documented strategy* (e.g. contact matching, data enrichment, campaign attribution) with explicit authorization and priority, **not** monkey-patch the Core or silently replace security/consent controls.

A versioned registry should expose `resources`, `commands`, `events`, `filters`, `guards`, `ui_slots`, `providers`, `mcp_projection` and `required_capabilities` as machine-readable metadata. Components may dynamically subscribe only to points listed in that registry.

## 2. Concrete extension coverage matrix

The names below are **proposed interfaces, not existing runtime APIs**.

| Core domain | Data/service extensions | Actions, filters and events | Native WebGUI integration | MCP/AI projection |
|---|---|---|---|---|
| Mail inbound | Accounts, messages, threads, attachments, classification and relationships | `mail.received`, `mail.parsed`, `mail.thread.linked`, classification filters, after-persist | Inbox list columns/actions, message detail sidebar, thread timeline, advanced search chips | Search/read/classify, associate email with CRM entity, run authorized commands |
| Mail outbound | Draft, template, recipients, send/schedule and attachments | before/after draft, `before_send` guard, `sent`/`failed` events, authorized send-transform | Composer fields/actions, recipient suggestions, send preview/confirmation, outbox detail | Draft/send/schedule with independent send capability and approval |
| Tracking | Delivery/open/click/reply events, tracked links, campaigns and attribution | `tracking.event_recorded`, `tracking.link_clicked`, `tracking.reply_correlated`, attribution filters | Tracking charts, email timeline, campaign page widgets, event-detail overlays | Scoped analytics, campaign/link create/update/query, CRM attribution |
| Contacts / identities | Contact CRUD, aliases, organizations, custom fields, dedup and relationships | `contact.created/updated/merged`, match/enrich provider, guard before destructive merge | Contact detail tabs, custom fields, list columns, account association, search | Search/update/merge contacts, organizations and relationships |
| Projects & structured data | Scoped records, tables, entity references, schemas and queries | `record.created/updated`, validation and import/export filters | Custom entity lists, record detail, search facets, related-record sidebars | Authorized table CRUD/search and business workflows |
| Files & media | Stored Files, previews, metadata, sharing, links | `file.created/changed/deleted`, import/preview adapters | File detail tabs, contextual actions, file picker, media preview slots | Select/read/edit/share/download only permitted `file_id` |
| Memories & skills | Read/search/edit resources, associations and labels | `knowledge.updated`, enrichment/embedding provider | Record detail, knowledge cards, editor widgets | Knowledge retrieval and mutation with project ACL |
| Tasks / scheduler / automations | Tasks, reminders, jobs, schedules and workflow definitions | `task.created/completed`, `job.started/failed`, workflow action/provider | Calendar/task detail and action menus, workflow dashboard | Plan/execute/update tasks with explicit autonomous principal |
| Settings / accounts | Approved settings extensions and provider configuration | Settings-change events; targeted validation hooks | Settings tabs/sections, provider connection/auth views | Config diagnostics/updates within scoped administrative grants |
| MCP / UI / plugin platform | Tool Registry, roles, capability/resource catalog, plugin-to-plugin service calls | Tool installed/removed, plugin lifecycle, notifications | Unified tool explorer, permission pages, plugin diagnostics | Metadata search/describe/invoke, namespaced tool availability |

Tracking telemetry and privacy must preserve event provenance (e.g. proxy/bot/human confidence), consent, attribution uncertainty, and sensitive IP/identity ACL. A plugin cannot change factual tracking history or disable privacy safeguards just by registering an attribution filter; a privileged data correction operation, when supported, is separately audited.

## 3. CRM reference acceptance story: one plugin, all surfaces

The following complete workflow should be possible for a **single WASM CRM plugin** after separate approvals:

1. **Install:** manifest requests `mail.headers/body.read`, `contacts.read/write`, `tracking.events.read`, `files.shared.read(selected)`, `core.resources.read/write(selected or all_authorized)`, optional `network.egress.http/wss`, `mcp.tools.publish`, `webgui.slots.publish` and background event subscriptions. User/administrator can selectively approve.
2. **Data model:** CRM registers `lead`, `deal`, `organization`, `pipeline` and typed links `contact ↔ email ↔ campaign ↔ deal`. Core retains canonical mail/contact/tracking IDs; CRM owns its domain state and fields. Cross-plugin/data writes, if approved, remain brokered.
3. **Inbound:** a message commits to Core; a transactional `mail.received` event (minimal metadata + references) is durably published. CRM uses allowed read APIs, links the message to a lead, records an activity and updates its pipeline, without intercepting/altering raw IMAP state or leaking message content.
4. **Native Inbox:** the same message displays CRM relationship/chip, deal stage, optional lead score and approved contextual actions in a slot of the Core inbox/message-detail UI. Agent and human see the same resource associations, not duplicated shadow records.
5. **Outbound:** CRM adds its own fields or suggestions to the compose screen, can propose a template/recipient transform via typed filter and can request sending through Core's existing confirmation, suppression and privacy policy. A plugin cannot silently suppress the Core's final send validation.
6. **Tracking:** a delivered/open/click/reply event goes through a durable event pipeline. CRM correlates permitted events into its contact/deal activity and can add dashboard widgets and attribution views; it cannot represent proxy opens as confirmed humans, forge replies, or read raw IP without independent grants.
7. **MCP:** agent can discover `crm.search_leads`, `crm.update_deal`, `crm.link_message` via tool catalog. Core tool workflows can invoke CRM's typed adapters when selected; any side effect checks both caller and plugin permissions.
8. **WebGUI beyond CRM tab:** user gets CRM pipeline page **and** embedded chips/cards/actions in Inbox, Contacts, Tracking, Calendar and File details, with Core-managed layout, accessibility, localization and CSP.
9. **External API:** if authorized, CRM syncs to chosen SaaS endpoints via the shared Rust egress/credential broker with quotas, endpoint policy and token isolation.
10. **Disable/uninstall:** no plugin code runs or receives events after disable; Core mail/tracking/contact functions remain fully functional; CRM custom fields/links are retained, exported or purged per explicit policy; uninstall never silently deletes other Core data.

**CRM completeness gate:** acceptance tests must exercise the same mock lead/message/campaign across backend event processing, native WebGUI slots and MCP action, verifying consistent IDs, scopes, audit trail and update visibility.

## 4. Mechanics for deeply integrated hooks without Core fragility

**Reliable events:** domain mutation commits **together with an outbox event in the same Core transaction** where feasible. Asynchronous workers consume at least once with durable consumer offsets and idempotency keys; no false exactly-once claims. Events have version, tenant, resource reference, actor/principal, provenance, causal chain, timestamp, redaction level, and correlation ID. Durable delivery/resume after Runner downtime; queue and retention quotas. No plugin code inside Core DB transactions.

**Synchronous hooks only when necessary:** targeted pre-commit validators/transformers need a deterministic ordering, small timeout/fuel/response-size budget and domain-specific failure policy. For anything that can be async (CRM enrichment, analytics, external sync), prefer an event/subscription and Core commit first. No remote HTTP inside a blocking Core request/transaction.

**Overrides:** explicit provider types, priority, conflict resolution and fallback to built-in implementation. Only approved provider roles may override a function; permission revocation reverts to Core behavior. Security/privacy/auth/approvals, user/tenant ACL and critical database constraints **cannot be overridden by arbitrary plugin filters**.

**WebGUI slots vs direct DOM:** prefer declarative UI components (custom fields, tabs, tables, chart data, badges, toolbar actions, search chips) rendered by the Core. For custom rich screens permit isolated iframe/origin with CSP and verified `postMessage`/API bridge. Plugins cannot read Core cookies, intercept arbitrary keyboard events or inject global scripts. A contextual UI action must retain actor/session context and pass the same broker checks as MCP. UI slots must carry typed context identifiers, selected account/project and revision, never raw credentials.

**Cross-plugin composition:** plugin services/events are versioned, discovered and capability-gated, not direct module imports or filesystem references. A plugin may read/write data of other plugins when expressly granted (including all-authorized scopes), through a host-owned typed interface with migration/version rules. Avoid cycles via causal chain TTL/hop limits and lock-free async dispatch.

**Mutations:** all Core writes use actual Core service invariants (email send consent, tracking accuracy, ACL, retention, scheduled job ownership), ETag optimistic concurrency, idempotency and audit; high-risk bulk operations get dry-run/preview, additional approval and recovery/rollback when meaningful.

**Client-independent MCP:** published tools appear in canonical catalog immediately, direct tools receive best-effort list-changed notifications; search/describe/invoke remains functional even without refresh. Do not create a separate MCP server or full list of 100 tool schemas for each plugin; all views derive from same service registry.

## 5. Engineering rule: extension coverage is a release gate

Every new or substantially changed Core domain feature must include an **Extension Surface Declaration** in an in-repository machine-readable registry (schema under development):

- Stable domain and resource IDs, versioned read/write/query/command contract.
- Relevant lifecycle events and redaction policy, with an explicit reason when none exist.
- Safe filter/guard/provider points, failure policy, max execution budget.
- Native WebGUI slots: list, detail, actions, forms, search, charts and permissions where relevant.
- MCP discovery/index mapping to domain commands, with read/write/send/export and risk metadata.
- Required permissions (Core resource, plugin, network), user/principal, tenant/account/project boundary and approval behavior.
- Schema compatibility/deprecation/migration contract and full audit/observability hooks.
- Coverage tests: positive authorized **and** negative unauthorized integration across backend/WebGUI/MCP, plus no-plugin and plugin-disabled regressions.

**CI rejects missing declarations for new domain features** once the registry and acceptance harness exist. A coverage-report page in CI/WebGUI lets maintainers see which Core surfaces are extensible and which are not yet exposed. This is a **future implementation requirement**, not a claim that current v9 Core modules are already extensible.

### Migration plan for existing functionality

1. Inventory each current v9/v10 Core capability (email, tracking, contacts, storage, scheduler, knowledge, webgui, projects, security, links and MCP) and publish an explicit **gap register**: already exposed / proposed / implemented / tested.
2. Extract stable **Core service adapters** before adding random hooks to legacy functions. Keep the existing behavior with no plugins installed, then add typed event emission and native UI slots at service boundaries.
3. Land one vertical slice end-to-end: **incoming email → contact/CRM link → tracking correlation → native Inbox/Tracking slot → MCP tool discovery/action** with synthetic entities and permission gates.
4. Expand coverage domain by domain with repeatable tests, compatibility fixtures and perf budgets; no migration of persistent v9 data without a separately tested rollout/backup and approval.
5. A plugin should not need three unrelated SDKs for MCP, WebGUI and backend: supply **one versioned SDK/WIT contract**, one installed identity and one consistent permission model across these surfaces.

## 6. Resource and compatibility budget

- Host-only catalogs/UI slot metadata/event-subscription index should not instantiate WASM components. Lazy activation for actual event handler/tool call, reusable compiled modules, no extra per-plugin interpreter or sidecar.
- Bounded fanout and event batches; lazy materialization of heavy tracking/media/email payloads by authorized read APIs; streaming rather than unbounded memory buffers.
- CI measures Core idle/RSS with 0/10/100/500 plugin declarations, registry lookup, fanout and per-request hook latency, WebGUI slot paint and MCP prompt-token budget; don't claim fixed RAM savings before measurement.
- Versioned APIs and deprecation windows, compatibility checks on plugin update and graceful fallback when plugin is absent/crashed; Core native mail/tracking should remain operable.

**Non-goals:** arbitrary Python/JS injection into Core, DOM monkey patching, direct SQL/root/host secrets access, permitting plugins to override permission approval or logging, and guaranteed synchronous execution of every plugin during every Core operation.

**Security boundary:** granting broad business-data writes and public egress can enable destructive modifications or data export, so permissions must be clear, reversible where possible, resource-bound and audited. No direct guest access to Core/other plugins' internal memory/volumes.

No release, merge, or changes to the installed Postmaster beta/Portainer YAML/data are part of this RFC.
