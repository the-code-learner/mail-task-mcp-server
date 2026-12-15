# Postmaster v10.0.0-beta.1 — approved product and architecture contract

Decision review: 2026-12-15. Baseline: exact v9.8.11-beta.2 tag.
This contract records the operator's approved decisions; it supersedes
earlier assumptions that an isolated infrastructure-only candidate is a
functionally complete beta. The v10 candidate is NOT released. The legacy
v9 runtime, YAML and release feed remain untouched. No live cutover is
authorized by this specification or by CI.

## Product scope and non-goals

Preserve and consolidate all native v9 functions except explicit approved
simplifications. Do not invent additional product features; re-use original
services, remove version-overlay duplication where safe, share application
services between MCP, WebGUI, scheduler and plugin broker. Security and
persistence improvements remain mandatory, not substitutes for functionality.

Retain: multi-account IMAP/SMTP, mail send/receive, drafts/replies/follow-up,
attachments/inline images, folder management, recipient/domain safety,
tracking/open/click, tracked URLs and files, analytics and GeoIP per
observed event, contacts, Knowledge memories/skills/history/audit/import/
export, FileStore including native ChatGPT attachment handoff, projects,
tasks/scheduler, calendar/invites, structured data including all 21
original database operations, Privacy Proxy, full WebGUI, release
preview/approval/update via MCP and WebGUI. Preserve original stored data,
secrets and configuration, and original protections. AMP is an optional,
simplified advanced mail feature, off by default; retain necessary
validation and security. Unify mail search (IMAP/local FTS5 with optional
semantic retrieval), do not make embeddings a hard dependency.
WhatsApp and other provider-specific new integrations stay independent
plugins, outside Core. No special permanent dormant-account category:
ordinary configured/disabled/active account states, safe connection test
and explicit activation with encrypted credentials.

## Single-tenant shared project model

One application tenant. Remove organizational owner CRUD, owner selectors
and owner_id as an application organization parameter. Identity authenticated
by Cloudflare Access remains a security/audit/consent principal, not a
content owner. Do not remove authentication, audit provenance or capability
checks; retain internal installation/security scope when required.
Email accounts represent communications only. No account ownership or
filtering of memories, files, tasks, skills, database or other non-mail
content. A project may use multiple accounts, an account may be used by
multiple projects. Account lifecycle must not delete project content.

Stable independent resource IDs; associate each resource with zero, one,
or multiple projects (memories, skills, files, tasks, events, structured
data, contacts, emails and tracked links/files where relevant). Project
tags are many-to-many and non-hierarchical; filter globally, by project,
by tag or unassigned. Shared content is ONE authoritative record, no
copies, no multiple executions of one shared scheduled task. Unlink from
a project != delete resource globally; deleting a project must preserve
all resources and other associations. Project/tag association is not a
security principal, and no association may enlarge a plugin capability.
Resource-specific grants and authenticated actor checks still apply.

Migrate old owner/project/account associations losslessly into stable
resource/project mappings. Detect duplicate old project IDs across owners
and assign deterministic distinct global IDs (never silently merge).
Keep original owner labels/IDs in migration provenance, not active owner
CRUD. Preserve unassigned content, audit history, references, file hashes,
database rows, tracking identities, credentials, scheduled execution
state. Prove mapping and restore before activating migrated stores; no
duplicate SMTP or scheduler execution. Physical schema is an implementation
decision: retain native domain stores where appropriate; do not pretend
cross-database writes are atomic without a durable recovery protocol.

## Cloudflare Access and authorization

Cloudflare Access remains the primary ingress/access control. Verify its
JWT signature/JWKS, issuer, audience and expiry in Core as defense in depth;
do not require a separate user identity system unless necessary. Retain
TLS/private ingress, trusted proxy boundaries, CSRF, explicit consent,
resource/capability broker, per-request security checks and audit.
Only narrowly scoped tokenized public tracking/AMP callbacks may bypass
Access as required; never expose protected MCP, WebGUI or plugin management.
No project or email account is an authentication identity.

## Compact MCP: four primary tools, one catalog

- postmaster_search: discover authorized operations by name/intent, short
  description, domain, aliases (English/Italian); small bounded results.
- postmaster_describe: exact schema, version/digest, risk/approval context.
- postmaster_execute: invoke one operation by stable ID with its current
  schema digest and typed arguments; same authenticated request context,
  validate arguments and current permissions/consent at the effect boundary.
- postmaster_catalog: on explicit request, return the COMPLETE catalog of
  authorized native and plugin operations, with full exact schemas by
  default. Optional summaries/filtering may be offered, no silent omission.
  If protocol limits require paging, provide explicit completeness/cursors.

Keep a minimal number of specialized directly exposed MCP tools if
protocol-native metadata is necessary (notably openai/fileParams for native
ChatGPT file upload or file/resource handoff); preserve SDK result types
and binary/resources, no hidden loss of functionality. Catalog discovery
does not authorize execution; no recursion, arbitrary module import,
unknown-argument coercion, identity injection or bypass of original
native or plugin guards. Plugin contributions use stable namespaced
operation IDs and dynamic lifecycle, schema/capability fencing, atomic
visibility and revocation. No dump of 134 schemas at normal tools/list.
Legacy aliases/migration compatibility may be internal; no requirement
to expose 134 names. Evaluate historical PR #281, but do not import v9
global runtime or bypass strict signed ingress. A migration adapter is
not proof that operations are available on the v10 runtime.

## Default WebGUI (English, responsive, light/dark)

### Approved visual design reference (2026-12-15)

The operator explicitly selected the earlier compact dark workspace
wireframe (screenshot supplied in the design review). Use its visual
language for the default native frontend, not the earlier desktop-sidebar
proposal. This is a design reference, not a literal screenshot of the
finished application or a mandate to retain outdated tab labels.

- Full-width workspace header: small Postmaster mark, product name and
  version/workspace subtitle on the left; verified Access status on the
  right. Never display a verified status unless the session is verified.
- Prominent rounded search input below the header, searching the current
  section by default with a clear way to reach global search.
- Horizontal top-level icon + text navigation directly below search,
  wrapping naturally on narrower screens. No mandatory permanent left
  sidebar in the default frontend. Clearly distinct active section and
  visible keyboard focus; use restrained blue accent, not color alone.
- Subtle divider, then horizontal secondary tabs for the selected section;
  selected tab uses a compact rounded filled background.
- Contextual labeled filters below tabs, side by side where space permits,
  stacked on narrow screens. Project and tag filters where relevant;
  Mail also has its explicit account filter. Do not reintroduce owner
  or a global account selector.
- Main content begins with a clear section title and count/status on
  the opposite side, then compact content lists, panels, tables or
  calendars as appropriate. Maintain spacing, consistent line icons,
  rounded controls, subtle neutral borders and minimal decoration.
- Dark reference: near-black surrounding canvas, charcoal surfaces,
  light text, muted secondary text and understated dividers. Also support
  a coherent light theme, accessible contrast, keyboard navigation,
  responsive wrapping and touch targets. Exact colors/spacing are
  implementation choices, not fixed pixel requirements.
- Default UI remains English. Use the approved functional navigation
  below, including independent Tasks, Analytics Overview and dynamic
  plugin tabs, rather than copying the older prototype labels verbatim.
- Plugin-contributed navigation and alternate frontend/theme remain
  supported through the versioned contracts below; the reference defines
  the native default and recoverable fallback, not a constraint on an
  explicitly authorized alternative shell.

Global search; project/tag filters only where relevant; no owner selector.
Default top-level navigation and contextual secondary tabs:
- Overview (system/application overview and quick access).
- Mail (Inbox, Sent, Drafts, Compose, Contacts, Accounts; provider folders
  such as Spam/Archive). Explicit email account filter All accounts /
  individual account, persistent while navigating Mail. Account selector
  on Compose. Optional project associations without account ownership.
- Projects (All projects, Tags).
- Tasks (separate top-level, not a Projects subpage): Agenda and Calendar
  (Week and Month), same task register, completed visibility, timezone,
  period navigation, unscheduled/overdue, detail/edit/history, recurring
  jobs and explicit safe execution. Multiple projects do not duplicate jobs.
- Knowledge (Memories, Skills, Files, Database), shared resource editor,
  project association management, revisions and audit.
- Analytics (Overview, All events, Email, URL links, File links), preserve
  v9 overview: Recent activity, My performance including observed open/
  click signals (not confirmed human reads), world map, three heatmaps
  (sent/received/tracking events), activity trend, 24h/7d/28d/90d/custom
  ranges, appropriate filters and link/file management.
- Dynamic plugin-contributed navigation/pages, not confined to manager.
- Plugin Manager (Installed, Marketplace, ZIP installation, Updates,
  Permissions, Configuration, Logs, Versions, enable/disable/remove,
  independent lifecycle and rollback).
- System (Settings, Security, Versions, Backup, MCP Catalog).

GeoIP is NOT a separate Analytics tab. Each email open/click, tracked URL
and file event includes observed IP, country/region/city, ASN, operator/
organization, source/confidence, browser/OS/user-agent when available;
technical identifiers and context in details, map aggregation in Overview.
Preserve caveat proxy/scanner, no claim of recipient location. Local
MaxMind City/ASN and optional ISP database configuration/install/update
remain in System Settings (explicit authorization), as in v9.

## Plugins can extend or replace the WebGUI

Retain Python persistent Core, Rust Runner, Wasmtime/WASM/WIT, generic
plugin management, granular capabilities, transactional events/outbox,
independent signed versioned plugin packages. Native services remain Python
Core-owned; Runner is for isolated extensions. No provider-specific
plugin code inside Core, no raw Core database/credential/Docker access.

Three UI levels, all through supported versioned Core APIs:
1. Add namespaced pages, tabs, nav items and views dynamically.
2. Extend native views through approved UI slots, widgets, buttons,
   contextual actions, alternative editors and view overrides.
3. Authorized theme/frontend plugins may replace layout, navigation,
   native views or the whole visible WebGUI shell. No direct patching of
   Core source, authentication, trusted origin/session or backend routes.
   Original protected Core APIs and independently reachable original
   recovery/admin UI remain available even if alternative UI fails.
   One active shell/theme owner with explicit conflict/fallback semantics.

Proposed capability names (versioned contract, not pre-existing grants):
ui.navigation.add, ui.pages.add, ui.widgets.add, ui.actions.add,
ui.theme.apply, ui.layout.replace, ui.views.override, ui.shell.replace.
Explicit separate approval for overrides/full shell, signed package,
safe renderer/declarative components or isolated origin/sandboxed iframe,
CSP/CSRF/XSS/clickjacking protections, mediated requests, no bearer token
or credential leakage, no arbitrary JS in privileged Core DOM. Disable/
uninstall/crash/revoke must safely restore native UI. UI presentation
capability is NEVER an API privilege or permission to bypass Access.
The current metadata-only SurfaceRegistry and scalar WIT ui_slot tests
are foundations, not proof of working browser tabs/rendering/full shell.

## Deployment and release criteria

Retain one reviewed Portainer YAML, immutable digest-pinned signed OCI
image, independent release key/signatures, external monotonic witness,
signed journal/generation recovery, private TLS ingress, external
controller (no unrestricted Docker socket in Core), explicit release
preview/approval and safe rollback. Preserve separate v9/v10 feeds.
Backup and independently verified restore before any user machine cutover;
fresh install and detached v9 upgrade both supported.

Release blockers are now product AND infrastructure gates:
A. 134-operation baseline disposition/mapping with actual tests, excluding
only explicitly retired organizational owner operations; preserve all
approved semantics even when combined or renamed. No fake availability.
B. Single-tenant migration + many-to-many resources/projects/tags, account
independence, history/references and no duplicate scheduled effects.
C. Actual native functional integration (mail/SMTP/IMAP, tracking, data,
tasks, files, knowledge, privacy, calendar, contacts) in both boot modes.
D. Four-tool compact authorized catalog with complete listing on demand,
native file protocol compatibility and actual plugin operations.
E. Full WebGUI and dynamic plugin tabs/slots/full shell with safe recovery.
F. Existing exact OCI/CI, release verification, isolation, recovery and
signed external deployment gates in v10-beta1-release-readiness.md.

No release until these gates are supported by reviewed exact-head
evidence. The static inventory is a starting point, not certification.
No modification of the live v9 deployment, no tag in the v9 feed.

## Implementation order

First: exact inventory and shared-domain contract; reuse working original
services; resolve project identity and migration (not duplicate stores).
Second: complete native functional paths and progressive catalog on the
actual signed Core; add real positive/negative parity tests.
Third: full default WebGUI including Tasks/Analytics and safe plugin
extension frontend contract.
Fourth: integrate and prove existing security/distribution/controller
with the actual full application; release only once gates pass.

Sources: original README, server.py, runtime.py, runtime_core.py and
runtime_v9* registrations at v9.8.11-beta.2; original Tracking overview
webgui_tracking_v985.py, event details webgui_tracking_v984.py, local GeoIP
webgui_geoip_v9899.py, task agenda/calendar webgui_tasks.py and
webgui_calendar_v984.py; RFC #128/#130, #133, historical compact PR #281,
v10 signed Core assembly and audited candidate 0365774.
