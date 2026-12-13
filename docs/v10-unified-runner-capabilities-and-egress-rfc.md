# Postmaster v10 — Unified Plugin Runner, capability grants and external egress (RFC)

**Status: architectural proposal for implementation, not a shipping feature or an approved plugin installation interface.**
**User requirements accepted:** one Portainer Compose YAML with Core + a unified Rust/Wasmtime Plugin Runner; no host configuration, host Docker socket or nested Docker; low idle RAM; one Wasmtime engine; language-independent WebAssembly Components; plugins may receive explicit authorization to **read and edit all Core resources, other plugins' data, and external services**, including broad access when the user chooses. Permission prompts must accurately represent the possible consequences.

Related: draft Permission Broker #135, IPC #138, registry #139, isolation issue #136, plugin API RFC issue #128, nested-runtime evidence #141. Previous process-per-OCI design #140 remains a separate experiment, NOT the selected default.

## 1. Architecture and trust boundaries

- **Postmaster Core (Python):** owns users/accounts/projects, mail, files, tracking, structured tables, scheduling, credentials, security policy ledger, user consent, audit, Plugin Manager and actual data adapters.
- **Unified Plugin Runner (Rust/Tokio + one Wasmtime Engine):** owns install/compile/load, instance lifecycle, event queues, per-plugin WASM store/limits, private persistent storage, outbound network *mediation*, host capability adapters and plugin-facing typed WIT imports. The Rust host is trusted infrastructure; plugin-supplied WASM is untrusted.
- **No direct database/volume/socket sharing:** no Core /data or email credentials mounted in Runner, no host /var/run/docker.sock. No arbitrary native binary execution, shelling out to install scripts or CPython/Node interpreters inside the production runner.
- **Transport:** one authenticated Core↔Runner control/data channel with component identity, installation ID and artifact SHA-256 **established by trusted host code**, not a self-reported plugin_id. Across Docker Compose services SO_PEERCRED alone is not sufficient proof of individual WASM identity. Requests must bind to authenticated Runner identity plus Runner-attested component instance, with replay protection, cancellation and revocation enforcement. Do not equate "same Docker network" with authentication.
- **WIT/Component Model API:** compile in developer CI (Rust, TinyGo, C/C++, etc.) to one pinned component format. Language choice must not introduce extra always-on runtimes or guest interpreters. WASI HTTP/sockets/filesystem interfaces are not blindly linked: only host implementations with explicit authorizations are supplied.
- **No alternate runtime just for one plugin:** native/third-party process support, if ever needed, is a separate security architecture decision. Plugins use one shared Wasmtime engine, with separate component instances and per-instance resource limits.

### Minimal privilege and low overhead

One engine with compiled module cache; plugins dormant by default; maintain only subscriptions and metadata for idle plugins. Warm instances only for frequently used operations. Long-lived HTTP/WebSocket/TCP sessions may be held in Rust host I/O state with a bounded event queue, without retaining an expensive guest instance when the plugin API permits. Pooling is capped and benchmarked against actual RSS, not assumed zero cost. Each instance has memory/table, fuel/epoch, invocation deadline, payload, event queue, bandwidth, concurrent socket and storage quota. Outer Runner container memory/CPU/pids are additional aggregate hard limits.

## 2. Permission policy: everything possible, nothing automatic

"Full access" is a legitimate **explicit host-authorized scope**, not a reason to bypass policy checks. A user/organization administrator may choose one resource, a resource group, one service, every authorized resource of a service, or a full Core/plugin-data scope. Rights are **independent by operation**: read, create, update, delete, send, execute, invoke, export, subscribe, and administration. Read does not imply write; write does not imply export or permissions management.

Example service catalog (names provisional, finalized via WIT + Plugin API v2):

| Service | Operations | Important scopes |
|---|---|---|
| `core.resources` | `list/read/create/update/delete/export` | selected, account, project, `all_authorized` |
| `core.settings` | `read/update` | selected setting, settings section, all authorized settings |
| `mail.messages`, `mail.identities` | read headers/body, draft, send, delete, metadata | specific account or all authorized accounts; sending always independent |
| `knowledge.memories`, `knowledge.skills`, `files.shared`, `contacts` | read/create/edit/delete/export | resource, project, all authorized |
| `structured.tables`, `scheduler.tasks`, `tracking.events` | schema/read/insert/update/delete/execute/export | named table/task/campaign or all authorized |
| `plugins.catalog` | list metadata | publicly exposed metadata only |
| `plugins.data` | `read/write/delete/export` | **self**, selected target plugin, all authorized plugins |
| `plugins.operations` | invoke public typed tool, publish event | selected plugin/operation or all authorized |
| `secrets.vault` | use credential via named connector, rotate, optionally export raw | selected credential and operation, *separate high-risk approval for raw retrieval* |
| `network.egress` | http, websocket, tcp, udp, stream, upload | selected endpoint/destination rules or all public Internet with explicit high-risk consent |
| `webgui`, `mcp.tools` | publish UI, register/invoke tool | namespaced + user/role rules |

**Effective right = intersection** of plugin installation's verified identity/artifact, administrator/user grant, Core user's real account/project permissions, requested operation and resource ACL, current user/session (where applicable), expiry, tenant restrictions and runtime network policy. `all_authorized` means every resource the approver/principal legitimately controls in the chosen tenant/scope; it does not skip user/project ACLs. Cross-tenant access requires a separately approved organization-level authority.

**Example broad grants:** a plugin may receive `core.resources.read all_authorized` and `core.resources.update all_authorized`, plus `plugins.data.read all_authorized` and `plugins.data.write all_authorized`. It can then modify all Core/business resources and plugin-owned data that the authorized administrator has authority to delegate, through host-owned service APIs. The target plugin cannot secretly opt itself out of a host-admin-authorized data operation but resource ownership, multiuser ACLs, data classification and version conflicts must be enforced. Deletions require separate rights and deserve snapshot/backup and undo where available.

**Do not hand out raw Core SQLite/file descriptors/master encryption key, permission-ledger mutation objects, host root access, arbitrary Python imports, Docker socket or Runner process memory.** "Complete data access" is implemented by complete, audited *typed interfaces*, optionally specialized admin data APIs for migrations. Granting raw master keys or allowing plugins to self-approve other grants destroys the trust boundary and is not the same as granting read/write of all user data. Raw third-party API credentials may be exported **only** via an explicitly labeled, high-risk secret-export permission if unavoidable, never as the default use of a credential.

**Cross-plugin access implementation:** namespace `plugins.data` resources as `target_installation_id + data_type + opaque_resource_id`; Core resolves ownership, approver, selected resource or all scope. Runner gives the requesting guest only an opaque capability handle to an approved operation. Do not mount another plugin's directory into the guest, reveal its database connection or assume caller-provided plugin_id is authentic. Cross-plugin calls may also expose typed public interfaces, versioned separately from storage. Existing `plugin.storage`/ `plugin.database` v1 paths currently restrict to plugin-owned resources: **they require a new, explicit brokered cross-plugin service and tests**, not a reinterpretation of `allowed_plugin_resource=True`.

### Authorization UX and approval

- Plugin manifest declares **requested** capabilities; an installer may refuse or narrow them. A manifest entry is NEVER a grant.
- Explain purpose, exact provider, resource/tenant/account, duration (once/session/until date/until revoked), read/write/send/export and external recipients. Show a distinct high-risk warning when combining `all Core read` + `all external egress`: this can exfiltrate the entire authorized dataset.
- Explicit consent is host authenticated and bound to installation ID, signer/artifact digest, plugin version, principal, scopes and resources. A plugin cannot approve itself, impersonate a human, or write grants by calling the plugin-facing API.
- Host-side per-operation policy may demand step-up confirmation (e.g. destructive bulk writes, credential export, mass email) even if an administrator grants a broad service scope. UI must state such restrictions clearly rather than advertising unconditional capability.
- Updating the plugin must not silently expand scopes or allow code with a different digest to inherit old permissions without a reviewed migration policy. Rollback restores only valid compatible grants.
- Provide immediate pause/revoke, expiration, audit of actor/resource/operation/result, usage dashboard, bounded request data, and deterministic error codes. **Never log tokens, contents of private files or arbitrary plaintext payloads**.

### Critical compositional risk

An authorized plugin with full Core read + public Internet can copy data to an external server; encryption or an API gateway cannot technically prevent *authorized* exfiltration. Likewise, full write can corrupt data. User consent must visibly communicate these consequences. Optional exfiltration-prevention policies and tenant-level restrictions can further narrow grants. Least privilege is a recommendation, not an absolute prohibition of wide access.

## 3. Outbound Internet for general API integrations

Required first-class capabilities include:

- HTTPS/REST APIs: all methods, custom provider headers, pagination, streaming request/response, large-file upload/download, webhooks via authenticated Core ingress.
- Secure persistent **WebSocket/WSS** (including binary frames, ping/pong, reconnect and bounded queues), essential for integrations with long sessions.
- OAuth 2 authorization-code + PKCE, refresh tokens, API keys, service credentials (provider-specific connector broker). Runner gets short-lived session/operation handles, not all Core secrets.
- Optional TCP and UDP for non-HTTP protocols, each independently approved and separately restricted. No raw socket or network access merely because HTTP is approved.
- Remote compute/batch jobs: start, poll, stream logs/artifacts and cancel through a provider adapter; do not assume the Wasm guest must remain resident while an API job runs.
- Schedules and push events: Core Scheduler handles durable timing; Runner manages bounded host-mediated connections. Inbound webhook routes exposed only through authenticated Core gateway with signed/secret verification, no arbitrary plugin port exposure.

Examples are **capability patterns**, not built-in provider privileges:
- WhatsApp-style integration: host-brokered WSS/binary frames, approved changing service endpoints, secure session storage, message/media streams.
- LinkedIn API: OAuth-scoped HTTP, rate limits and data-use terms.
- Modal API: credential-scoped HTTPS job operations, streaming status/results.
- Kaggle API: authenticated HTTPS downloads/uploads and potentially large datasets, disk and bandwidth quotas.

**Network grant shapes** (not final API fields):
1. `selected_endpoints`: explicit scheme, hostname/pattern verified against a trusted registry, port, HTTP method when applicable, protocol (HTTPS/WSS/TCP/UDP), optional path, redirect and rate rules.
2. `any_public_internet`: separately approved high-risk policy for integrations with dynamic endpoints; allows public Internet *only*, subject to rate/bytes/time quotas and no Core/host local network access.
3. `selected_private_destinations`: even higher-risk, separately approved **individual** LAN/loopback targets if genuinely needed; disabled by default, must not grant access to the Core's privileged internal endpoints or metadata service. An organization may disable this capability entirely.

A blanket `network.http.request` grant is **not** unrestricted socket access. Likewise, a single hardcoded domain allowlist is not adequate for all providers and evolving hosts; support scoped public Internet grants when the user consciously accepts the risks.

### Egress broker security

- **No ambient guest network**: do not inherit all WASI sockets or default generic `wasi:http` outgoing handler without our interceptors. Link only capability-aware host imports.
- The Runner's trusted Rust broker resolves DNS and validates **every A/AAAA address**; reject loopback, RFC1918, link-local, metadata-service, container network, IPv6 ULA, Docker host/internal Core networks and other reserved destinations by default. Validate the actual connected peer, not a prior DNS lookup; prevent DNS rebinding/TOCTOU.
- Recheck each HTTP redirect, WebSocket upgrade/reconnect, proxy redirect and reconnect after DNS changes. Restrict schemes, ports, methods and headers; reject URL parser ambiguities and credential-bearing URLs.
- TLS verification remains enabled with hostname validation; optional pinned provider credentials/certs where necessary. Never disclose credential values through verbose logs, redirected URLs, or plugin error messages.
- **Network-layer defense in depth:** even if guest code has no network imports, the Rust host may still have general network capability. Host broker policy plus container network constraints must prevent a compromised broker from reaching Core/admin/metadata endpoints. A selective egress firewall/proxy is desirable but cannot be assumed installable on arbitrary Portainer hosts; design tests accordingly.
- Apply caps: requests/s, connections, concurrent sockets, stream/frame size, transfer bytes, total budget, timeouts and retry/backoff to avoid RAM and service exhaustion. No unbounded buffering of file/media/API responses.
- No silent credentials in stdout, crash dumps, ZIP manifests, WASI environment, or cross-plugin storage. Credential use must be authorized separately from network destination.

**Caution:** Wasmtime/WASI can supply HTTP and socket interfaces with their own defaults and independent policy controls. Embedding the runtime demands a custom mediated implementation; restricting `wasi:sockets` alone does not guarantee that `wasi:http` is restricted. Relevant external references: [Wasmtime WASI context](https://docs.wasmtime.dev/api/wasmtime_wasi/struct.WasiCtxBuilder.html), [Wasmtime HTTP embedder](https://github.com/bytecodealliance/wasmtime/blob/main/docs/WASI-api.md), [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

## 4. Example hypothetical manifest (schema NOT implemented)

```yaml
id: com.example.integration
plugin_api: 2
runtime: wasm-component
permissions_requested:
  - service: core.resources
    operations: [read, update]
    scope: all_authorized
  - service: plugins.data
    operations: [read, write]
    scope: selected
    target_plugins: [com.example.other]
  - service: network.egress
    operations: [http, websocket]
    scope: any_public_internet
  - service: secrets.vault
    operations: [use]
    scope: selected
    credential_aliases: [external-api]
resources:
  guest_linear_memory_mib: 32
  max_instances: 1
  max_outbound_connections: 4
```

This manifest **only requests**; grant scopes, actual target plugin ownership, credentials and egress host restrictions are independently approved and enforced by Core and Runner. A user can decline `all_authorized` or `any_public_internet` and grant narrower rights, if the plugin supports degraded functionality.

## 5. Gaps relative to existing prototype — MUST IMPLEMENT

| Existing draft | Current feature | Required extension |
|---|---|---|
| #135 PermissionBroker | selected/all_authorized Core resources, exact artifact digest, host-only grants and revocations, `network.http` with selected destination IDs | plugin-cross-resource access, real Core adapter ACLs, richer permission schema, broad explicitly approved public egress, credential delegation, per-tenant/installation scoping |
| #138 IPC gateway | Linux SO_PEERCRED-based host ↔ dedicated UID worker, static host handlers | authenticated **two-container Core↔Rust Runner** protocol and trusted per-WASM-instance identity; concurrency and streaming |
| #139 registry | UID/artifact pairs for Linux processes | WASM component/store lifecycle, installation IDs, revocation of active handles, per-tenant ownership |
| #140 Docker controller | test-only external Docker container lifecycle | Not needed for default unified Runner; retain as optional reference |
| #141 runtime probe | DinD/Podman denied by runner kernel, Sysbox host prerequisite | Confirms avoid host changes/nested Docker; does not prove WASM implementation |

**Do not claim these capabilities work today**: the current permission ledger is a core policy prototype. The host adapters, Wasmtime Runtime, network/secret brokers, consent UI and WIT schemas remain work to implement.

## 6. Mandatory acceptance tests

1. Plugin with no grants cannot read Core data, other plugin storage, secrets, or reach network, even via WASI standard imports.
2. Plugin with narrow read grant accesses only one resource, never edit/delete.
3. With explicit broad Core read/write and cross-plugin read/write grants, the plugin CAN read and edit authorized data in Core and another plugin. Demonstrate both positive and negative cases; don't erroneously impose plugin-only limits on approved cross-plugin access.
4. Plugin cannot forge installation ID, artifact digest, user, tenant, target plugin ID or permission approval.
5. Revocation while operation/stream/socket is live invalidates future operations and terminates or rechecks active handles safely.
6. HTTP + WSS success with selected public service; block unauthorized hosts/ports, DNS rebinding, localhost/metadata, disallowed HTTP→private redirect and IPv4/IPv6 tricks. Verify optional `any_public_internet` scope and optional explicit private-host approvals.
7. OAuth/API key use does not expose Core credential store; raw secret export permission requires separate audited explicit approval.
8. Concurrent plugin memory/fuel/queue/storage/connection budgets; no unbounded buffering, idle instance reclaimed, measurement of total RSS per installed plugin.
9. Plugin update cannot silently gain rights; expiration and actor/tenant scoping work; audit has no sensitive payloads.
10. Same single YAML Portainer, no host changes, no host Docker socket or broad Core persistent data mounts. Existing v9 volumes survive migration.

### ADR decision for now

**Accept the unified Rust/Wasmtime Runner as the default; accept fully authorized Core and cross-plugin read/write and authorized external network as required features; reject permissionless direct access.** Do not confuse sandbox restrictions with absence of functionality. Full access is through rich, scoped Core/Runner APIs, not unchecked file/memory/SQLite access. No alternative runtime or per-language interpreter is added solely to implement these capabilities.

No release, merge, or changes to existing Postmaster beta/Portainer volumes are authorized by this RFC.
