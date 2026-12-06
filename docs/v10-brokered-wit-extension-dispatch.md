# Postmaster MCP v10 — Core-brokered real WIT extension proposal execution

**Stacked draft development only.** Built on PR #155 (native multi-tenant extension registry), #154 (single native tenant MCP ToolCatalog), #153 (scoped Permission Broker), #152/#151 (authenticated Access JWT opt-in and durable Core sessions/ACL/installations), #150 (SQLite grant/effect fence), and #149/#148 (real typed Rust/Wasmtime guest and peer-authenticated Unix IPC). The production v9 MCP, WebGUI, mail, contacts, Portainer Compose YAML and installed releases are untouched.

## First actual extension execution vertical slice

The extension registry previously stored only metadata for events, filters, guards, services, providers and UI slots. This PR adds an **actual typed Component Model function call in the Rust Runner** and Core-side authorization/fencing, using a fixed **development-only** component.

### Rust/WIT/IPC

- `plugin-runner/wit/extension-proposal.wit` defines `evaluate-extension(surface-kind: u32, scalar-input: u32) -> u32`. The real import-free WAT fixture implements a deterministic scalar function. All six registered kinds have host-defined IDs: event=0, filter=1, guard=2, service=3, provider=4, ui_slot=5.
- `RunnerEngine.invoke_extension` loads the verified SHA-256 + installation ID + Runner generation *already installed by the trusted fixture bootstrap*, instantiates an isolated Wasmtime `Store` **per invocation**, with fuel and linear memory/table/instance limits, and uses an **empty Component Model linker** (no WASI, filesystem, HTTP, credentials, Core services or cross-plugin imports).
- The fixed IPC `op: extension` accepts strictly the exact installed identity, one enumerated kind and one `input_value` in 0..7, and authenticates the Unix peer with kernel `SO_PEERCRED`. The caller cannot supply tenant, session, capability or grant fields; extra JSON keys, unknown kinds, invalid scalars and old digest/generation are rejected. The result is a lone **untrusted** u32 scalar and `capabilities: none`.
- `plugin-runner/src/main.rs` adds `--extension-fixture-info` behind the existing `POSTMASTER_V10_DEV_ONLY=1` guard. The smoke Runner always loads the pre-existing minimal fixture as generation 1, the CRM fixture as generation 2, and the extension fixture as generation 3. Previous CRM fixture IDs, digest, generation and protocol remain unchanged.
- The Rust tests include all six real WIT export calls, wrong function type/artifact/generation, invalid kind/input, prohibited arbitrary IPC properties, and a **malicious infinite-loop WAT fixture** interrupted by Wasmtime fuel exhaustion. This does not claim cgroup-level CPU or hard wallclock killing; no arbitrary downloaded WASM is installed.

### Core trusted extension dispatch

`src/postmaster/plugin_wit_extension_dispatch_v10.py` adds `CoreWitExtensionDispatcher.propose`. The host supplies the authenticated `TrustedCaller`, a Core-owned `ActiveContribution` from strict `SurfaceRegistry(multi_tenant=True)`, and a trusted resource ID and sanitized scalar. This interface is not published as a generic plugin/MCP tool.

1. Refuse unrecognized plugin IDs/exports/kinds and invalid numeric input. For this fixture the registered export name is `on_<kind>` and the only installed plugin ID is `com.postmaster.extensions`; only the fixed Rust `evaluate-extension` ABI is callable.
2. Check `SurfaceRegistry.authorize_dispatch`: exact tenant, Core surface view, kind, current installed contribution and a separate actor/consumption policy. Derive **the capability from the trusted Core surface definition**, never guest JSON.
3. Issue a Core `AuthorityTicket` for the *verified host session, current installation generation, user/resource ACL and resource/capability*. Verify Runner generation equals durable installation generation, and authorize an exact `ScopedPermissionBroker` grant for tenant+installation+digest+generation+resource.
4. Only then call actual Rust/WIT over authenticated Unix IPC, via an async worker thread with a bounded wait. Rust receives the host-sanitized kind and tiny scalar, never contact IDs, mail, credentials, session tokens or grant data.
5. Reject guest return values outside the Core-approved 0..127 contract. After `await`, re-check current surface/tenant and actor policy. Under a single local broker SQLite `BEGIN IMMEDIATE`, verify the **original** Core session+actor ACL+installation ticket and the **original exact scoped grant ID**. Revocation of any of these committed before the final fence blocks the proposal.
6. Only return immutable `ExtensionProposal(surface_name, kind, tenant_id, installation_id, scalar_value)`. **No contact modification, event delivery, email send, filter/guard side effects, arbitrary service invocation, dynamic plugin import, or UI markup is executed by this module.**

For the synthetic positive tests, **all six surface kinds deliberately use the same test-only `contacts.edit` capability and `contact_1` ACL**; this is a shared authorization fixture and **not** a production mapping of mail/UI/service capabilities. Each real surface handler will require its own Core capability, resource resolution, domain-specific schema validation, failure policy, transactional or cancellable effect gate and deterministic ordering.

The async timeout fails closed on the returned result but does **not** forcibly terminate a blocked Python worker thread or Linux process. Wallclock/quota enforcement and hard kill need Runner process-level supervision, Tokio task isolation/cgroups and/or a trusted Wasmtime epoch ticker. Fuel exhaustion prevents infinite execution of instrumented guest loops.

### Regression and evidence

- `tests/test_v10_wit_extension_real.py`: real nonroot Linux Rust/Wasmtime IPC smoke, six surface kind calls and numeric outputs, strict tenant/actor/grant/session gates, wrong peer UID, invalid kind/input, stale Runner generation, no-grant before any Runner contact, rejected guest outputs, host-level disable, Core ACL and grant revocation during a synthetic async delay.
- Additional Python tests verify **exact grant ID and Core authority ticket under one broker SQLite reservation**: session logout, actor ACL revoke, install disable, generation upgrade, cross-tenant substituted grant, revoke between preflight and fence, and separate-thread revoke waiting on an active Core reservation.
- Rust unit tests include the genuine Component Model typed function and an infinite-loop component with a restricted `fuel_per_call`, verified as a trapped guest rather than a hung worker.
- Dedicated `.github/workflows/v10-wit-extension-dispatch-ci.yml` builds and executes the Rust Runner, real Linux IPC and Core authorization integration, old CRM/scoped broker/session regressions, and denies production Runner startup. The existing `v10-crm-wit-vertical-ci.yml` also triggers on Rust fixture/IPC changes and must remain green.

## Remaining production gates

1. **This is a fixed, pure scalar WIT proposal, not a fully generic plugin event/filters/services dispatch engine.** Signed manifest import/export registration, canonical ABI negotiation, typed Core services and plugin-to-plugin calls are still to be designed and implemented. An unreviewed publisher must not inject arbitrary WIT host imports.
2. **No production auth integration.** The opt-in Cloudflare Access JWT verifier remains separate from live v9 HTTP/MCP routes. MCP OAuth, actual login identity mapping, per-account authorization and tenant-scoped provider sessions must be attached before third-party execution.
3. **No signed dynamic installer** or persistent trusted artifact store, restart reconciliation, multi-process Runner supervisor, quotas/cgroups, hard deadline kill, automatic cancellation or trusted publisher root.
4. **No general effects yet**. A `before_send` guard must be handled fail-closed in the real mail transaction; an `after_commit` event needs durable outbox delivery, retries and per-tenant idempotency; provider/service calls need per-resource ACL and secure network/file brokers; UI slots need separate CSP sandbox and trusted renderer. This PR does not claim those.
5. **The final proposal authorization fence is local SQLite only.** Session/ACL/grant revocations committed before the final reservation are denied; permission changes committed **after** it may still race remote client delivery. No claim is made for network, WAL, distributed storage, filesystem, streaming, external webhook or other side effects. Core mutations still require the stronger paired-domain fence from #150.
6. Identical external installation IDs are still forbidden across tenant installations by the persistent authority ledger (global installation key), even though the in-memory catalog and surface registry can safely handle duplicate IDs for defense in depth. The actual Rust Runner still uses globally unique IDs.

**Do not merge/release/enable against live Postmaster v9 or Portainer until the remaining production controls are implemented and reviewed.**
