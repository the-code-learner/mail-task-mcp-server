# Postmaster MCP v10 — genuine guest-initiated Core WIT import (isolated draft)

**PR #158, stacked on #157 → #156 → #155 → #154 → #153 → #152 → #151 → #150.** This is v10 development-only. No production v9 MCP, WebGUI, mail, contacts, Portainer Compose YAML or installed beta changes. The test Core contact store is synthetic, *not* production Postmaster contacts.

## What changes compared to PR #157

PR #157 proves a trusted Core read can send one sanitized scalar to a pure WASM export. **This branch adds an actual guest-initiated Wasmtime Component Model import:** the WASM guest itself invokes a host function via `postmaster:brokered-contact/contact-read@0.1.0#read-engagement`. The user and plugin still cannot choose an arbitrary database, account, contact, tenant, capability, API import or host function; only the Core selects the trusted context.

### Fixed WIT capability and Rust execution

`plugin-runner/wit/brokered-contact-import.wit` declares exactly one imported interface `contact-read`, with `read-engagement: func() -> u32`; the guest's `evaluate-contact: func() -> u32` export invokes it.

A new **fixed local development WAT component** implements the export by calling that import and applying a deterministic `48 + engagement` scalar transformation. The only approved Core service import has no arguments. `RunnerEngine.invoke_brokered_contact` instantiates the exact verified component identity+SHA+generation in a fresh Wasmtime store with fuel and memory budgets. Unlike the older empty linker, this path registers **one exact named, typed host function** using Wasmtime's Component Model linker; all other WASI/network/file/Core imports are unavailable. A per-invocation boolean prohibits a guest from requesting the Core read twice. Values outside 0–5, invalid guest output or traps fail closed.

The prior minimal, CRM and extension fixtures are unchanged (Runner generations 1–3); the fourth fixed fixture is generation 4, with development-only metadata `--brokered-fixture-info`. An untrusted manifest or third party cannot load arbitrary WASM.

### Genuine bidirectional, authenticated local Core↔Runner IPC

`src/postmaster/plugin_runner_brokered_import_ipc_v10.py` and `plugin-runner/src/ipc.rs` implement a single **bounded two-phase exchange over one Unix socket** with Linux kernel `SO_PEERCRED` checking on both ends and existing restrictive socket directory permissions:

1. Authenticated Core sends `{v,op:brokered_contact,plugin_id,installation_id,artifact_sha256,generation}`. No contact ID, tenant, session, permissions, grant or actor is on the wire.
2. Running WASM invokes the zero-argument host import. Rust sends exactly `{v:1,type:host_import,service:contacts,operation:read_engagement}` to Core *on that same socket*.
3. Core validates exact frame, request order, single callback and trusted original Core authorization context. Only **then** does it open the synthetic tenant CRM SQLite service and read the authorized value under a paired SQLite Core-domain + broker grant `BEGIN IMMEDIATE` fence, checking session, actor resource ACL and the exact installation-scoped permission grant.
4. Core replies only `{v:1,type:host_result,ok:true,value:0..5}`; if authorization fails it sends an opaque denial (`ok:false`) without leaking error text or Core metadata.
5. The Rust host checks exact envelope, numeric bounds, import count and identity, resumes guest, and returns a constrained scalar proposal. Core rechecks the exact tenant surface and **original** grant ID/session/actor/install and contact revision before returning anything to the invoking trusted Core code.

The guest cannot control the Core resource or ask for another import. Authentication is per-local IPC peer, with no guest-accessible network. The Core performs initial actor/session and grant **preflight without reading any contact fields**. Reading happens exclusively as the result of the guest's WIT import.

### Required user approval and isolation

- Exact tenant+installation+plugin ID+artifact digest+Runner generation, verified Core login session, per-resource actor ACL, `contacts.list_full` grant with **`scope=selected` + `visibility=full`**. Granting `contacts.edit`, broad all-resources or zero visibility is insufficient.
- The Core-defined `contacts.service.lookup` **service** surface must be active in the caller's tenant and have that exact capability. The hook/provider/UI slot cannot impersonate the contact reader.
- Broker-backed read is fenced both at import time and after guest execution. Revoking the grant then re-approving does not revive the original in-flight response; revoked sessions, denied actor ACLs, disabled/replaced plugin generation and stale Core record revisions all fail closed.
- The only disclosed guest data is the approved numeric `engagement_level` in 0..5; contact name, email, body, credentials, tenant IDs, resource IDs, grant IDs and SQL handle remain Core-private.
- No Core write or outbox event results from this fixture. A successful guest callback is **not** permission to make future Core changes or call external APIs.

### Tests

`tests/test_v10_guest_wit_core_import.py` exercises: true guest import timing (no prefetch), one import only, no-grant/mismatched read capability/broad-or-zero visibility, forged plugin/tenant/surface, wrong contact, denied actor, denied/stale session and exact grant, revoke+regrant before/during import, in-flight Core record revision change, stale generation/disable, bad guest scalar and unchanged Core outbox. The real-Rust suite uses compiled Wasmtime WIT, a nonroot Linux SO_PEERCRED-signed IPC connection, exact two-phase host request, real Core SQLite data read and zero mutations. Rust tests verify the named linker import is compulsory, empty-linker paths deny it, stale digest/generation and denied/out-of-range callback trap.

Dedicated GitHub Actions `.github/workflows/v10-guest-wit-core-import-ci.yml` runs the real component, Linux IPC, new Core authorization and existing WIT CRM/extension/regression suites. Existing Rust workflows also trigger on changes under `plugin-runner/**`.

## Still explicitly not production ready

- **Only one fixed, pure, typed Core-read import is available.** There is no generic third-party service import registry, arbitrary Core API, dynamic CRM provider, WhatsApp/LinkedIn network bridge, service composition or plugin-to-plugin calls. Those need independent approved interfaces and strict per-operation resource mediation.
- The Core contact read uses a **synthetic v10 SQLite fixture**. Connecting real Postmaster account data needs production Core ACL, audited field disclosure, account isolation and a real middleware identity bridge.
- These are local Linux in-process synchronous Wasmtime callbacks; Python `asyncio.wait_for` rejects late results but cannot forcibly kill a blocked worker. Rust I/O timeouts and Wasmtime fuel help, but process/cgroup hard deadlines, cancellation, DOS and tenant quotas remain to implement.
- The Core currently receives just one fixed request on a single authenticated socket. There is no durable correlation ID/multiplexing, streaming API, distributed capability lease, network/WAL/remote effect atomicity or production credential broker. Revocation after *data has already been disclosed to WASM* cannot erase the guest's copy; the after-guest fence protects only the host's eventual proposal.
- The plugin installer remains hard-coded WAT test fixtures, not a signed publisher trust store or dynamic WASM package manager. Persisted startup/recovery and multi-process attestation remain future work.
- No deployed WebGUI permission prompt, MCP OAuth, actual Cloudflare Access JWT route integration, live v9 extension dispatch or third-party UI plugin loader.

**Keep the PR draft, do not merge/deploy or alter Portainer's single-YAML deployment until the above gates and security review are complete.**
