# Postmaster v10 — actual typed WIT guest export through brokered Core (CRM vertical slice)

**Draft development proof only. No production activation, no actual CRM installation, no v9 changes, no Portainer YAML or data migration.**

Stacked upon the authenticated Core↔Rust Runner smoke (PR #148), Core Permission Broker/catalog integration (PR #147), metadata extension surfaces (PR #146) and foundational catalog (PR #144). The actual Wasmtime engine foundation comes from PR #145; real SQLite Permission Broker v1 comes from PR #135.

## What now runs end-to-end

1. **Versioned typed guest API:** `plugin-runner/wit/crm-proposal.wit` declares world `postmaster:crm-proposal@0.1.0`, export `propose-priority: func(engagement-level: u32) -> u32`. The import-free WAT fixture implements the identical Component Model signature; Wasmtime loads the binary only through its existing SHA-256 verified `RunnerEngine.load`.
2. **Real guest execution:** `RunnerEngine.invoke_proposal` creates a fresh bounded Wasmtime `Store` and EMPTY host `Linker`, gets the typed export, calls it, performs `post_return`, and returns a raw untrusted integer. This is a genuine Component Model exported function invocation—not just an instantiation probe.
3. **Authenticated IPC:** the existing v1 Unix-socket `SO_PEERCRED` flow accepts one new fixed `op=propose` with integer engagement level in [0,5], exact installed ID+installation+digest+generation, bounded framing, and a typed response. Arbitrary export names, arbitrary guest code loading, Core database/memory access, host callbacks and side effects are **not exposed**.
4. **Trusted fixture bootstrap:** the explicitly gated `--fixture-info` command prints the digest/generation of the hard-coded *test* WIT component. This is **not a real installer, signature verification, remote artifact attestation or capability grant**. The Runner's default unguarded startup still fails.
5. **Core-owned domain service:** the synthetic `ContactStore` owns contact ID, tenant, engagement, revision, priority and a small SQLite outbox. The guest sees only an engagement integer, never the ID, contact, tenant, credentials or actor. Python Core revalidates the candidate against priority enum {0,1,2,3}, expected revision, tenant and actor/resource ACL and uses a Core-owned parameterized UPDATE + transactional outbox INSERT.
6. **Independent actor & plugin authorization:** real `ToolCatalog` schema and tool digest protect discovery/invocation; `BrokeredToolHost` checks caller tenant, actor ACL, exact plugin digest + allowed contacts-edit grant, then rechecks before domain mutation after the Rust RPC. The permission checker is NOT guest code.
7. **Adversarial end-to-end tests:** allow+commit, missing/broad/selected grant, cross-tenant record, invalid guest return 99, stale revision, replay with no duplicate outbox event, revocation and component retirement after real WASM execution, and stale installed digest. Rust tests also enforce protocol, typed signature, output behavior and invalid opcode/extra field rejection.

## Critical security and completeness boundaries

- **No arbitrary WASM installation or plugin marketplace.** The Runner compiles a hard-coded synthetic WAT fixture *only* for the guarded development smoke; loading an arbitrary plugin, authenticating its publisher, validating a WIT SDK, version upgrade/migration, and dynamic capability injection remain separate milestones.
- **Not a production revocation fence:** pre-effect checks reject revocations visible before commit; a revoke racing after the check but before the Core update is *not* atomically excluded across the separate grant and domain SQLite databases or separate processes. Production requires a cross-service fencing/transaction strategy and durable decision/audit ledger. The local Core transaction and outbox are atomic with each other, not with the external grant ledger.
- **Not a general Core contact API:** this is a synthetic isolated Core-owned SQLite table with seeded test records, not the existing Postmaster Contacts database, API/UI or a CRM implementation. Account/project ACL must be injected from the actual authenticated Postmaster request context before any production integration.
- **Not a general WIT or brokered Host API:** only a fixed typed u32→u32 proposal export, no guest resource CRUD, events, WebGUI slots, provider overrides, external HTTP/WebSockets/OAuth, streaming, plugin-to-plugin calls, persistent plugin secrets, real MCP caller binding or dynamic tool publishing. The registry/extension surface contracts remain unchanged.
- **Security budgets need production hardening:** no coordinated per-plugin cancellation, process cgroups, lifecycle monitoring, responsive epoch ticker, durable outbox worker, sandbox resource telemetry, robust Core crash recovery or multi-user deployment identities. Current IPC smoke is bounded, nonroot and local-only; per-service UID separation must be validated in a real deployment.
- **No user-visible production tool is auto-registered.** All functionality is opt-in synthetic test code. Grant mutations remain Core-only and require fresh user approval in actual integrations.

## Contract acceptance gate

The CI pipeline compiles Wasmtime, runs actual component export tests and end-to-end Python↔Rust over authenticated AF_UNIX; checks the same synthetic contact via ACL, WIT proposal, Core update and transactional outbox. Any invalid candidate, stale revision, denied actor/grant, stale digest or revoked grant must leave contact priority and outbox unchanged.

Future milestones: signed installation → dynamic versioned WIT export manifest, actual WebGUI permission prompts and declarative slots, Core-backed domain service adapters with per-account ACL, transactional revocation fencing, scalable job/event persistence, network egress with strict SSRF controls, and final single-YAML v10 candidate only after migration/recovery tests.
