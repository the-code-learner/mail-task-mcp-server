# Postmaster v10 — unified Rust/Wasmtime Runner: executable foundation

**Status: development prototype only, not a network service, not a Portainer deployment, not permission-complete.**
Architecture documented in [PR #142](https://github.com/the-code-learner/mail-task-mcp-server/pull/142), [PR #143](https://github.com/the-code-learner/mail-task-mcp-server/pull/143). This PR is independent of the [Python Core metadata tool registry PR #144](https://github.com/the-code-learner/mail-task-mcp-server/pull/144).

## Why a Rust foundation now

One `wasmtime::Engine` shared across installed compiled Components: no extra interpreter, a separate `Store` and `StoreLimits` for each invocation, no Linux nested namespaces or Docker socket. This proves the basic sandbox starting point on an ordinary GitHub-hosted Docker runner without host modifications.

Wasmtime is pinned to **48.0.11** (security maintenance release on 2026-12-04). Cargo explicitly disables the default, unused Wasmtime features. A minimal Tokio runtime is linked for the eventual IPC and event loop. There is no plugin-side HTTP client, arbitrary shell, network or WASI import in this prototype.

### Features actually implemented

- Validate plugin and installation identifiers; reject duplicate plugin registrations under different installations.
- Accept `VerifiedWasm` supplied by **trusted installer code**; enforce an exact SHA-256 digest of Component Model bytes, maximum artifact size, and compile via `Component::from_binary`.
- Atomically replace one compiled component; old bytes remain installed after an invalid update. Exact digest required when unloading to avoid stale update/disable races.
- One shared Wasmtime engine; compiled component stored in an `Arc<Component>`, with an independent Store for each simulated invocation. Metadata registration does not instantiate guest code.
- Bounded `StoreLimitsBuilder` memory/table/instance quotas, fuel per execution, epoch interruption setup. These bounds are not equivalent to a full-process or kernel cgroup budget.
- Guest Linker is deliberately **empty**. No ambient filesystem, HTTP, WebSockets, network, credentials, clocks, WASI imports, Core databases or plugin-to-plugin calls; components requiring those imports will fail until permission-gated WIT adapters exist.
- `--self-test` local binary path only; any other command fails closed instead of creating a fake production-ready daemon.
- GitHub Actions compiles against pinned Wasmtime and runs real Component Model tests (two independent component installations, repeated distinct Store instantiations), integrity/rollback/identity/limits checks.

### What this does NOT mean

**Important: this is not yet a working v10 Plugin Runner.** Only very simple import-free components can instantiate. There are NO Core↔Runner network auth/IPC, dynamic plugin tool exports, WIT host calls, Core grants, storage, network egress, async sockets, remote API support, lifecycle manager, scheduler, signed ZIP installations, WebGUI or deployment YAML.

A component digest is an integrity check, not publisher authentication. `StoreLimitsBuilder::memory_size` is per memory rather than aggregate host RSS, and `fuel` only measures WASM execution, not a blocking Rust host function. Epoch interruption must be ticked reliably in production. The main entrypoint remains **intentionally unusable as a production service**.

### Next stages

1. Shared versioned WIT API for tool exports/events/typed Core capabilities and bound `PluginIdentity`; refuse ambient WASI HTTP/sockets/filesystem and provide only authorized host shims.
2. Mutually authenticated Core↔Runner RPC with per-guest installation/digest attestation, broker-check before effect, revocation of active jobs/streams.
3. Concrete CRM fixture: register one WASM tool, process a Core event, propose an authorized field modification, show native WebGUI extension metadata through the Core.
4. Persist private state/compiled cache, apply per-plugin RAM/CPU/socket/storage/queue quotas and incremental/idle benchmarks on 10/100/500 plugin metadata declarations.
5. Compose single YAML + migration tests while maintaining production v9 untouched until a reviewed release.

No merge, release, actual Portainer YAML/host change, secrets, mail, or production data access.
