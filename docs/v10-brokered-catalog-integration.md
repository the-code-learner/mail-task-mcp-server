# v10 brokered progressive Tool Catalog — first cross-PR integration

**Draft / no production activation.** The new `plugin_brokered_catalog_v10.py` combines the metadata Tool Catalog from draft PR #144/#146 with the exact-artifact, SQLite-backed Permission Broker v1 from draft PR #135. The broker module and its original tests are *reused unchanged* by Git blob SHA, not reimplemented. This is a staged integration branch; before merge, reconcile the dependency branches and remove duplicate path changes through a deliberate integration/rebase.

## Demonstrated flow (synthetic transport)

1. Core constructs `TrustedCaller` from authenticated MCP request context and `VerifiedArtifact` from the trusted installer; these types **do not authenticate themselves** and MUST NEVER be constructed from client/guest arguments.
2. Core's `tenant_of_installation`, discovery policy and actor invoke policy govern whether a tool is searchable/describable/invokable. Discovery does not imply execution rights.
3. Catalog rejects stale schema digests and invalid JSON arguments; `BrokeredToolHost` then requires at least one named known permission capability (e.g. `contacts.list_full`), binds `PluginIdentity` to the exact installed SHA-256 and constructs a host-resolved `PermissionRequest` for the real SQLite broker.
4. Broker checks the plugin grant and its selected or all-authorized scope; Core separately checks the actor's tenant/account/project/resource ACL. Even `all_authorized` plugin grants never replace per-user ACL.
5. The host writes minimum-data audit events, then gives the trusted transport a synchronous `pre_effect()` gate which rechecks **both** Core actor policy and live plugin grants, plus exact catalog incarnation. Every irreversible operation must invoke the gate at the actual commit point, after awaits.
6. On plugin update/disable, exact catalog generation checks invalidate old invocations. Revoked or expired broker grants invalidate dispatch even if a request has already entered the queue.

Tests use the **actual PermissionBroker/SQLite** and **actual ToolCatalog** with a synthetic trusted transport; grant approval/revoke remains host-only. A synthetic CRM tool is discovered, described, executed and denied across actor ACL, tenant, resource scope and grant, plus queued async revocation, stale artifact, schema digest, malformed args, missing capabilities and failed audit sink.

## Critical boundaries still incomplete

- **No active Rust IPC dispatch:** the Rust/Wasmtime Runner draft PR #145 currently has only engine/sandbox self-tests, not an authenticated Core IPC tool execution server. The transport in this branch is a trusted in-process test fixture, **not guest code**.
- **Not transactional revocation protection yet:** the pre-effect gate must be called inside a trusted transaction boundary. The current broker's read transaction is not held atomically with a Core data mutation, so a revocation racing between the final check and an external side effect remains possible. A production adapter must use host-owned locking/serializable transactional policy or a documented cancellation/fencing protocol.
- **Audit is only a callback:** tests verify that audit failure at preflight denies execution. Production requires durable, reliable outbox-style auditing of all authorization attempts, including those rejected upstream by the catalog, and consistent terminal outcome records. No argument/body/secret data is logged by this bridge.
- **No installed-plugin ownership or persistent tenant store:** these are mandatory host-injected policies in the prototype. Broad or cross-plugin data reads/writes require the richer scoped grants, resource owner resolution and separately authorized interfaces in PRs #142/#143. The broker v1 has an intentionally narrower capability vocabulary and does not implement full WebSocket/OAuth/egress.
- **No production MCP auth binding, WebGUI, hook executor, CRM, filesystem/Portainer deployment, Core SQLite migration or release.** `attach_to_mcp` is never called here. Core event surfaces from PR #146 remain metadata only. Permission Broker grant mutation API must not be exposed on the Runner socket.
- The synthetic trusted transport calls `pre_effect()`; the Python bridge now DENIES successful completion if a transport omits it, but cannot undo an effect maliciously committed before checking. Production transport must enforce this and use transaction fencing before enabling any real side effect.

## Strengthened v10 generic broker outcome fence (2026-12-11)

The signed Core-host catalogue execution bridge now enforces a missing
**mandatory point-of-effect recheck** even if a trusted transport adapter
accidentally returns a valid-looking JSON result without calling
the supplied synchronous pre-effect callback. The per-call verification
witness is set only *after* the actual SQLite permission/ACL decision and
the mandatory audit sink both succeed. It is local to each invocation,
not a shared host flag that concurrent tenants can accidentally reuse.

- Zero pre-effect callback executions => **deny and log dispatch_failed**,
  never a successful completed event.
- A recheck callback that fails on a revoked grant, stale installation,
  denied actor ACL or failed audit => **deny**, including if an awaited
  transport resumes later.
- Cancelled async calls and raised transport errors => **dispatch_failed**
  even when an initial grant existed. No automatic retry is authorized
  because the remote effect may have happened already.
- After the transport returns, the exact installation, grant and owner ACL
  are checked **again** before recording a successful completed event.
- Per-invocation gate witnesses prevent a concurrent tenant's valid
  callback from authorizing another request that never checked permissions.

Eight additional source-backed tests cover synchronous and async dispatch
without a callback, audit failure inside a callback, cancellation,
post-callback grant revocation, owner ACL revocation, transport failure
and concurrent per-call separation. The offline GitHub Actions workflow
requires **exactly 20 passing tests, zero skips**.

**Important limitation:** this is a *fail-closed Core adapter outcome fence*,
not cryptographic proof that a malicious or buggy transport never performed a
side effect before calling the gate. A real Core service still needs its own
atomic transaction fencing (or a provider-specific no-replay handoff record)
and independent kernel isolation. This does not start a Runner, install
a plugin or change the v9 MCP catalog.

## Follow-on real integration

Implement Runner IPC with peer authentication and installation/tenant binding; add brokered Core services with bounded arguments, quotas and transactional revocation fences; wire actual verified MCP session identity; establish secure event outbox and WebGUI surface renderers. Extend one synthetic CRM operation to real inbound email event, contact write, native UI contribution and MCP action, with consistent audit and ACL.

No merge, release or change to v9.8.x or the user's one-YAML deployment is implied.
