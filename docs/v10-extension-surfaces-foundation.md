# v10 Core extension surface registry — executable metadata foundation

**Status: draft, no production activation.** This implementation builds on the opt-in Core Tool Catalog in PR #144 and the pervasive extension contract in PR #143. This branch is intentionally stacked on `feat/v10-progressive-mcp-tool-registry-foundation`.

## Included

- Core-owned, explicit versioned declarations for events, pre-commit filters/guards, services, provider slots and native WebGUI slots.
- Exact trusted `VerifiedArtifact` identity shared with the progressive MCP catalog, capability label per surface and separate host-injected publication and visibility policy.
- Atomic per-installation replacement with monotonic revision, deterministic priority ordering, exact-incarnation disable and stale-generation detection.
- Restrictive surface names, phase compatibility, exact declared version, bounded contributions and fail-closed synchronous guards.
- Synthetic multi-plane regression fixtures covering mail lifecycle, outbound guard, Inbox contextual sidebar and CRM service in a single plugin, without running a WASM plugin.

## Not included / required before live use

The registry stores **metadata, not user approval**. The host must verify artifact signatures and construct trusted identities itself; permissions for publishing are not permissions for reading events or writing resources. Core Permission Broker integration must enforce the actual principal, tenant/account/project ACL and separate plugin→Core and caller→plugin policies for every invocation and subscription, including immediate pre-effect revocation. This is intentionally not an event bus, transactional outbox, runtime callback executor, UI renderer, CRM or production MCP adapter.

The `schema_digest` is a host-provided schema fingerprint, not proof of schema validity. The actual event payload and filter proposal must be checked against the Core's typed schema, validated again after hooks, and carry a bounded causal chain/idempotency key before delivery. WebGUI slots must use declarative Core-rendered components or isolated origins; this registry cannot publish HTML or scripts. Async events require a separately developed durable transactional outbox and redaction-aware retry worker. All lifecycle failure handling must remain Core-owned.

There is no v9 import of this module, migration, YAML change, database change, release, or modified installed runtime. Future follow-ups should implement the same synthetic CRM vertical slice across real Core adapters, broker, Runner IPC, MCP and native UI, adding replay, revisions, and revoked permissions.
