# Postmaster MCP v10 OSS — End-to-end signed WIT and durable cross-Core revocation

**Stacked development-only acceptance PR on top of #189.** No production Core/MCP/WebGUI/mail/Portainer integration and no live third-party HTTPS requests.

## Why this acceptance test exists

PR #188 established an authenticated durable SQLite host-reviewed WIT policy ledger, and PR #189 added a two-stage authenticated administrative approval workflow. PRs #185–187 previously tested a real Ed25519-signed Rust/Wasmtime four-slot WIT guest and a progressive MCP catalog, but their host review decisions were process-local.

A purely Python unit test could not prove that **all these layers work together**. This acceptance suite runs an **actual signed four-slot Component Model** through the real Linux Rust/Wasmtime Worker and original SO_PEERCRED Unix callback transport, while its WIT approval comes from the new HMAC-protected shared SQLite ledger and the live Core session-confirmed two-phase host admin workflow.

## Full security and user approval path

1. A trusted host already registers the four Core service implementations: contact engagement, contact priority, masked-contact status and a typed provider Boolean. The implementation uses the same Core contacts SQLite domain and original WIT schema as the existing four-slot signed guest. The publisher signs exact Component Model bytes and the canonical WIT manifest with an ephemeral Ed25519 key.
2. Before installing, a real Core session-authenticated administrator stages a review request. The review shows four signed scalar imports and the independent fifth `network.http.request` dependency. The administrator confirms the original preview HMAC digest within the one-use TTL. Shared SQLite records the resulting review and HMAC audit event. **This does not activate the plugin or grant a contact or network permission.**
3. The trusted Core installer separately verifies signer, reviewed WIT identity and generation before starting the sandboxed, nonroot Rust Runner. The plugin installation is activated only after the verified signed binary passes the Component Model ABI handshake.
4. Only after independent user-grant approvals for all five selected capabilities can a live guest import the four numeric Core services. The typed synthetic HTTPS provider is consulted **only by Core**, not by WASM. The original Core user session, per-resource actor ACLs, contact revisions, publisher signature, WIT contract, HMAC review row and network grant are rechecked before accepting the numeric proposal.
5. The host attaches only three stable MCP tools (`search`, `describe`, `invoke`) through the opt-in Core progressive catalog; the agent sees a reviewed tool description with a schema digest, **not** four separate WIT tools or any provider credentials/resources.
6. A second **actual forked Core process** explicitly re-attests the same durable review and tombstones its exact original review ID using SQLite BEGIN IMMEDIATE. The first Core's original policy object, still-running Rust guest, WIT catalog pointer and cached MCP schema must all immediately fail on subsequent read attempts. The test verifies no additional provider request.
7. In a separate acceptance scenario, the signed four-slot Rust guest completes all four real IPC callbacks, but a second Core reviewed-policy object retires the original witness **after the last guest callback and before final Core result acceptance**. The Core must discard the numeric result and release all WIT leases and quota permits.
8. After restarting a Core policy object, the persisted review remains unavailable until an authenticated administrator explicitly re-attests it with the original signer, service code build fingerprints and current host handlers. Restarting cannot mint grants, activate a plugin or renew a guest invocation.

## Verifiable tests

`tests/test_v10_signed_wit_durable_e2e.py` runs only on nonroot Linux with the actual compiled signed Rust Runner binary:

- Actual Ed25519-signed four-slot Wasmtime callbacks, exact five Core grants and typed provider read.
- A human-confirmed HMAC-signed admin review before installation, and no implicit activation.
- Progressive MCP search/description/invocation with current schema digest; no contact IDs, provider URL or raw HTTP tokens in tool metadata.
- Actual second forked Core process revocation detected by the first Core's running Rust worker and by cached MCP tool calls without a restart or new TCP request.
- Revocation *during* a signed guest invocation between final WIT import and Core receipt acceptance.
- Explicit restart re-attestation without silently restoring user grants.

The dedicated workflow compiles the original Rust Runner, executes this acceptance path, then reruns previous durable-review, admin approval, signed four-slot, progressive MCP and real TLS security regression suites.

## Remaining production requirements

The 32-byte HMAC key is externally provisioned test-only material; a real Core deployment requires secure host/KMS secret management and independent monotonic anti-rollback state. Publisher trust is still process-local and needs an explicit coordinated revocation protocol across workers. The admin review flow is a host-only API, not an authenticated REST/WebGUI/MCP administration endpoint. The signed WIT ABI still bounds scalar values, not arbitrary business payloads or write effects; all future mutable Core services and provider POSTs need independent authority, schema, rate limits and idempotent effect control.

The current production mail/MCP/WebGUI runtime and Portainer deployment remain unchanged. No merge or release is performed.
