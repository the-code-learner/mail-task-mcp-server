# Postmaster MCP v10 OSS — Progressive MCP tools for signed, reviewed WIT extensions

**Opt-in development-only Core adapter stacked on PR #186.** This does not register tools in the deployed MCP server, install a plugin, authorize a user, expose network/credential APIs to WASM or alter Portainer.

## Motivation

Postmaster MCP should support many WordPress-like extensions without flooding the agent's tool list. The earlier ToolCatalog already provides a searchable per-tenant, per-principal tool index with three stable host entrypoints: `postmaster_tool_search`, `postmaster_tool_describe` and `postmaster_tool_invoke`. The earlier WIT work provides signed, versioned plugin imports and exact Core-grant authorization; PRs #185–186 join these to host-reviewed multi-service WASM.

This change connects those development components **without turning each WIT import into a top-level MCP tool**. A trusted host registers one reviewed signed plugin tool, `reviewed_read`, with a short purpose, risk, per-plugin installation identity, exact signer-reviewed WIT schema digest and capability dependencies. Each signed plugin tool stays in Core's progressive catalog; agents first search by intent, then describe one schema, then invoke its exact digest.

The optional Core MCP attachment still exposes **only three stable top-level tools**, independent of how many signed plugins or WIT callbacks are installed.

## Trust boundaries

- `CoreReviewedWitProgressiveTools.bind_signed_by_host` requires trusted Core host action, exact tenant/plugin/installation/generation, a signed active Core WIT catalog snapshot, the **original live per-tenant/publisher WIT review witness**, and the matching signed Runner adapter. A publisher signature or plugin-declared tool metadata cannot bind itself into the catalog.
- The host sets the tool's title, purpose, input schema and risk, not the plugin. The schema accepts only one bounded contact selector; URLs, HTTP headers, API tokens, arbitrary service names and resource lists are **not** permitted input fields.
- Required capabilities are derived from the exact signed WIT import manifest. A provider read adds the separate `network.http.request` dependency, even though no network headers or raw provider values ever enter the agent or Wasmtime guest.
- Search/describe require an **independently injected trusted discovery ACL**. No WIT callback or Core contact read occurs during discovery. Only metadata and schema are returned; neither contact IDs nor provider resource IDs, HTTPS destinations, credentials or actor sessions appear in the tool description.
- Invocation requires **another independently injected host invocation ACL** and an exact schema digest. The adapter rechecks the signed original WIT policy, publisher trust, generation, visible surface, typed input and catalog presence before dispatch. The existing actual WIT Core path enforces every original actor session, selected resource grant and independent external HTTPS grant **at each real WASM callback and on final proposal acceptance**.
- If the original reviewed WIT policy, publisher, installation, service implementation or tool metadata is retired or replaced, cached search/description/invocation tokens cannot revive it. The catalog checks current signed review before **and after** async execution.
- Binding and retirement of tools are explicit trusted host actions with no automatic grants. A WIT manifest's `requested_capabilities` expresses *requirements*, not privileges.

## Example agent flow

The agent calls `postmaster_tool_search(query="contact")` and sees a small list of relevant plugin capabilities. It then calls `postmaster_tool_describe(tool_id)` to read the current single-tool JSON schema, risk and five required grants. To execute, it supplies the selected contact ID and current schema digest to `postmaster_tool_invoke`. The Core computes a numerically bounded reviewed guest result and returns a small JSON summary. If any grant or signer review is revoked, it fails closed; the tool remains invisible to unauthenticated tenants.

This is progressive discovery, **not** a new automatically enabled MCP tool. The actual product will need the Core's real authenticated request identity and confirmation UX before attaching the three entrypoints to the live MCP surface.

## CI

`tests/test_v10_reviewed_wit_progressive_tools.py` tests:
- Only three host MCP entries despite four separate signed WIT imports;
- Authenticated tenant-specific search and describe, without leaking private contact IDs or external provider URL;
- Schema digest, risk, capability dependencies and refusal of unexpected URL/headers/wrong input;
- Independent discovery vs invocation ACL, and denial of a read before the Core's five original selected grants exist;
- Successful Core-domain contact plus typed provider result after explicit grants, no raw provider JSON or secrets in the agent output;
- Cached invocation denial after original signed WIT host review revocation or tool retirement;
- Rejection of plugin-actor attempts to register or retire a host tool, and no auto-grant issuance.

The workflow also reruns the earlier ToolCatalog schema/pagination/auth suite and **real signed four-slot Rust/Wasmtime** acceptance with previous two/three slot/TLS regressions.

## What this does not yet solve

- Real authenticated MCP endpoint wiring, plugin installation UI, permission approval dialog, and persistent policy audit trail are separate work. The prototype's host callbacks must not be derived from model-provided actor strings.
- Tool metadata is small, but a full Core plugin marketplace will require structured per-plugin version/review lifecycle and cross-process catalog synchronization.
- The signed WIT ABI currently exposes bounded numeric reads; typed records and large payloads need an independently reviewed data contract, not unrestricted guest HTTP/JSON.
- Remote POST effects, provider-specific OAuth/KMS, idempotency receipts, distributed quota/billing and backpressure remain separate components.
- ToolCatalog can revoke visibility immediately; externally sent HTTP bytes cannot be undone by revoking permission after dispatch.

No merge, release or Portainer rollout occurs.
