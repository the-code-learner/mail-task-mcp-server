# Postmaster MCP v10 OSS — Host-owned outbound Bearer credentials, exact signed generation binding

**Development-only stacked draft after PR #172.** Nothing in this RFC is wired to live MCP/mail/WebGUI, production scheduling, Portainer Compose or provider APIs.

## Why credentials remain exclusively in the Core

A signed WASM plugin can ask the Core to use an explicitly approved service, but **cannot read network credentials**, resolve arbitrary URLs, choose request headers, or receive a token through WIT. WhatsApp, LinkedIn, CRM and similar APIs will eventually need a per-integration credential plane. This slice adds an opt-in **in-memory Core Bearer vault** with no durable token persistence, not a production OAuth/token vault.

Host registration binds a Bearer value to:

- Exact `tenant_id` and signed `plugin_id + installation_id + artifact SHA256 + generation`.
- One preapproved Core HTTPS `destination_id`. Credentials are **not shared across plugins or new generations**.
- A bounded expiry time no more than 90 days ahead. Token syntax rejects whitespace, CR/LF, Unicode and arbitrary HTTP header injection.

Only a trusted administrator explicitly approving a host operation may bind or rotate a token. Existing bindings cannot be implicitly replaced: rotation requires the **original credential revision** (compare-and-swap), and revocation also requires that revision. Revoked, rotated, expired and retired-generation token buffers are overwritten with zeros *inside this Python process* where possible. Python immutable strings, interpreter internals and process memory dumps are **not** reliably zeroizable; no false claim of production-grade secure secret storage is made.

A bounded metadata-only audit records bound/rotated/used/revoked/expired/retired events, tenant, installation, destination, generation, timestamp and credential revision. It never contains token text, an Authorization header or a request body.

## Integration with approved Core HTTPS

`CoreHttpsDestination(auth_mode="bearer")` is a host-approved static endpoint policy. Only these endpoints can receive a Core Bearer token; `auth_mode="none"` endpoints are explicitly denied any injected credential. The default remains `none` for current prototype compatibility.

```python
transport.execute_by_host(
    planner=approved_core_egress_planner,
    lease=core_issued_single_use_lease,
    credential_vault=host_owned_bearer_vault,
)
```

The transport performs these checks in order:

1. Redeem one short-lived Core-approved **single-use** plan and verify tenant, actor session, resource ACL, exact signed installation generation and selected network grant.
2. **Before DNS:** assert that an unexpired credential exists for the exact tenant/plugin/installation/SHA/generation/destination, and pin its credential revision.
3. Validate DNS public A/AAAA addresses and reject all unsafe results; **after DNS/before TCP:** recheck the same Core grants and exact credential revision.
4. Connect to the previously verified numeric IP with TLS SNI and hostname certificate verification for the reviewed origin; **after TLS/before send:** repeat Core permission checks.
5. Under the vault's host-only lock, check the exact credential revision again, and inject **one** `Authorization: Bearer ...` header immediately before the single outbound send. Rotation or revocation occurring before this step causes a closed failure. The vault serializes a concurrently requested rotation with the actual header send; this does not solve revocation races with remote HTTP side effects.
6. Apply existing no-redirect, no-retry, fixed-header, bounded-response and strict JSON rules. The guest only ever sees independently approved, typed Core service outputs, not the credential or raw HTTP response.

No credentials are included in exception messages, module representations, grant snapshots, metadata audits or returned `CoreHttpsResponse` fields. The transport does **not** automatically add a token from environment variables, CLI arguments, user messages, plugin manifests or MCP tool arguments.

## Tests and honest limits

`tests/test_v10_core_egress_credentials.py` checks missing credentials before DNS, injection only on bearer-approved endpoints, exact tenant/generation and artifact binding, expiry/wipe, stale revision, rotation and revoke between DNS/TLS/send, per-generation retirement, no credential in audit/repr, bad expiration, header injection, unapproved actor, and existing broker-grant revocation. A dedicated GitHub CI job runs these, pinned-HTTPS SSRF tests and existing Core permissions/authority regressions. All tests are **synthetic HTTP**; no provider token is used.

Production credential handling still needs: encryption at rest via external secrets manager/KMS, host authentication rather than an asserted actor string, OAuth2 refresh/revocation lifecycle, dedicated identities and secret rotation policies per provider, network/TLS integration tests, idempotency receipts, per-destination request quotas/rate limits, safe logging and operational incident response. **Never send arbitrary HTTP body bytes or provider response JSON to an LLM/guest by default.**

No closed-source platform features are included in this repository.
