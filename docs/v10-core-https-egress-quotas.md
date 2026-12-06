# Postmaster MCP v10 OSS — Core HTTPS request quotas and in-flight limits

**Development-only stacked draft after PR #173.** No production mail/MCP/WebGUI/Portainer integration and no scheduled background job.

## Problem

A plugin with an explicitly approved destination, active actor session and valid `network.http.request` grant must not be able to launch unlimited remote API operations. Even non-malicious retries after a DNS error or HTTP 503 can exhaust remote quotas or create duplicate POST side effects.

`CoreEgressQuotaGate` adds a **separate Core-owned resource admission plane** before DNS and TCP, on top of the existing Core actor ACL/grant, signed installation/generation, pinned TLS and optional Bearer secret policies. It does NOT grant network permission, infer credentials or choose endpoints. The gate has no HTTP implementation or network code.

## Bound scope

Each independent quota window is keyed to the exact:

`tenant_id + plugin_id + installation_id + signed artifact SHA256 + generation + Core-approved destination_id`.

Host policy `CoreEgressQuotaPolicy(max_attempts=20,window_seconds=60,max_inflight=2)` is immutable and bounded: 1–600 attempts, 1–3600 seconds, and 1–16 concurrent requests. The gate keeps up to 1024 exact scopes, rejects additional scope creation once the budget is exhausted and evicts unused, expired windows. All state and monotonic timestamps are host memory only; there are no plugin-writeable counters or background cleanup threads.

## One-shot integration

The existing trusted HTTPS transport first consumes its **one-use** authorized egress lease and checks any required Core Bearer token before reserving a quota permit. With `quota_gate=CoreEgressQuotaGate(...)` provided by the trusted host:

1. Acquire one permit under the gate's lock **before DNS**. Concurrency and request-window limits are checked atomically.
2. Resolve and vet every DNS address, connect using pinned public IP and certificate-verified TLS, recheck actor ACL/session and exact signed grant, then send only the reviewed request and optional exact-versioned Bearer header.
3. In a `finally` block, release the permit for any result or failure, including DNS, certificate, revoked permission, early HTTP status rejection or malformed response. Each attempt remains recorded until the configured monotonic window expires.
4. The host can retire exact generation permits using `retire_generation_by_host`, without affecting another tenant, plugin, SHA or generation. This does **not** forcibly cancel already-sent remote effects. The Core authority ledger must independently revoke the installation/grants at the actual effect boundary.

The gate is opt-in in the current development-only transport constructor, preserving previous tests. A future deployed Core policy must make quotas mandatory for third-party integrations, backed by durable/distributed limits if multiple workers can run concurrently.

## Regression tests

`tests/test_v10_core_egress_quota.py` covers exact request rate cutoff with no DNS on refusal, concurrency cap, release-on-error, failed DNS still counting, distinct tenant/installation/generation keys, monotonic window expiration, exact generation retirement and unprivileged policy validation. The dedicated workflow also reruns all HTTPS pinned-DNS and credential security tests. **All these tests use synthetic peers** and never contact provider APIs.

## Production blockers

- The limiter is only per Core process. Multiple Core replicas must coordinate quotas atomically in a central store.
- No provider idempotency key protocol exists; POST retries must remain disabled and future provider-specific idempotency must be reviewed separately.
- A monotonic window is not a general calendar billing quota; remote provider-specific limits may be stricter, dynamic and shared across installations/tenants.
- No audit of live remote side effects, cancellation of an already-transmitted request, OAuth rate tokens, retry-after scheduling or durable queue has been implemented.
- Core host must enforce a maximum overall request deadline, DNS timeout and credential lifecycle before any production integration.

No credentials, arbitrary URLs or raw HTTP clients are exposed to the WASM guest.
