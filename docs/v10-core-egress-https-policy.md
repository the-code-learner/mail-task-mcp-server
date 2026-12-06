# Postmaster MCP v10 OSS — Core HTTPS destination policy and no-network egress planner

**Development-only stacked draft after filesystem isolation PR #170.** No production network requests, no platform/SaaS code, no MCP tool, no Portainer YAML changes.

## Intent

The signed WASM Runner has no direct network access (no WASI socket imports, Linux seccomp deny policy and optional private network namespace). Plugins must eventually be able to access approved third-party APIs (WhatsApp, LinkedIn, CRM providers and other extensions), **through the trusted Core**, not by inheriting the Core's network namespace or application credentials.

The new `CoreEgressPolicyPlanner` is the authorization and destination-selection foundation, not an HTTP client. It makes **zero DNS lookups, socket connections or HTTP requests**.

## Trusted Core configuration

A host administrator registers exact tenant-scoped `CoreHttpsDestination` descriptions, e.g.:

```python
CoreHttpsDestination(
    resource_id="linkedin_api",
    origin="https://api.linkedin.com",
    path="/v2/me",
    method="GET",
)
```

All endpoints are **reviewed host policy**, not plugin-supplied URLs. An endpoint has a canonical lowercase ASCII DNS origin, HTTPS on standard port 443, a single static path, fixed GET/POST method and a bounded JSON payload. Raw IP literals, credentials-in-URL, non-HTTPS, localhost/private DNS suffixes, ambiguous Unicode/punycode hostnames, encoded traversal, query strings, fragments, redirects encoded into the URL and alternative ports are rejected at registration.

**This validation is necessary but not sufficient for safe live HTTP.** A hostname can resolve to private/reserved IP addresses or change resolution between lookup and connection. Before any real transport is added, the Core must resolve and pin all permitted public A/AAAA addresses, reject private/link-local/metadata addresses, verify TLS hostname against the reviewed origin, avoid transparent proxies and automatic redirects, and revalidate the destination at every hop. This module deliberately does not pretend that textual hostname checks solve SSRF.

## Per-call authorization (Core only)

The future trusted adapter obtains a Core-authenticated `TrustedCaller`, verified installed artifact and generation, and host-issued session ID; none comes directly from a plugin argument. It opens a one-use egress plan only when all of the following hold:

- Exact `tenant_id + resource_id` destination registered in the Core, never shared across tenants by naming coincidence.
- Active Core actor session, resource-level ACL for `network.http.request`, active installation and exact signed generation.
- Separately approved *selected* `network.http.request` scoped plugin grant naming **that one destination**. `visibility="none"` is required; any other visibility or broad/unscoped grant fails.
- Payload is a bounded canonical JSON object only for a host-defined POST endpoint. The guest cannot supply a raw URL, request method, headers, bearer token, redirect policy, DNS result or transport object.
- A fresh Core-only lease (128-bit random identifier) is created after rechecking the authority/grant under the SQLite broker's `BEGIN IMMEDIATE` fence. Finalizing that lease consumes it exactly once and repeats the same grant/actor/session/installation checks, so ordinary revocation prevents stale planning.

The Core can explicitly abort a pending lease with `abort_by_host`. Retiring an endpoint purges all its pending leases for that tenant/resource; when a worker is disabled or replaced, the supervisor may cancel **only that exact installation generation** through `retire_installation_by_host`. These cleanup functions never grant privileges or transmit data.

The output `CoreEgressPlan` only describes an already-approved *candidate* method, static URL and bounded body. It is not a network request or an irrevocable right to transmit; no Core socket or secret is exposed. Plan issuance does not create permissions or renew sessions/grants. Revocation between plan finalization and a future remote effect is **not** prevented by a local SQLite transaction; the eventual transport must do another near-I/O authorization and use independently issued, destination-scoped credentials.

## Tests

`tests/test_v10_core_egress_policy.py` exercises malformed URLs and hidden IP/internal hosts, path traversal and query injection, unsupported methods/oversized bodies, positive selected destination only, missing actor ACL, cross-tenant and stale generation, revoked grant/actor/installation, endpoint retirement, single-use lease under 20 concurrent attempts, no implicit network operations, and strict Core-only administrator registration.

The dedicated `v10-core-egress-policy-ci.yml` workflow executes those tests plus the existing scoped grants and Core authority fence regressions. It also checks that the new module is not imported by the deployed server/runtime.

## Explicit non-production blockers

No live request execution, DNS/IP selection, TLS transport, credential vault, retry/backoff, rate limits, provider OAuth/API keys, response scrubbing, webhook/async jobs, audit of real external effects or remote-effect atomicity yet. There is no guest WIT import for this service in the fixed two-slot development ABI. All these capabilities require a separately reviewed Core-owned transport and per-plugin permissions; the plugin may integrate with these resources only after explicit user approval.

A closed-source multitenant SaaS is out of scope and must never be added to this OSS repository.
