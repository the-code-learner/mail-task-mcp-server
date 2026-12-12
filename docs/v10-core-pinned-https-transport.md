# Postmaster MCP v10 OSS — Core HTTPS transport, verified DNS/IP and TLS pinning

**Stacked development draft after PR #171.** No production network/MCP/mail/WebGUI wiring, no automatic plugin exposure and no provider API credentials in this slice.

## Execution boundary

A plugin is not given a socket or HTTP client and never supplies a URL, hostname, request method, redirects, authorization headers, DNS result, or TLS trust store. Only the trusted Core may call `CorePinnedHttpsTransport.execute_by_host(planner=...,lease=...)`, using a preexisting **one-use host-issued egress lease** from `CoreEgressPolicyPlanner`. The latter requires a valid user session, exact resource ACL, tenant scope, signed installation/generation, and a separately approved selected `network.http.request` grant. Redeeming a lease consumes it even on failure. No remote HTTP permission is synthesized by a plugin.

## Request path

1. Consume the opaque Core lease under lock and validate current host-controlled endpoint, actor session, installation, generation and selected grant in the Broker SQLite transaction.
2. Resolve the Core-selected ASCII DNS origin using `getaddrinfo(AF_UNSPEC,SOCK_STREAM,IPPROTO_TCP)`. **Every returned A/AAAA address** must pass public-unicast checks: deny all private, loopback, link-local, metadata/reserved, multicast, scoped and embedded IPv4 tunnel addresses. Reject empty, excessively large or malformed DNS answers and mixed public/private records. A hostname can legitimately change over time, but this request pins only one vetted address.
3. Revalidate exact tenant endpoint and authority/grants after DNS, **before connect**.
4. Open TCP **directly to the selected numeric IP** with no HTTP proxy, redirects, alternate hostname, DNS fallback or automatic retry. Use a standard system CA trust store with certificate verification, hostname checks, TLS 1.2+ and no TLS compression, and use the exact approved hostname for TLS **SNI** and HTTP `Host`. The HTTPS connection implementation is explicitly overridden so it cannot silently perform another hostname lookup.
5. After TLS completes, revalidate Core actor/session/installation/grant a third time **before sending the HTTP request**. Construct method, fixed path and the few allowed headers strictly within Core. Only preapproved GET or POST to the exact registered path is allowed. POST contains a bounded canonical JSON body, no arbitrary headers, no inherited API tokens.
6. Reject all non-2xx statuses, including redirects (no `Location` following), duplicate/oversized headers, compressed or non-JSON responses, and bodies exceeding host policy. Parse bounded UTF-8 JSON with duplicate-key and non-finite-number rejection. Return a bounded `CoreHttpsResponse` **only to trusted Core code**; response data is *untrusted* and never automatically sent to a plugin/LLM.

There is one request per approved lease and **no automatic retries**, especially for POST. A transient TLS/DNS error leaves the lease consumed.

## Threats prevented and tests

`tests/test_v10_core_pinned_https.py` uses only fake DNS, TCP/TLS and HTTP peers; it makes no actual network calls. It checks private and metadata endpoint rebinding, mixed public/private and malformed A/AAAA records, no post-DNS resolution, no fallback on failure, exact IP pinning and SNI, failed/missing grants, replayed leases, revocation after DNS/before TLS, revocation after TLS/before the first HTTP byte, response redirects, oversized, malformed or compressed body, duplicate headers, unsupported statuses and nonfinite/duplicate-key JSON. These are deterministic **policy and control-flow tests**, not real internet TLS integration tests. They are enforced by `v10-core-https-transport-ci.yml`.

## Important limitations (do not claim production ready)

- This is a new opt-in Core transport class, but it does not yet include a credential vault, OAuth/token lifecycle, per-destination quota/rate policy, private-network firewall enforcement, a dedicated egress worker user, HTTP-level anti-request-smuggling fuzzing, or production auditing. A later slice must prove actual TLS socket dialing under a controlled endpoint, independent of fake transports.
- DNS resolution via the OS resolver is synchronous; its **overall** duration is not bounded by the current TCP/TLS socket timeout. The response has a size limit and socket idle timeout, but the code does not yet implement a strict monotonic total request deadline. These are production blockers.
- A SQLite revocation is rechecked before network setup and **immediately before send**, but no remote HTTP side effect can be atomically committed with the local Broker SQLite transaction. Revocations occurring after the last check and during transmission must be handled through a real host policy with idempotent operations, cancellation and remote audit receipts.
- Allowing a public IP on port 443 does not certify the remote service as harmless, and externally controlled IP ranges can change. Destination allowlist and certificate/hostname checks reduce SSRF risk; independent audited policy must decide which APIs and response fields are safe to expose.
- Future provider credential retrieval must be **host-only** and tied to the exact tenant, destination and operation. Never place service credentials, API tokens, cookies or HTTP headers in WIT arguments or guest environment variables.
- No open-source repo code concerning proprietary product plans, and no existing deployed YAML or production Core entrypoint has been altered.

This module supplies a reviewable security baseline for later explicitly approved WhatsApp, LinkedIn and CRM HTTP broker integrations, not those provider integrations themselves.
