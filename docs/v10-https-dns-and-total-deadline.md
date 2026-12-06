# Postmaster MCP v10 OSS — Isolated DNS resolver and monotonic HTTP network-phase deadline

**Development-only stacked draft after PR #178.** Not wired into deployed Core/mail/MCP/WebGUI or Portainer. No real provider tokens, no third-party internet requests in CI.

## Why this exists

The original pinned-IP HTTPS client uses a socket timeout. That timeout does **not** bound glibc `getaddrinfo`, and a malicious HTTPS peer can send response headers/body very slowly, keeping each individual socket read within its idle timeout while consuming an unbounded total request duration. The existing per-plugin quota limits in-flight slots, but an indefinitely hung request can still exhaust those slots.

A new **host-only opt-in** `CorePinnedHttpsTransport(total_deadline_seconds=...)` adds a fixed total monotonic budget for the *network phase* (DNS through HTTP response body) of a single Core-authenticated, one-use outbound effect. Default-off preserves existing development behavior, while a future real host integration must explicitly require and enforce the strict mode.

## DNS isolation

On Linux, `resolve_records_in_subprocess(hostname, budget)` executes a **fixed** bundled Python standard-library resolver program in a throwaway subprocess using `sys.executable -I -S -c`. Guest code, plugin metadata or MCP clients cannot choose the executable, script or timeout.

- `stdin=DEVNULL`, `stderr=DEVNULL`, closed inherited file descriptors, fixed minimal environment (no Core key/token/proxy variables), trusted root cwd, isolated Python startup, no shell, and a new process session.
- The child performs exactly one OS `getaddrinfo(hostname,443,SOCK_STREAM,IPPROTO_TCP)`, serializing at most 16 DNS answers to at most 8192 bytes of JSON. It exits without including credentials, cookies or HTTP details.
- The parent calls `communicate(timeout=remaining_monotonic_budget)`. A timeout calls `kill()`, reaps the process, and refuses the request. This prevents accumulating permanently blocked resolver *threads* inside the long-lived Core.
- Every returned record still passes the **same existing full-set SSRF checks** as ordinary Core resolution. Any private/reserved/metadata/loopback/multicast/mapped/tunneled A/AAAA result means **no connection**. An approved public IP is pinned for the TCP connection; TLS SNI and certificate checking still use the host-approved DNS name.

This process is trusted host code running as the existing unprivileged Core UID, not a fully isolated sandbox or network namespace. The resolver may access normal OS NSS configuration; a dedicated worker identity/filesystem policy would further reduce that trust boundary. No DNS caching or automatic retry is added.

## Total socket deadline

`CoreMonotonicHttpDeadline` starts a single absolute `time.monotonic()` deadline at the beginning of the approved network phase. It starts one daemon `threading.Timer` watchdog with a bounded lifetime tied to the request (not a recurring background task). The Core:

1. Validates the actor/session/installed generation and selected network grant, obtains any exact scoped secret and reserves its Core quota permit as before.
2. Starts the deadline scope, performs DNS in the bounded subprocess and checks that it has time left.
3. Creates the numeric-IP TLS connection with a timeout clamped to the remaining budget, checks certificate/SNI and current grants/secret revision, and arms the watchdog with the actual established socket.
4. Clamps subsequent socket timeouts to the remaining budget; checks time immediately before HTTP send, after response headers and after the bounded body. When the total deadline expires while reading a stalled/trickled response, the watchdog calls `shutdown(SHUT_RDWR)` on the active TLS socket, waking the blocked read.
5. The existing `finally` closes the connection and releases the exact in-flight quota permit. The consumed Core lease stays consumed and no automatic retry is performed, particularly not for POST operations.

A `CoreHttpDeadlineExceeded` is exposed only as a **generic Core timeout category**. No user/provider token or remote body is included. This does not imply the remote effect was not transmitted: a failure after `endheaders` may already have caused a provider-side action.

## Tests

`tests/test_v10_core_https_deadlines.py` runs an actual OS resolver subprocess for **localhost only**; its addresses must be rejected by the normal public-IP gate. A test replaces the resolver child source **inside the test only** with a sleep and proves it is terminated and reaped promptly when its timeout fires. The suite also rejects untrusted hostnames and malformed child output, asserts that an overspent DNS budget cannot initiate TLS, validates mixed public/private DNS refusal, and verifies a genuinely established TLS/HTTP connection to a loopback fixture is interrupted when the server holds back the HTTP response. Existing TLS trust/SNI, Bearer revocation, AES-GCM master-key rotation and per-generation quota suites are rerun in CI.

## Known limitations and non-production blockers

- The deadline covers the approved **network phase**, not arbitrary time spent before it in SQLite authorization/credential setup or host scheduling. Core SQLite uses separate bounded connection busy timeouts; a full end-to-end hard realtime budget would need additional process-level supervision.
- A Python watchdog is **best effort** under process suspend/OS scheduling starvation. Its socket shutdown can interrupt network reads but cannot guarantee microsecond precision, interrupt a permanently blocked C extension unrelated to the tracked socket, or revoke remote HTTP bytes already sent.
- `getaddrinfo` is isolated in a subprocess, but the Core still trusts OS NSS and its own DNS infrastructure. IP pinning prevents a second resolver lookup at TCP connect, not compromise of the approved public remote service.
- Returning a JSON body does not imply it is safe for a plugin/LLM to parse or display directly. All data remains untrusted Core-only unless a separately approved typed WIT service sanitizes and publishes it.
- A provider-specific idempotency/retry contract, audited remote effect receipts, external KMS/key rollouts, OS-level egress allowlists, and host identity verification are still required before production.
- On non-Linux hosts strict isolated DNS mode fails closed. Earlier dev mode can still run without the deadline option; production design must not silently fall back.
- Future integration with a dedicated Core broker service must set a bounded quota, host-approved destination and total network deadline together. WASM guests must never be able to opt out or extend those budgets.

This is an isolated OSS v10 Core security slice, not a shipped network capability.
