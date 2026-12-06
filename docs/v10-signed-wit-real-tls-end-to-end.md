# v10 OSS — One real signed WASM WIT invocation and genuinely verified local TLS

**Development-only stacked draft after PR #181.** No real internet/provider requests, no new guest network capability, no deployed MCP/mail/WebGUI/Portainer modifications.

## Why this test is stronger than mock-only tests

The earlier signed mixed-service integration proves a real Ed25519-signed Component Model and authenticated Rust Runner WIT callbacks, while giving the Core a deterministic fake HTTPS response. Separately, the HTTPS suite proves real TLS certificate/SNI and Linux socket behavior. This acceptance suite tests **both real trust boundaries in a single guest call**.

The test generates one ephemeral signing key (Ed25519) and signs the reviewed two-slot WIT manifest and exact WASM SHA256, then launches the real signed Rust Runner via Core. The Runner has no ambient TCP/network, KMS access, provider token or Core SQLite path. Core imports still use the existing bounded `read-scalar(0)` and `read-scalar(1)` WIT ABI, and grants continue to be checked by the Core.

For slot 1, the Core's real TLS client validates a signed test certificate with a private temporary CA. For this test **only**, after the existing Core DNS validator approves synthetic public IP `8.8.8.8`, the numeric socket dial is redirected to an ephemeral `127.0.0.1` listener. The OS socket, TLS handshake, certificate verification, SNI and HTTP/1.1 bytes are genuine. The production resolver/connection code is unmodified; no localhost/metadata IP is accepted by production SSRF policy.

## Required acceptance cases

- **Full success:** signed Wasmtime guest calls contact slot 0, requests provider slot 1, Core conducts an actual encrypted HTTP GET, validates private test root and expected DNS SAN `api.linkedin.com`, sends the reviewed Host header and receives only `{"ok":true,...}`. The guest sees one integer `1`, not provider secrets, URLs or response JSON. The guest proposes `100 + 8×4 + 1 = 133`.
- **Wrong DNS identity:** a leaf certificate issued by a trusted root but for a different hostname must cause TLS hostname verification failure before any HTTP request bytes. The guest WIT callback traps/denies.
- **Untrusted root:** a certificate for the correct host under an untrusted ephemeral CA must fail chain verification before any HTTP bytes.
- **Redirect attempt:** a genuine HTTP 302 `Location: https://127.0.0.1/private` is refused; no second dial is made.
- **Revocation while remote response is delayed:** after the signed guest has already sent the Core's HTTP GET and before the remote server responds, the host revokes the exact selected `provider.read_scalar` grant. Releasing the response must **not** make the guest's final proposal acceptable. All invocation leases are cleaned up and in-flight quota counters return to zero.

Only the Core receives the raw HTTP response and credential data. The provider schema is a bounded boolean; no arbitrary network URL/body/header is supplied by the WASM guest or MCP client.

## Explicit non-production boundaries

No actual LinkedIn, WhatsApp, CRM or other public API is contacted. The synthetic public address is a test-only marker, not a DNS exception or egress allowlist entry. Neither this integration nor the previous signed WIT bridge makes a generic or dynamically programmable WIT HTTP client. The Runner's fixed Component Model demo still supports only two explicitly approved imports. KMS provisioning, publisher approval UX, dynamic typed WIT ABI evolution, real provider OAuth, regulatory limits, event queues, distributed quotas and operational incident response are separate prerequisites.

No merge, release or Portainer rollout occurs.
