# WhatsApp v10 plugin extraction: media HTTPS SSRF source guard

**Status:** source-only security hardening of historical v9.9 RC #48,
for later extraction to a standalone Postmaster v10 WhatsApp plugin.
This draft is NOT a merge into Core, a production-ready WhatsApp plugin,
a proven Meta protocol acceptance, or authorization to pair/send messages.

## Network policy enforced by original media.py

1. Both descriptor.url and direct_path are parsed and bounded before
   making a download request. Only absolute HTTPS URLs to DNS hostnames
   in explicit reviewed Meta media CDN zones (*.whatsapp.net and
   *.fbcdn.net) are accepted. Embedded credentials, explicit ports,
   IPv4/IPv6 literals, control characters, backslashes, fragments,
   malformed domain labels and untrusted authority forms are rejected.
   Direct paths must begin with one slash and must not be network URLs.
2. Negotiated media-connection upload hosts are constrained to the same
   Meta CDN zones. Untrusted upload URL/direct_path values returned by
   the provider are rejected before being stored in encrypted messages.
3. HTTP redirects are **never followed**, even if a test-injected
   AsyncClient has follow_redirects enabled. In particular, HTTPS to
   HTTP, private-IP, localhost/LAN or metadata-service redirects cannot
   be used to cause a secondary request.
4. Production-owned HTTP client disables inherited proxy environment
   variables. Caller-injected clients are for explicit trusted test/core
   environments only; arbitrary user plugins must not supply transport.
5. Download uses a bounded stream, validates optional Content-Length
   and reads no more than the independently bounded expected encrypted
   length (plaintext length + conservative fixed encryption overhead).
   Upload has an absolute plaintext budget. Errors from failed uploads
   are redacted: no auth token, URL or media destination is surfaced.

The resulting original source test suite has **13** offline
httpx.MockTransport cases, including eight additional hostile URL,
direct-path, redirect, returned URL, upload-host and oversized-content
cases. No real account, QR pairing, live endpoint or provider message is
used. The new CI workflow has zero secrets, no network smoke and an
unchanged stable-release interlock.

## Crucial release blocker: DNS/IP pinning

A strict Meta DNS hostname is **not a complete SSRF sandbox**.
The raw v9.9 client still resolves DNS and connects in its own process.
A pre-resolution public-IP check alone would be vulnerable to DNS
rebinding before the actual connection. The eventual v10 plugin MUST
route every network request through the trusted isolated Core-owned
permission broker, enforce DNS+connected IP pinning at the network
boundary, reject localhost/RFC1918/link-local/metadata addresses on both
IPv4 and IPv6, bind purpose and host to the plugin grant, and prevent
bypass via inherited proxies, sockets or file paths. Until that is
implemented and verified in a real nonprivileged process/container, the
standalone WhatsApp ZIP is **not authorized for production execution**.

Historical PR #48 and all its non-WhatsApp core changes remain untouched;
this branch targets #48 as preserved source material only. Source
preservation does not substitute for a new independent plugin repository
and controlled Meta interoperability testing. Related #118, #132, #136.
