# Host-brokered binary media HTTPS: first v10 source-owned transport

**Status: OSS preproduction only, NOT wired to any installed plugin, v9 runtime or production network.**

The existing v10 Core HTTPS transport serves fixed JSON API endpoints. WhatsApp/Meta encrypted media, however, requires user-consented **binary downloads** at variable CDN paths. Giving the isolated plugin a raw socket, arbitrary URL or general HTTP client would defeat issue #136's sandbox isolation and permit SSRF, especially after DNS rebinding.

This first-party Core-only candidate adds a separate reviewed media resource and transport:

1. A trusted host registers an exact tenant-scoped resource with an independent maximum encrypted body size. Registration is not a permission grant.
2. Every one-use download lease is issued by Core after authenticating the originating user session, immutable plugin artifact, active Runner generation, precise Android-style selected network.http.request resource grant and signed Core authority ticket. The broker verifies them under its own SQLite permission fence before and after the network boundary.
3. The host checks a bounded, absolute HTTPS URL with a canonical ASCII DNS name in reviewed WhatsApp/Meta CDN zones (*.whatsapp.net or *.fbcdn.net), with no literal IP, credentials, explicit port, fragments, dangerous path, control characters, host suffix collision or URL rewrites. The plugin cannot select method, request headers, cookies, credentials, redirect targets or a network proxy.
4. DNS checks **all** A/AAAA answers and rejects private, link-local, metadata-service, loopback and other non-global IPs. The transport connects to the selected validated public IP directly and uses the approved CDN DNS hostname for SNI, TLS certificate validation and Host, with no second resolution at connect time.
5. The Core performs one GET with an isolated bounded DNS subprocess and an absolute monotonic watchdog that interrupts stalled TLS sockets, never follows redirects and requires status 200, approved binary media type, no compressed content, bounded headers/body and SHA-256 matching the original encrypted media descriptor. Ciphertext is returned solely to trusted Core code, not to an arbitrary Wasm guest, email or file store.

A dedicated source-only CI suite requires **19 offline tests**: signed Core scope and one-use lease, forged tenant/session/installation, before-DNS and before-send permission revocation, DNS private/rebind refusal, HTTPS hostname validation, URL injection, redirect/compression/MIME/size/digest denial, retired resource invalidation, concurrent lease race and proof of no v9 production wiring. All HTTP sockets are fake and no provider, credential, QR pairing or real media is accessed.

**Not yet production-safe or complete:** The host integration must obtain source media URLs and encrypted hashes through an authenticated provider descriptor and grant, not arbitrary tool JSON; the isolated Wasmtime Runner must never receive this broker's private lease or direct network. The production OS supervisor must enforce actual process egress restrictions and DNS/IP policy, kernel-level process confinement and durable cross-process quotas and reviewed plugin-private stored-file handoff. This initial candidate is explicitly dev-opt-in and cannot by itself close #118, #132 or #136.

The historical WhatsApp pre-extraction media parser defense lives separately in draft #385; this transport is in the v10 Core branch and does not copy provider code into Core.
