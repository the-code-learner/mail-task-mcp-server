# Postmaster MCP v10 OSS — Host-owned AEAD sealed credentials with revocation-fenced HTTP send

**Development-only stacked draft after PR #175.** No production provider integration, no SaaS, no deployed MCP/mail/WebGUI/Portainer changes. The host-provided 32-byte encryption key is never generated inside the plugin runtime.

## Threat model and storage

The earlier `CoreBearerCredentialVault` is volatile by design: it loses all tokens when the Core restarts. The new `CoreAeadSealedCredentialStore` stores an **AES-256-GCM encrypted** Bearer credential in a trusted, owner-only 0600 SQLite database inside an owned, canonical, nonsymlink 0700 private directory. This is opt-in. The database contains no plaintext token, HTTP header, host key or secret hash. The supplied host key is **external** (e.g. a future KMS/secret manager integration); the public repo does not provision, derive, store or expose that key.

Each envelope uses a random 96-bit nonce and authenticated additional data (AAD) binding to:

- Exact `tenant_id`, `plugin_id`, `installation_id` and signed artifact SHA256.
- Exact Runner `generation` and Core-reviewed `destination_id`.
- Exact credential `revision`, `expires_at` and a format version.

A stolen ciphertext pasted under a different tenant, plugin installation, destination, generation or expiry cannot be decrypted without causing an authenticated-tag verification failure. Modifying the nonce or ciphertext also fails. Only a host-approved operation can bind, rotate by compare-and-swap revision, revoke or retire an exact generation. Separate Core processes can open the same SQLite file with the same externally supplied key: SQLite `BEGIN IMMEDIATE` provides cross-process CAS for updates.

The file is refused when it is a symlink, hardlinked, not owned by the Core UID, has looser permissions than 0600, or sits in a parent not owned mode 0700. This protects against accidental exposure; it does not claim resistance to a malicious process already running as the same privileged Core UID. Database lock files and process memory require separate operational protection.

## Direct Core HTTP integration: **do not cache a restored token**

The storage class directly implements the *trusted host-only* secret provider methods expected by `CorePinnedHttpsTransport`. For `CoreHttpsDestination(auth_mode="bearer")`, a single Core-authenticated egress lease and exact selected `network.http.request` grant are still mandatory:

1. The Core redeems a one-time lease and rechecks session/actor ACL/tenant/signed installation generation. Before DNS, the sealed provider checks the current database row, expiry, exact scope and AEAD integrity (discarding the temporary plaintext).
2. DNS is resolved once, all A/AAAA addresses vetted for public-unicast, the address pinned, and the Core permission checks repeated. The sealed row and revision are verified again **before TCP**. Rotation or revoke during resolution aborts.
3. After the certificate-verified TLS handshake, the transport rechecks all Core permissions and calls the sealed provider's single-send operation.
4. The provider holds `BEGIN IMMEDIATE` on its SQLite file across that **one** `send` callback. It verifies the original revision, decrypts only within the Core, constructs one Bearer header, and the trusted transport sends the bounded reviewed request. Concurrent DB rotation or revocation is serialized with this send; the result records a metadata-only `used` audit event. The temporary mutable plaintext bytearray is wiped on success and failure.
5. The remote response remains bounded, untrusted Core-only JSON and cannot itself cause any plugin to gain new capabilities.

This *direct* encrypted provider avoids a stale in-memory copy surviving a database-side credential revoke. The separate earlier volatile vault remains supported for development (and its own tests) but is not automatically populated by this store. No credential ever becomes part of a WASM/WIT/MCP request or tool discovery metadata.

## Tests

`tests/test_v10_core_sealed_credentials.py` opens real owner-only SQLite and performs actual AES-GCM encrypt/decrypt across Core object restarts, wrong-key rejection, tag corruption, ciphertext movement across destination IDs, signed generation/tenant mismatch, cross-instance stale CAS rotation, revoke, exact-generation retirement, file symlink/hardlink/permissions rejection and absence of plaintext in stored bytes/audits.

`tests/test_v10_core_sealed_transport.py` integrates the encrypted store **directly** with the existing Core HTTPS execution path (using a deterministic synthetic network peer) and checks that DB revocation during DNS, DB revocation after TLS, and key rotation during DNS all stop the header before transmission. It also checks denial without a broker-approved grant, and successful use after reinitializing the store with the same host key. The dedicated workflow reruns the real loopback TLS/CA/SNI test from PR #175, as well as pinned DNS/SSRF/ACL/volatile vault/quota regression tests.

## Production blockers / explicit limitations

- **No KMS/key lifecycle yet.** The 256-bit host key must be securely provisioned/rotated outside this repository. An encrypted SQLite file alone is not a production secrets manager. Key rotation and backup/recovery procedures need a dedicated review.
- Python immutable string copies and TLS library internals cannot be securely zeroized, despite wiping transient bytearrays where practical; memory dumps remain a threat.
- Holding a SQLite write-reservation during socket send serializes token revocation with that operation but cannot retroactively cancel bytes already sent. The existing transport uses socket idle timeouts and still lacks a true total monotonic request deadline, including DNS.
- **No real remote HTTP transaction is atomic with local SQLite.** Revoke after the final check, remote idempotency, OAuth refresh, provider-specific ACL/quota semantics, audit of responses and robust cross-host deployment need separate work.
- The Core storage directory and AES key must remain inaccessible to guest WASM, plugin WIT interfaces, MCP clients and untrusted browser content. Cryptographic integrity does not replace the Core actor ACL, capability permission broker or signed generation fence.

This work remains entirely in the v10 OSS draft branch, and is not connected to the active Portainer deployment.
