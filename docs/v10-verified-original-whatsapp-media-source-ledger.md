# Core v10 authenticated WhatsApp source-handle ledger

**Developer-only first-party OSS preproduction.** This does not turn on the installed v9 environment, Core MCP API, plugin marketplace, any guest socket, SMTP, Portainer deployment or actual WhatsApp media downloader.

The independent postmaster-plugin-whatsapp repo now contains an inert source-handle request contract. Its future Wasmtime guest must not choose network destinations directly. This Core module provides the complementary trusted host lookup and irreversible source consumption.

## Trust boundaries and durable authority

1. A separate authenticated provider-origin verifier obtains the actual WhatsApp media descriptor over a reviewed, isolated provider connection. Only that trusted Core host holds the provider-event HMAC root, which is **distinct** from the SQLite record HMAC and AES-256-GCM roots. A plugin cannot mint the event attestation by setting a boolean in a request.
2. The Core checks exact media category, encrypted/plaintext SHA-256, media-key SHA-256, bytes, original source event identity and exact reviewed Meta CDN HTTPS authority. It derives a canonical domain-separated descriptor SHA-256 compatible with the separate plugin source ABI. This fingerprint alone is NOT provider authentication.
3. On explicit trusted provider-origin attestation, Core generates an unpredictable handle beginning with wme_, encrypts all original metadata including URL and hidden bearer parameters into a private AES-256-GCM SQLite row, and adds a separately sealed HMAC covering the encrypted bytes, opaque event uniqueness, timestamp and state. No plaintext URL, account/user/tenant or media key is ever placed in a database column.
4. The plugin may later request exactly the three opaque WIT fields: ABI name, source handle and descriptor fingerprint. Core independently retrieves and decrypts the source, recomputes the fingerprint and binds tenant, authenticated principal, installed verified plugin artifact, immutable generation, capability resource and external host session. Extra JSON fields, caller-selected URL or forged principal are rejected.
5. The source is irrevocably changed from held to spent with BEGIN IMMEDIATE and FULL synchronous SQLite WAL before the Core creates any private media network lease. If the broker refuses or a process crashes after this commit, the original handle stays spent and cannot be replayed. A later host-only audit verifies HMAC and AES-GCM for every row and gives aggregate counts only.

The downstream Core binary media egress from PR #388 then separately checks signed user-granted resource permission under broker SQLite fence, resolves public A/AAAA records in an isolated bounded subprocess, connects to a directly pinned IP with TLS SNI and CA verification, applies a monotonic total deadline, denies redirects, and validates a bounded encrypted ciphertext SHA-256. No Wasmtime guest receives the raw private lease.

A dedicated source-only CI suite requires **16 zero-skip nonroot tests** for host origin attestation, canonical cross-repository SHA, AES/HMAC confidentiality and tampering, signed identity and artifact generation binding, one-winner SQLite concurrency, duplicate event denial, irreversible spend on broker failure and durable reopening. The network provider is mocked: this is not yet a full actual isolated Core+Rust Wasmtime end-to-end media transfer.

## Remaining production blockers

The host-only provider origin HMAC is **not a proof of Meta authenticity by itself**; the actual external WhatsApp Noise/Signal provider adapter must produce the independently authenticated source event in a kernel-confined OS process, and its private verifier key must be provisioned without plugins ever reading it. A stable WIT ABI guest invocation, encrypted media-key vault, safe binary handoff/Stored File permissions, durable cross-process quotas, actual reviewed plugin ZIP/WASM component, real controlled-account interoperability and signed OCI promotion are not completed. Preserve issues #118, #132 and #136 as open until verified.

Neither the original v9 release bootstrap nor deployed Portainer data/keys are modified by this draft.