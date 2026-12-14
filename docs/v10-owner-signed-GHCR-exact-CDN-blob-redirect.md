# v10 GHCR public signed OCI: one fixed CDN redirect for blobs

**Draft / nondeployable.** This fixes an actual OCI Distribution compatibility
gap in the dual-owner-signed read-only GHCR verifier. The OCI Registry v2
protocol allows blob requests to redirect via HTTP 307 to external backing
object storage. GHCR can respond to \`GET ghcr.io/v2/…/blobs/sha256:…\` with
a signed URL on \`pkg-containers.githubusercontent.com\`. This is not a
publisher attestation. The original source-locked verifier previously
rejected ALL redirects, so valid GHCR source metadata could fail even
after authenticating the remote TLS root/index and runnable manifest.

## Controlled transport behavior

- FIRST independently verify BOTH detached Ed25519 signatures, approved
  immutable \`ghcr.io/<owner>/<image>@sha256:<root>\` and original source
  TAR, primary leaf, store ID and rootfs SHA pins; untrusted network can
  never choose release authority or requested digest.
- GHCR anonymous token is requested only from the fixed GHCR:443
  public \`/token?...:pull\` endpoint; no operator PAT, Docker login,
  bearer challenge realm, credentials from environment or v9 account.
- Index and runnable manifest **must return HTTP 200 from ghcr.io itself**;
  any redirect (including to GitHub CDN) is rejected.
- Only a \`GET /blobs/sha256:<signed digest>\` to \`ghcr.io:443\` may
  yield exactly one HTTP **307**. The \`Location\` must be a bounded,
  ASCII, absolute HTTPS URL with the **exact fixed hostname**
  \`pkg-containers.githubusercontent.com\`, standard port, no userinfo,
  fragment, CR/LF, backslash or arbitrary path. The path is restricted
  to \`/ghcrN/blobs/sha256:<64 lowercase hex>\` and an opaque bounded
  signed query. There is NO caller-selected CDN, 302 fallback, proxy,
  intermediate URL hop or dynamic \`WWW-Authenticate\` realm.
- Initiate a **new independently CA- and hostname-validated TLS** direct
  connection to the fixed CDN; **NEVER send the GHCR pull token,
  Authorization, cookie, origin headers or user credentials**. The
  200 response must have an approved blob content type, identity
  encoding, no second redirect or Range. It is read only within
  \`_MAX_CONFIG\`, and the entire downloaded config bytes must have
  SHA256 **equal to the exact digest in the independently signed v2
  release link and OCI runnable descriptor**. A malicious signed-url
  target, substituted blob or truncated content fails closed.
- The full source/build metadata and runtime/diffID verification runs
  again on the resulting raw CDN bytes; a CDN origin is never
  upgraded to a trusted publisher identity.

## Tests and limitations

15 dedicated negative and positive tests exercise the **complete
dual-Ed25519-signed root/index → runnable child → GHCR 307 config → CDN
bytes → source runtime/rootfs proof**, including wrong SHA, MIME,
encoding, length, partial/401, second redirect, malformed URL/SSRF,
signature-before-token and **no bearer header to CDN**. These complement
the existing 37 real localhost X509/TLS/OCI/token cases, which remain
mandatory.

**We do not contact GHCR or the CDN in tests.** The protocol transition
is tested with strict fake HTTPS connections; cryptographic X509
verification on real ephemeral loopback sockets is covered in the
independent unchanged 21-case suite. This change does **not** make
external GHCR publisher identity verified, turn a GHCR 307 response into
a release signature, or authorize release/deploy. External actual
publication, OCI layers via CDN, publisher signing key custody and
independent anti-rollback witness remain open. No user volumes, v9
\`main\`/feed, Portainer, SMTP, plugin or production secrets accessed.
\`production_ready=false\`, \`live_cutover_authorized=false\` everywhere.
