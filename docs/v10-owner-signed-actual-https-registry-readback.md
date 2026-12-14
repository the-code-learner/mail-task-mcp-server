# v10 signed OCI distribution: origin-locked read-only HTTPS Registry v2

**Draft / source CI only. No off-host GHCR image is published or contacted in
the tests. No production signing root, GHCR credentials, v9 Portainer
installation, real DATA+CODE, SMTP/IMAP or plugin execution.**

The real source-built Core+Rust disposable localhost Docker Registry v2
integration of [PR #511](https://github.com/the-code-learner/mail-task-mcp-server/pull/511)
closes an important *intra-run* consistency problem: source Git commit
→ original full Docker-save TAR and OCI leaf → actual loopback registry root,
linux/amd64 child and full runtime config → two independent signed v10
release metadata files → immutable pull. That loopback server is not a
remote HTTPS identity or publisher provenance proof.

This next host-only verification stage adds
postmaster.core_v10_owner_signed_https_registry_readback. It is
read-only and **signature-first**: BEFORE DNS or TCP connection it validates
the original v1 and v2 owner-controlled, detached Ed25519 signatures against
independently pinned source/archive/leaf/image ID/rootfs diff IDs. The
verified owner policy selects the exact immutable registry repository.
A supplied v1/v2 manifest cannot change the approved registry host, path
or digest to a different namespace. The source-owned method itself
constructs each Registry v2 URL and cannot accept caller-supplied URLs,
mutable tags, HTTP downgrade, URL redirects, proxy settings or operator auth tokens.

Real network transport uses Python's stdlib direct HTTPSConnection and
system CA validation for **only ghcr.io:443**. For public GHCR images, it acquires a short-lived anonymous `pull` token through the fixed same-origin `ghcr.io:443/token` endpoint (exact repository scope, no username, PAT, user credentials or redirect). It never accepts a challenge-supplied token-service URL. It requires hostname
verification, a verified TLS certificate chain, TLS >= 1.2, exact 200
responses, a valid OCI media type, identity content encoding, bounded byte
counts and strict sha256 digest parity. The top-level immutable manifest
MUST include the exact Docker-Content-Digest header. Executable
manifest and config blob are GET-only, by their separately signed digests.
The existing core OCI verifier then re-verifies BOTH detached signatures,
all raw remote bytes, single runnable linux/amd64 child, full source
diff IDs, config size/descriptor and the complete original nonroot Core+Rust
execution environment. Missing or substituted checks never degrade to
a warning or release approval.

Only a special opt-in CI mode may connect to an ephemeral
127.0.0.1:<port> HTTPS Registry v2 test service, using an owner-private
0600 test CA file. This mode also requires GitHub Actions/Linux,
nonroot execution and explicit development-only environment fencing.
There is no arbitrary external registry or SSH proxy fallback.

The dedicated GitHub Actions suite uses **21 actual TLS/X509 tests** plus **11 isolated anonymous GHCR token-contract tests** (no GHCR contact):
generated short-lived certificate, real TLS socket, real Ed25519
signatures, signed OCI index and direct-leaf success, wrong signing key,
source pin and CA, returned bytes and digest substitution, redirect,
401 Bearer challenge without credentials on the test-only loopback host, HTML/gzip/206 responses,
missing top digest and unauthorized origin. The test only uses ephemeral
local images as JSON and does not send anything to GHCR or Docker.

A successful receipt specifically proves that an approved HTTPS origin
served complete raw OCI metadata matching the owner-signed immutable
release digest. It does NOT prove that external GitHub built or published
that image, that an official external signing root exists, that registry
attestation content or OCI layer blobs have been verified, that a pull
was performed by the deployment host or that any production operation
is safe. All receipts continue to mark:

- production_ready=false
- live_cutover_authorized=false
- real_external_registry_or_GHCR_publisher_verified=false
- image_downloaded_or_installed=false

Next release milestones: dedicated official v10 external distribution
namespace with protected offline signer, production publisher provenance,
raw OCI attestation/layer material verification, externally protected
monotonic sequence witness, full v9 writer/restart hold and
operator-controlled Portainer approval/activation/rollback controller.
Never create a v10 GitHub Release in the existing v9 latest/beta feed.
