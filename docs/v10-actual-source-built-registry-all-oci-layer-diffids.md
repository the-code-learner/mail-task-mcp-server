# v10 original source-built OCI: full compressed AND unpacked layer material

**Development-only, nonproduction.** This gate runs on a disposable GitHub
Actions Linux runner, without reading the user's data or changing v9,
\`main\`, Portainer, the legacy v9 release feed, or external GHCR.

## Previously achieved

The exact Core+Rust Python 3.12 OCI candidate is built from the reviewed
Git commit and original pinned Cargo/wheel sources. It is exported into an
actual Docker-save TAR, archived with its independent original SHA and OCI
leaf, reimported, pushed to a temporary localhost Registry v2 and fetched
by digest. Two ephemeral host Ed25519 signatures independently pin the
original archive, uncompressed rootfs diff IDs, store config digest and
remote index / linux-amd64 child / remote config. The signed remote
metadata is re-read from an independent local TLS server using a private
short-lived X509 certificate. All those signatures and metadata checks
were green in CI, but those proofs did not fetch **all compressed layer
bodies** by digest.

## New real layer material gate

\`ci/v10_original_registry_complete_layer_stream_audit.py\` joins the already
dual-signed, source-pinned OCI metadata readback with the real original
Docker Registry v2 blobs before the immutable Docker pull. It:

- Parses the precise source-signed executable manifest; validates the
  entire ordered descriptor set **before any blob request**: exact SHA256,
  media type, size bound, no repeated digest, all layers accounted for.
- Performs one nonredirecting, credential-free \`GET\` of each immutable
  layer digest exclusively from the CI disposable local Registry
  \`127.0.0.1:50417/v2/postmaster-v10-local-ci-only\`; checks HTTP 200,
  exact content length, identity encoding and response digest (when
  present). A missing or malformed body is an unconditional refusal.
- Hashes the complete **compressed** bytes, comparing with each exact
  manifest \`layers[i].digest\` and size; decompresses gzip in bounded
  fixed-size chunks without unpacking a tar file, while hashing the full
  **uncompressed** stream against the independently pinned original Docker
  \`RootFS.Layers[i]\` diffID and signed v2 original rootfs list. Plain
  tar is also supported. Zstd is explicitly unsupported and rejected,
  never silently considered verified.
- Rejects trailing garbage, concatenated gzip streams, missing gzip EOF,
  wrong compressed digest, wrong uncompressed diff ID, missing remote
  layers, duplicate descriptors, untrusted HTTP responses, oversized
  material, and any mismatch between layer count and signed config.
- Returns a preproduction evidence receipt containing only boolean
  verification claims, number of layers and aggregate byte counts.
  Never prints file content, mail data or image blobs, stores extracted
  source files, runs a shell, starts a container or installs a plugin.

There are **25 isolated stream and actual HTTP Registry v2 tests**, plus
an end-to-end Docker-based integration: original Git source -> Core+Rust
image -> audited Docker-save TAR -> remote Registry v2 push -> owner
double-signature -> all remote material SHA256 and diffIDs -> private
CA-verified HTTPS metadata -> Docker immutable digest pull -> original
nine-service fresh/upgrade/rollback suites.

**Limitations:** the full-layer streaming material test in this PR reads
from **localhost HTTP Registry v2**, not a real external GHCR HTTPS origin.
The distinct original HTTPS metadata test covers root/child/config, not
every GHCR layer. No independent long-term signing key, authenticated
actual remote build provenance or validated external artifact publisher,
off-host anti-rollback witness or attestation-payload trust is established.
No production image build approval, release, migration or operator
cutover is authorized. The CI receipts remain
\`production_ready=false\`, \`live_cutover_authorized=false\` and
\`external_registry_production_layer_verification_proven=false\`.

Follow-on release blockers include: signed source-publisher attestation,
real external HTTPS image-layer readback, #405 v9 SQLite physical drift,
#381 crash-safe scheduled mail reconciliation, #394 generic effect
dispatcher with real replay discipline, and the owner-controlled,
reversible Portainer deployment controller under #130.
