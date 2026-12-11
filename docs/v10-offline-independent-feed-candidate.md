# V10 independent OCI feed: offline candidate signing (OSS)

**Preproduction synthetic-only; NEVER an actual publisher, updater or
migration authorization.** This builds a deliberately non-deployable,
ephemeral Ed25519 detached-signature proof before implementing the real
independent v10 publisher. It cannot change the legacy v9 release feed,
the existing v9 YAML, a user account, actual mail or Portainer.

## Why this exists

Existing v9 installs using POSTMASTER_VERSION=latest read the **source
repository's** unbounded GitHub Release feed. Publishing v10 in that same
feed could cause a deployed v9 bootstrap to select a major-10 artifact.
The source-only guard already prevents v10 publication by the original
v9 stable/beta workflows. A truly separate signed v10 feed must become
a positive, independently controlled release path, not a bypass of that
legacy guard.

PR #390 keeps Core provider-neutral; #391 tightens the generic MCP
permission broker. This follow-up validates the **preparation contract**
for a future release publisher without creating any distributable release.

## Actual independent source and archive checks

The ci/v10_offline_independent_feed_candidate.py helper has no network or
GitHub/Docker publishing API. Its only supported mode requires
POSTMASTER_V10_DEV_ONLY=1 and an explicit synthetic CI opt-in.

- It receives independently pinned original v10 source commit and a
  previously verified **synthetic, signed** OCI-layout provenance receipt.
  The source commit and exact OCI manifest SHA must agree.
- It independently reads **every byte** of a private, non-root-owned
  0600 regular original archive with no symlink or hardlink and a
  private 0700 parent. It verifies a pinned SHA-256, full byte count,
  inode, device, creation/change time and modification time **before and
  after** hashing. Missing, changed, reused, oversized or non-private
  input is refused. No input is uploaded or copied.
- It requires an ephemeral, in-memory Ed25519 private signing object
  whose independently derived public key matches the operator-supplied
  trusted v10 feed policy. No signer key is stored, serialized or
  selected from plugin/MCP/manifest/environment bytes.
- It encodes the exact canonical version/channel/sequence/source/repo,
  immutable digest OCI reference and original archive hash in the
  existing independent-feed schema, signs **canonical bytes**, then
  immediately verifies them with the independent public-only admission
  checker before returning a diagnostic fixture.
- Signed v9/v11 versions, mutable tags, wrong channel, replayed sequence,
  previous-version downgrade, wrong public key and archive swaps fail
  closed. No result can assert production_ready or live_cutover_authorized.
- Returns only ephemeral signed bytes, SHA-256 hashes, confirmed version
  and sequence to the CI caller. The producer does not publish or write
  any output file.

The workflow requires 12 real ephemeral signing/whole-file validation
tests (zero skip), then runs the full existing independent Ed25519
verification and v9 legacy feed-major guard suites.

## Remaining real release blockers

1. An independent, operator-approved v10 OCI artifact registry and
   **separate** signed release metadata repository/feed, with genuine
   publisher/HSM key custody, key recovery and revocation.
2. Actual reproducible signed OCI build/attestation, image SBOM,
   vulnerability audit, upstream provenance, registry digest pinning
   and persistent anti-rollback root outside any restorable local DB.
3. Enforced native Wasmtime/Linux plugin isolation with no default
   network/filesystem; production Core, actual generic MCP catalog, API,
   dynamic tool capability and authenticated runtime integration.
4. Production-grade fresh install and full lossless v9 DATA+CODE upgrade,
   rollback, authenticated owner SMTP uncertainty/reconciliation,
   supervised Core start/stop and reviewed single-YAML Portainer cutover.

This is **not the production publisher**. No release tag, registry write,
SSH, container, operator machine, real user volume or service is touched.
Related release blocker #133; installer/migration #130; runner #136.
