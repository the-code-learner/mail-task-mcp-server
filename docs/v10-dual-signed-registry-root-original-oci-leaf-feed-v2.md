# Signed v10 release feed v2: the actual registry INDEX is not the Docker-save OCI leaf

**Status: independent metadata and physical-source identity cross-signature;
preproduction only. No external publisher, GHCR write, Portainer or live v9.**

The original v10 feed v1 signs an immutable
`registry.example.invalid/postmaster-v10@sha256:<digest>`
image reference, source SHA, original TAR SHA and a strictly increasing
version/sequence. Its earlier fixture used the Docker-save *primary runnable
OCI leaf* digest for that remote reference. That is not generally a
pullable registry digest: Docker Engine may push an OCI **index**, containing
one linux/amd64 executable manifest plus a separate nonrunnable in-toto
attestation. The index's registry digest, runnable child digest, config blob
SHA, local Docker-save primary leaf and local image-store ID have distinct
semantics.

The new pure Core verifier
`postmaster.core_v10_registry_distribution_feed`
binds the **existing signed v1 manifest** to a second canonically encoded,
separately signed **v2 distribution link**. Both signatures must be valid
under the *same independent preinstalled owner-trusted Ed25519 public key*.
The v1 reference must address the **actual registry root/index digest**,
not the Docker-save primary leaf. The v2 link signs:

- The exact SHA-256 of the entire independently signed v1 manifest.
- Original source Git commit and full original source-built OCI TAR SHA.
- Original local primary executable OCI manifest SHA and Docker image-store
  ID SHA (which can refer to an index in a containerd-backed engine).
- Complete ordered source rootfs SHA-256 diff ID list, not just a count.
- Distinct actual registry top-level index, runnable manifest and
  configuration blob SHA-256 values.
- Pinned source repository, owner-approved immutable image namespace,
  strict v10 stable/beta version + strictly monotonic sequence, with
  `production_ready=false` and `live_cutover_authorized=false`.

Verification rereads BOTH exact canonical signed byte strings, requires
independent operator-supplied source commit / original complete TAR SHA /
local OCI leaf / original store ID / ordered diff ID pins and rejects
any mismatch, unknown root, replay, altered repository, forged record or
invalid Ed25519 signatures. The original v1 verifier is called directly,
not recreated by trusting a decoded v1 dict. This prevents a v1 valid
registry-reference signature from being silently paired with a different
v2 physical archive. The verifier only returns **signed identity-binding
metadata**.

There are twenty real-Ed25519 positive/negative tests for root/leaf
confusion, v1/v2 signature swaps, changed source/archive/OCI leaf/store
ID/diffIDs, wrong release channel/sequence, JSON duplicates, invalid
canonical bytes and unauthorized signing roots. They run in a separate
minimal CI with no Docker/registry/SMTP/provider privilege, no key in
source or configured GitHub secret.

## Actual private LOCAL dual-signature release publisher

`scripts/v10_local_dual_signed_distribution_publisher.py` now commits
the two pre-signed Ed25519 artifacts together, without accepting or
loading **any signing private key**. In a separate owner-controlled private
root (mode 0700, owner UID), it rejects live /data, symlinks, foreign
owners and non-private files. The host writes four fsync-protected mode
0600 artifacts atomically as one immutable release directory:
`v1-manifest.json`, `v1-signature.ed25519`,
`v2-registry-link.json` and `v2-signature.ed25519`.

It takes an exclusive first-party file lock, verifies BOTH detached
signatures and the independently supplied source/archive/OCI/image store/
ordered diffID pins BEFORE creating the release, then renames and fsyncs
a newly private directory; an immutable hash-pointer file is atomically
replaced and fsynced. The writer then **independently reopens and verifies**
all four exact file bytes, the owner-root signatures and the pointer.
Subsequent publishing requires a strictly greater sequence and semantic
version; it validates the previous release signatures against the previous
signed source pins (different versions may use different actual Git/OCI
images). Crashes, orphan directories, pending files, restored old current
pointers, missing v2 signatures, tampered bytes, invalid ownership or
permissions fail closed. Local pointer rollback remains possible if the
entire private storage is restored; only a separate trusted off-host
monotonic witness can close that production gap.

Fourteen real filesystem and Ed25519 positive/negative tests cover
publication, independent readback, multiple-source version transitions,
replay and tamper refusals, symlink, crash residue and mode 0600 ownership.
Together with the twenty pure signed-link cases, the dedicated GitHub CI
runs **34 tests**. No container, SMTP, Portainer, GHCR, GitHub Release,
source installation or runtime process is ever touched.

This is **not** standalone proof that a remote GHCR index or its child
bytes were built from the source: the separate real Registry v2 host
readback and complete physical Docker-save image audit from draft #509
remain mandatory. It does NOT prove independent external publisher
custody, real GHCR push and digest permanence, global v9 restart/writer
freeze, production service activation, or crash-safe original DATA+CODE
rollback. Do not ship a v10 GitHub Release into the legacy v9 stable/
beta feed; the v1 source feed remains unchanged for existing callers.

An actual external publisher must still prove the registry digest
using raw bytes fetched from the REAL GHCR distribution endpoint, prove
the original physical source TAR/OCI leaf, and obtain separately held
release-key signatures over v1 and v2. The new private local publisher
can then persist both already-signed artifacts atomically; it cannot
perform the external GHCR upload, prove publisher provenance, authorize
host v9 freeze or open the production Core entrypoint. The pure v2
encoder never loads signing keys or contacts any registry.

## Verify registry material before witnessed publication

The new `publish_verified_witnessed_release` entrypoint verifies both
owner signatures, independently supplied source pins, previous local
pointer and signed remote HEAD, then streams every immutable registry
layer and verifies full compressed digest and uncompressed diffIDs.
It holds the witnessed publisher lease through the check, rechecks the
previous pointer and remote HEAD after streaming, then commits the
four local files and advances the remote CAS once. A bad registry,
invalid signature or changed HEAD before commit cannot publish the new
local pointer. Uncertain local/remote commit remains manual quarantine.
The old metadata-only fixture path remains separate. Four real two-TLS
cases are mandatory. This still does not upload an image, demonstrate
external publisher provenance or authorize deployment. The existing
client/authority is loopback-only; actual off-host custody remains open.
