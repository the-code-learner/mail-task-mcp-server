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

This is **not** standalone proof that a remote GHCR index or its child
bytes were built from the source: the separate real Registry v2 host
readback and complete physical Docker-save image audit from draft #509
remain mandatory. It does NOT prove independent external publisher
custody, real GHCR push and digest permanence, global v9 restart/writer
freeze, production service activation, or crash-safe original DATA+CODE
rollback. Do not ship a v10 GitHub Release into the legacy v9 stable/
beta feed; the v1 source feed remains unchanged for existing callers.

An actual publisher needs to generate the registry digest from the
real server's raw manifest bytes, prove the original source TAR/OCI leaf,
obtain the independently held release-key signature across both v1 and
v2 messages and persist the pair atomically into a separate v10-only
distribution feed. The v2 signing function here is a **pure canonical
encoder**, never a signing-key loader or registry publisher.
