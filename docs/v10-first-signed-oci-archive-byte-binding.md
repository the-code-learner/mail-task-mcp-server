# v10 — signed original OCI byte pairing, disposable CI only

**OSS DRAFT**, stacked after PR #364; not a production image, installer or migration.
The existing independent Ed25519 feed verifier and the independently source-pinned
Docker-save/OCI image verifier were previously exercised separately. Neither
separate receipt is sufficient to prove that a particular signature approved
the *same actual archive and runnable image*.

The new `ci/v10_signed_image_archive_binding.py` performs one fail-closed
verification flow: (1) verify original canonical manifest bytes with an
**independent preinstalled host-trusted Ed25519 public key**, channel and
antirollback sequence, (2) compare signed source SHA with a separately
supplied original Git SHA, (3) pass the **signed** whole-TAR SHA256, not a
caller-provided replacement, into the original full-byte archive audit,
(4) require valid modern OCI manifest and compare the signed image digest
with the actual verified runnable leaf image-manifest SHA256. A classic
Docker-save format with no independently verified OCI image-manifest
leaf is intentionally refused for this stricter pairing. No reusable
`verified=true` receipt is accepted as evidence.

The original archive audit now exposes the validated actual primary OCI
manifest digest as evidence; it does not invent an OCI digest for older
Docker-save formats. Fourteen real ephemeral-key negative/positive tests,
including valid signatures on wrong digests/source, source-anchor mismatch,
archive mutation, signed antirollback replay, wrong host key and signed
classic Docker-save, run under source-locked cryptography 50.0.2 within the
original independent reimported nonroot `network=none` OCI image.
The CI runs them with a finite new guarded entrypoint mode and no external
port, volume, SMTP/IMAP, registry, Docker socket or provider credential.

The mandatory OCI transport workflow also verifies the **ACTUAL compiled
source-built Docker-save archive** (not just synthetic TARs): after independent
archive SHA and primary OCI leaf verification, it installs only the previously
SHA-pinned `cryptography` wheel into the disposable GitHub runner, generates
an ephemeral Ed25519 CI test key in memory, signs the exact original
source SHA, true archive SHA256 and audited runnable OCI manifest digest,
then invokes the original coupled verifier on the actual archive **before**
removing and reimporting the image. No signing key is published or stored,
and both old/source and new/loaded image IDs are checked by the existing
CI flow. This is a genuine artifact-pairing rehearsal, not proof of an
independent operator-controlled publisher root.

This proves offline verification **logic**, not the provenance of any
released v10 artifact. The CI signs only synthetic fixture metadata with
an ephemeral private key; it does not possess the official publisher key.
A local Docker-exported OCI leaf SHA can differ from a registry manifest
digest after a push, so this exact parity is **only appropriate for
explicit signed offline OCI bundle format**, not a universal registry
pull verifier. Before production, a distinct verified publisher/registry
identity, authenticated transport, maintained monotonic trust-store,
reproducible installable Core + Runner/Ingress/Egress, real fresh install,
lossless v9 migration and an audited rollback/cutover controller remain
required. `production_ready=false`, `live_cutover_authorized=false`.
No user machine, Portainer, main branch or current v9 data touched.
