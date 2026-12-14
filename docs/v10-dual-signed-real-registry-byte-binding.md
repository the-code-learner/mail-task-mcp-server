# v10 original signed distribution to raw registry INDEX / child / config evidence

**Status: DRAFT, preproduction-only. No GHCR publication, production identity,
Portainer deployment, live v9 replacement, SMTP, plugin execution or data mutation.**

This stage addresses a missing whole-system release identity seam after draft
PR #510. A valid independent v10 Ed25519 **v1** manifest signs the immutable
*registry root/index* image reference. A second detached Ed25519 **v2** link
binds that reference to the original source-built Docker-save TAR, local OCI
runnable leaf, Docker image-store ID, ordered uncompressed rootfs diff IDs,
remote runnable child manifest and remote config SHA256. A local owner-private
publisher commits four pre-signed files atomically. Until now none of these
pure signed-payload checks parsed and inspected the **actual raw registry
representation bytes** under the same signed authority boundary.

The pure first-party function
postmaster.core_v10_registry_distribution_readback.verify_v10_owner_signed_registry_raw_readback
now verifies, in one fail-closed read-only step:

1. Both real detached Ed25519 signatures and the original independently pinned
   archive/source/OCI leaf/store ID/rootfs list, through the existing v2
   signed feed verifier (the v1 verifier is invoked transitively).
2. The exact immutable requested OCI reference and *remote*
   Docker-Content-Digest header against the **signed registry root**, not the
   distinct original Docker-save primary OCI leaf.
3. Full SHA256 of supplied raw top-level registry manifest/index bytes,
   the uniquely selected linux/amd64 executable child and its config bytes.
   Direct runnable manifest roots are supported; a Docker index may also have
   one unknown/unknown in-toto attestation descriptor whose source reference
   must point at that exact child. The attestation payload is **not**
   downloaded/verified by this function, and this fact is explicit in the
   returned receipt.
4. Descriptor sizes, media types, unique source layers, full ordered
   uncompressed rootfs diff IDs and the **complete independently pinned
   original runtime configuration**, rather than source revision labels alone.
   The original nonroot UID/GID, Core entrypoint, no-secret-container-env
   policy and preproduction/no-auto-update/no-cutover labels remain mandatory.
5. All malformed, missing, duplicated-index, wrong-platform, swapped child,
   tampered config, unsigned runtime mutation and incorrect-key paths produce
   the same redacted refusal rather than partial acceptance.

A dedicated zero-privilege GitHub Actions workflow runs **22 real-Ed25519
positive/negative cases** with generated preproduction OCI JSON and ephemeral
test signing keys. No test fixtures are declared to be a published GHCR
image, no off-host origin is contacted by the library, and the original
v9 GitHub release feed remains untouched.

## Trust boundaries still to close before a real deployment

The caller must separately authenticate an actual HTTPS registry transport
and enforce immutable digest GET, no redirects, no decompression/content
rewrites, bounded bytes and exact remote origin. The caller must independently
measure the physical original source-built archive/OCI and pin all supplied
source evidence, inspect the registry's actual attestation blobs if such a
claim is needed, and keep the signer private key off the target host.
The function cannot prove an OCI artifact was pushed, pulled or published at
GHCR merely because a caller supplies byte strings and an expected digest.
Receipts therefore keep
actual_external_registry_bytes_verified=false,
actual_GHCR_publisher_identity_proven=false,
production_ready=false and live_cutover_authorized=false.

## Source-built OCI + actual disposable Registry v2 end-to-end CI

The original full-image GitHub Actions workflow now carries forward the
**independently audited original Docker-save physical TAR SHA**, the exact
original runnable OCI primary manifest leaf SHA, Git source commit and the
pre-push original local image-store ID, all measured **before** the source
archive is removed and the audited image reimported.

After Docker **actually pushes that same original image** to the disposable
loopback Registry v2, the host auditor reads immutable registry root, runnable
child and config bytes by their real remote digests, with no tag substitution.
The CI-only bridge
ci/v10_local_registry_dual_signature_actual_bytes.py
then uses an **ephemeral test-only** signing identity to construct genuine
canonical v1+v2 owner-signed releases for the real measured local registry
namespace (127.0.0.1:50417). It commits and reopens the four immutable
private release files using the existing filesystem publisher; the pure
signature verifier then binds those exact **reopened bytes** to the actual
remote root/child/config bytes, ordered original source diff IDs and full
Core+compiled Rust execution contract. Finally, the existing independent
Docker pull by immutable digest is still required; none of these steps
authorizes automatic rollout.

The v1 signing policy now accepts an explicit owner-pinned registry TCP
port (1..65535), which is required for the temporary real Registry v2
transport; a different port or foreign namespace still fails even when the
signature is otherwise valid. The dedicated source tests include four new
Ed25519 namespace/port cases on top of the original 22 raw-OCI cases.

This integration is guarded by the original full-image Actions job; its
results must be **green on the latest head commit** before the bridge can
be counted as independently exercised. It never uses production signing
keys, a real off-host registry, user data or a live v9 machine.

## Remaining production gates

Real off-host HTTPS transport and publisher trust/custody, externally
monotonic non-rollback witnesses, verified OCI provenance and attestation
payloads, host-global v9 restart/writer fence and a narrow operator-approved
Portainer/cutover controller remain distinct open acceptance requirements.
The in-memory signature check and disposable localhost registry cannot
substitute for any of them.
