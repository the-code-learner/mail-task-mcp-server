# Witnessed registry-root owner lab single YAML

This is a **separate disposable owner-lab launch plan**, NOT the final
v10 Portainer stack. It may not be pasted over a v9 deployment. The owner
first completes the detached offline staging, independently previews and
signs the original activation claim, and separately obtains the exact
witnessed release, including a reviewed immutable registry root digest.

Run operator/v10_owner_witnessed_lab_compose.py as UID65532 with the two
development flags and the canonical independently pinned owner intent,
--expected-intent-sha256 and --explicit-isolated-lab-yaml-only.
Schema postmaster.v10.preproduction.owner-witnessed-lab-compose-intent.v1.
Required fields: schema, mode, preflight_intent_file, preflight_intent_sha256,
expected_registry_root_ref, state_root, paths, installation_intent_sha256,
release_public_key_sha256, operator_public_key_sha256, backup_manifest_sha256,
output. The mode is fresh or upgrade; backup pin must be null for fresh.
Paths map the exact existing owner service CLI argument names (underscores,
not dashes) to container paths under /tmp: intent_file,
trusted_release_root_file, operator_public_key_file, ledger_root,
runtime_profile_file, runtime_profile_key_root, runtime_profile_state_root,
fresh_native_bootstrap_root/fresh_native_ipc_root or corresponding upgrade
names, signed_operator_approval_file. The state root must be a private
/tmp/postmaster-v10-owner-lab-* directory without nested mount overlays.
It is a detached copy, never a live source volume. All preflight trust
material, feed and archive are separate. The archive parent contains only
image.oci.tar; it is mounted read-only at the existing baked path.

The generator compares the local signed manifest and signature bytes with
the separate preflight pair, verifies the independent operator signature
and the activation context's source/archive/leaf/mode/intent/key bindings,
then runs the entire existing witnessed registry preflight itself. It
does not trust a caller-supplied receipt. The YAML image reference is the
remote registry root, **not** the signed local OCI leaf. The local leaf
remains in the runtime proof environment. The existing original baked
runtime must independently reconstruct and consume the FULL approval;
the generator checks only the signature and the listed subset.

The service is explicitly profiled operator-lab, network none, init,
read-only root, UID65532, all capabilities dropped, no restart and exactly
two binds. Pull policy never requires the independently verified immutable
registry image already to be present under the exact remote reference.
No automatic Docker action, no public port, no actual ingress attachment,
no live migration and no automatic restart. This plan has not yet been
validated by running a real external registry image or by Portainer.
The existing isolated ingress/controller, source writer fence and provider
authorization remain separate gates. The synthetic tests do not attest a
real host state or a full runtime activation claim.

The mandatory owner-lab suite also parses both fresh and upgrade output with
the actual Docker Compose CLI (`config --format json` only; no daemon socket
or usable Docker endpoint), and checks exact image, role, binds, resource
isolation and upgrade pin. The witness token and trust files must reside
outside writable Core state. A modified detached backup manifest or a witness
token inside that state is refused before registry access. This validates
Compose syntax and normalized isolation, not a running registry image, full
backup contents, or a full activation claim.

The shared inert service shape is also used in the actual disposable OCI
generation rehearsal: the earlier original local Registry v2 readback
supplies exact root/child/config digests; the controller re-verifies the
locally retained pulled RepoDigest, full runtime and ordered diffIDs.
Fresh and upgrade first and recovery generations are created by actual
Docker Compose with the immutable registry root and pull disabled,
inspected before start and then run through the existing independent
baked owner approval and clean recovery checks. This is a CI-only
rehearsal of the shared service shape, not an end-to-end live GHCR
publication, owner-specific host generator admission, or Portainer
cutover authorization. No automatic deployment from the generator.

## External controller local-store review (no activation)

The materializer returns an unsigned_external_controller_review_claim. It
binds the exact generated YAML, source, release version and witness pointer,
the remote root/child/config, original store pin, and archive-derived ordered
diffID and runtime-contract hashes. An independent external controller key
(distinct from both release and Core operator keys) must sign canonical
ASCII JSON with the domain postmaster.v10.preproduction.owner-lab-local-image-review.v1
followed by a NUL and the canonical claim. Retain the envelope and public-key
SHA256 separately. No signing key is accepted by the materializer.

The root-only read-only CLI operator/v10_owner_lab_local_image_review.py
takes a private root-owned /tmp/postmaster-v10-controller-* bundle with
approval.json (canonical claim and signature_ed25519_base64), controller.pub
(raw 32 bytes), compose.yaml (exact materialized bytes), and empty private
docker-config directory, plus --expected-envelope-sha256,
--expected-public-sha256 and --explicit-local-image-review-only. Use the two
development flags. It performs only fixed local Docker image inspect at
the exact dedicated GHCR registry root, no pull or mutation. It verifies
signature, separate key, Compose shape, repo digest, allowed content graph
ID, architecture, rootfs diffIDs and execution-contract config. This is
a point-in-time local store review, not a daemon integrity attestation,
fresh witness check at launch, or permission to create/start. The test
suite exercises the signed review against real witnessed registry metadata
and synthetic inspect rows; actual host CLI execution remains unproved.

## Explicit single-use detached lab launch

Separate from review, the reference controller accepts launch.json in the
root-owned custody bundle. A distinct signature domain
postmaster.v10.preproduction.owner-lab-controller-launch.v1 (NUL followed
by canonical claim) binds schema, decision
APPROVE_ONE_EXPLICIT_ISOLATED_LAB_CREATE_START, review_envelope_sha256,
preflight_intent_file, preflight_intent_sha256, integer UNIX not_before
and expires_at (maximum one hour), production_ready=false and
live_cutover_authorized=false. The same independently pinned external
controller public key verifies this separate explicit decision; never
reuse the release or Core owner signing key. Retain the launch hash
independently. The private key never reaches the host controller.

Run operator/v10_owner_lab_controller_launch.py with the bundle, the
two original pins, --expected-launch-sha256 and
--explicit-one-isolated-lab-launch. Root must provision
/var/lib/postmaster-v10-owner-lab-controller as private mode 0700,
never remove a spent or ambiguous journal to retry. Use a trusted
root-owned, non-writable checkout and dependency installation accessible
to UID65532. The detached archive directory must be a separate private
/tmp/postmaster-v10-owner-lab-archive-* directory. No /data, live source,
production, inherited Docker context, mutable tags or pulls. The
controller re-runs the original preflight as UID65532, compares the
fresh witness, physical archive and registry contract, verifies the
local store, creates the exact single-service Compose project and inspects
the resulting stopped container before one start. Durable exclusive
journal keyed by original Core approval prevents replay even across
different controller approvals. A start acknowledgement is NOT Core
readiness; any interruption or ambiguous daemon result requires manual
read-only inspection. No automatic delete, stop, recovery, or cutover.
The new mandatory test exercises a real repeated witness/registry proof,
separate expiry-bound launch signature and command admission. Actual
external root launch CLI, health and recovery are not yet proven by this
test; earlier CI exercises the same Compose creation/start shape.
