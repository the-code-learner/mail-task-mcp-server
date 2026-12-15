# Explicit owner-run offline fresh installation lab

Preproduction only; not a deployable beta or migration of installed v9.
Use a separate disposable Linux VM, an immutable reviewed source-built
image, the exact independently audited OCI TAR mounted read-only at
/mnt/v10-real-source-oci/image.oci.tar, and private new state only.
Never mount original v9 DATA, CODE, Docker socket or provider secrets.
No network beyond loopback. UID 65532, read-only rootfs and Docker
init are required by the packaged admission contract.

The new baked entrypoint role --operator-offline-fresh-lab consumes the
existing owner-file offline intent format. Supply --action assemble (once)
or verify, --intent-file, --trusted-release-public-key-file,
--expected-intent-sha256, --expected-release-key-sha256 and
--explicit-isolated-operator-lab. SHA256 pins must come from separate
trusted operator custody, not merely from files delivered together.
Use the explicit developer/persistence opt-ins and the exact fixed
POSTMASTER_V10_REAL_IMAGE_ARCHIVE path required by the existing rootfs
verifier. Do NOT set GITHUB_ACTIONS, GITHUB_RUN_ID, RUNNER_OS or
POSTMASTER_V10_OPERATOR_CI_ONLY; the role refuses them. Existing CI-only
entrypoints and restrictions remain unchanged.

The release signer must be independently pinned; the signed release pair
must name v10.0.0-beta.1, the beta channel, the original source repository
and the proposed separate ghcr.io/the-code-learner/postmaster-v10
namespace. That namespace is not created or published by this code.
Exact whole TAR/leaf/source and baked Core/Rust/owner modules are
reverified before staging; this is not registry publisher provenance.
The original one-use assembler and read-only verifier then create/check
the source-free install and its private signed-OCI/HMAC YAML handoff.
Unknown or upgrade intents, incorrect pins, ambient CI identity and
replay are refused. Never interpret the receipt as runtime activation
or automatic migration approval.

Three real cases use the exact source-built image and original physical
archive inside disposable Docker, with an ephemeral test release signer
and no CI identity injected. They verify the fresh stage, verify-only
readback, no replay, invalid pin/opt-in refusal, and upgrade refusal
with synthetic v9 fixture bytes unchanged. No external registry, owner
release private key or actual user data is exercised by these tests.

This is an isolated operator staging entrypoint, not a claim of
installable v10. Upgrade admission, persistent Core service, ingress,
signed external publication and final Portainer YAML remain release gates.

## Detached V3 backup upgrade laboratory

The separate --operator-offline-upgrade-lab role uses the same arguments
plus --expected-backup-manifest-sha256 and --explicit-detached-v9-backup-copy.
Only a private, independently pinned V3 DATA+CODE backup **copy** under
/tmp is admitted. Never bind a live source volume there. The copy must
have its original inventory and metadata, no nested mount overlays, and
no overlap with inspected source-volume names' mountpoints or the new
workspace. The complete original backup validator runs before image
admission, before staging, and after the original one-use assembler or
read-only verifier. The existing original restoration and held-mail WAL
checks remain mandatory. Three additional real cases cover the upgrade
and no replay, wrong external backup pin / missing copy opt-in, and
unmanifested source bytes. This is a detached copy rehearsal, not proof
that the real v9 source is stopped, not an actual host writer fence, and
not a real operator backup. A writable private copy is permitted for the
lab; the receipt reports whether the mount was observed read-only. Real
host cutover still requires independently established immutable source
and writer/restart exclusion. Never authorize activation from this receipt.

## Owner-signed active Core in the isolated lab

The new baked --operator-core-lab fresh|upgrade role reuses the exact
owner-file service CLI actions preview, serve, verify-stopped,
recovery-preview and recover. Supply its existing signed owner-profile
arguments plus the independent intent/release-key pins and explicit lab
opt-in above; upgrade additionally requires the detached backup pin and
copy opt-in. The process first read-only verifies the original offline
handoff and signed source image. It then admits only that pinned intent
within a process/task-local scope, never sets a CI environment flag, and
binds the lab-context digest into the separate signed activation claim.
The original CI loader remains strict; a lab approval is not interchangeable
with a CI approval. Original one-use approval, native profile, generation
and independent recovery rules are reused. The network stays loopback-only,
no provider credentials or real v9 source mount is admitted. No automatic
restart, external ingress, real migration or deployable image authorization.

Mandatory real Docker rehearsal uses both fresh and upgrade from the same
actual source-built OCI archive, separate synthetic owner process, wrong
intent-pin and missing-init refusals, TLS/MCP knowledge write and recovery
read, clean stop, replay refusal, independently signed second generation,
and original fixture preservation. Existing CI and Portainer scenarios
remain. Real host admission, non-loopback ingress and provider authorization
still require separate implementation and validation.
