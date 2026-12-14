# v10 original DATA+CODE one-use file-backed operator CLI

**Preproduction CI only. Never run on live v9/Portainer or publish as a release.**

This CLI is a runnable adapter to the existing first-party nine-service offline
installer, original v9 DATA+CODE rollback, held SMTP Core WAL, independently
signed actual OCI archive leaf, immutable single-file Compose generator and
owner-private HMAC receipt. It is not a new migration implementation.

## Operator invocation

Inside the original source-built Core/Rust OCI image, as UID65532 with
network=none, root filesystem read-only, cap-drop=ALL, no Docker socket,
no live /data, and the operator/ source directory bind-mounted read-only:

    python /opt/postmaster/operator/v10_offline_handoff_cli.py --intent-file /tmp/owner-private/intent.json --trusted-release-public-key-file /tmp/owner-release-root/pinned.pub --action assemble --explicit-preproduction-only
    python /opt/postmaster/operator/v10_offline_handoff_cli.py --intent-file /tmp/owner-private/intent.json --trusted-release-public-key-file /tmp/owner-release-root/pinned.pub --action verify --explicit-preproduction-only

The process also requires POSTMASTER_V10_DEV_ONLY=1,
POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1 and
POSTMASTER_V10_OPERATOR_CI_ONLY=1. These exact CI-only restrictions
deliberately prevent accidental use on an actual operator machine.

The command line additionally supplies the ABSOLUTE PATH to the independently
pinned Ed25519 public key file (never private key bytes), located under a
separate owner-0700 directory outside the intent and candidate workspace.
The intent also references the claimed public key, and the CLI compares
the exact 32 bytes to this separate trust root before any staging.
The only command-line credential-adjacent values are private file PATHS;
secret key bytes are never supplied as arguments or environment variables. An intent is an owner-0600 JSON file in an owner-0700 directory;
all small source/trust/host keys are independently read with O_NOFOLLOW,
inode, owner, hardlink, size and private-parent checks.

## Exact intent shape

Top-level JSON keys: schema, mode, source, installation, outputs.
Schema is postmaster.v10.preproduction.owner-file-backed-offline-handoff.v1;
mode must be fresh or upgrade. Unknown keys fail closed.

The source object contains: commit (independently pinned 40-char Git SHA),
archive (actual OCI TAR absolute path), archive_sha256,
release_manifest_file, release_signature_file, release_public_key_file,
release_source_repository, release_image_repository, release_channel,
release_sequence_floor, optional release_previous_version,
normalized_compose_file, operator_hmac_key_file and
planned_new_volume_names (v10_data plus plugin_private).

Upgrade alone requires legacy_compose_project, original_volume_names with
exactly mcp_data/mcp_code/mcp_venv, plus original_volume_inspection_file:
owner-private JSON containing the three independently inspected ORIGINAL
Docker volume records, not invented or inferred new volume names.
Fresh mode refuses any v9 input.

The installation object contains workspace, job_id,
candidate_environment_file and admission_host_key_file. Upgrade additionally
requires original_backup (original nine-service DATA+CODE physical source),
pinned_manifest_sha256, old_environment_file,
no_send_host_key_file, adoption_host_key_file and
runtime_generation_sha256. First-party scheduler_relative and
reliability_relative overrides are optional. Original workspace and
external input paths remain subject to the proven first-party verifier.

Outputs contains compose and receipt, both not-yet-existing paths in the
same owner-0700 directory. Each is created one time as an owner-0600 file.

## Verification and crash behavior

Assemble makes one actual original first-party complete offline staging
transaction, validates the detached Ed25519 signer, source commit, full TAR,
primary runnable OCI leaf, v9 backup and no-replay SMTP WAL, renders canonical
single-file immutable-digest Compose, then seals exact evidence under a
distinct operator HMAC. Verify reopens all original witnesses without
re-running staging. An interrupted or uncertain transaction is preserved
for manual operator inspection, not automatically retried.

A success response contains only conservative booleans. No path, HMAC,
credentials, original DB values, volume names, mail identifiers or message
content may appear on stdout or in failure diagnostics. Failure returns
only a fixed refusal and exit code 71.

Mandatory CI contains eight real UID65532 networkless original Core/Rust
OCI subprocess cases for v9 full upgrade, zero-source fresh, HMAC recheck,
one-use no-repeat, wrong signer, external trust-root substitution, missing opt-in, permission refusal,
unexpected JSON and fresh/upgrade source mix. This is separate from the
actual exported OCI TAR signed-leaf integration already in stacked #504.

The CLI does not start Core or Runner, use Docker/Portainer, publish OCI,
trigger network mail, approve migration, replace a live image, or change
the old v9 YAML. Production release remains blocked on host-global v9
writer/restart freeze, independent published OCI provenance, real supervised
Core+Runner activation/rollback and SMTP uncertain-provider reconciliation.
