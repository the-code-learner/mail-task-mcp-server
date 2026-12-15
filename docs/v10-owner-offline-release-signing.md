# Independent offline owner signing of v10 beta metadata

Preproduction only. After an independently reviewed complete CI run and
an explicitly approved immutable image upload to the separate
`ghcr.io/the-code-learner/postmaster-v10` package, transfer the exact reviewed
OCI archive and separately acquired raw registry root, runnable manifest and
config bytes to an independent network-disconnected signing host. Do not copy
an owner key to GitHub Actions, the publishing host, Core or Runner.

The owner may use their external signing process/HSM instead. The reference
command `operator/v10_owner_offline_release_signer.py` runs as UID65532,
networkless (loopback only), with the original two development flags and
PYTHONPATH=src:scripts:operator:ci. It accepts a canonical sorted compact ASCII
JSON intent (no trailing newline), its separately retained SHA256,
a distinct private 32-byte raw Ed25519 seed file, and explicit
`--explicit-offline-owner-signing`. The secret is never printed or written into
the output. Do not place a private key inside the intent, command line value,
environment, artifact or release bundle.

Exact schema fields:
- schema: postmaster.v10.preproduction.owner-offline-signing-intent.v1
- archive, release_public_key_file, release_public_key_sha256, output
- owner: image_repository, channel (beta), previous_version, sequence_floor
- version (v10.x.y-beta.n), sequence
- review_pins: expected_archive_sha256, expected_source_sha,
  expected_leaf_sha256, expected_store_id_sha256, run_id, run_attempt
- registry: root_file, runnable_file, config_file, root_sha256,
  runnable_sha256, config_sha256

All paths absolute and canonical; existing input parents and output parent
private 0700, regular single-link input files 0400 or 0600, new output absent.
The signer seed must be in a separate private directory. The supplied run and
store pins are independently reviewed, not evidence that CI succeeded.
The command re-audits the actual full OCI TAR, checks the embedded beta
version and derives its runtime configuration and ordered diffIDs. It signs
the separate local leaf manifest, registry-root v1 and v2 distribution link,
then invokes the existing canonical signature and raw-registry parity
verifiers before writing any signed output. The new output contains
offline/offline-manifest.json and offline/offline-signature.ed25519,
and publication/ with the existing exact four publisher inputs. A failure
or interruption leaves the output quarantined; never retry into that path.

The result is NOT a publication, authenticated registry transport or layer
verification, proof of workflow success, external publisher provenance, or
an installation grant. Use the existing owner-file verified publication
command to independently stream every remote layer and advance the separate
witness; use the signed offline pair for the read-only install preflight.
No legacy v9 release feed or actual deployment change is implied.
