# One read-only signed OCI + original Docker/Compose predeployment observation

**OSS preproduction, NOT an installer, cutover, daemon or release.**

Prior v10 source proofs independently verified ephemeral Ed25519 OCI
release metadata, an on-disk OCI archive, an intentionally nonstarting
three-profile schema-2 candidate YAML, and exact original Docker v9
volume metadata. None established that **one independent host choice**
bound the same Git commit, signed manifest, physical archive bytes,
actual normalized Compose topology and original v9 volume evidence.

The new host-owned function
`scripts/v10_operator_signed_staging_preview.py` combines these checks,
**reusing their existing first-party verifiers** instead of trusting
individual JSON receipt booleans. Caller must independently supply the
exact 40-hex source commit, private Ed25519 trust policy, detached 64-byte
signature and canonical signed metadata, exact 64-hex archive SHA and
private original archive path, actual Docker Compose normalized JSON and
an ephemeral private 32-byte evidence HMAC key.

The archive is opened read-only by file descriptor with `O_NOFOLLOW`;
its parent and file must have owner-private permissions, be canonical
and non-symlinked, and the original file must have exactly one hardlink.
All archive bytes are hashed and checked against the independent digest
**and the detached Ed25519-signed digest**, with complete FD/path inode,
ownership, size, mode, ctime and mtime rechecks after reading.

The normalized Compose contract checks all three source roles:
- **fresh Core:** no original DATA/CODE/venv mount, only a new v10 DATA
  target, no mail ports/networks or provider sidecars;
- **offline upgrade:** original v9 DATA and CODE mounted read-only in a
  separate opt-in one-shot migration profile; writable v10 staging has
  a distinct volume name and original v9 metadata is verified against
  the operator-chosen Compose project;
- **isolated Runner:** plugin-private volume only, no direct original
  or Core state, no host Docker socket.

All profiles are still disabled and still have nonexistent entrypoints
and impossible-to-pull digest placeholders. For a first installation,
the function strictly rejects any legacy volume evidence; for upgrade,
it requires all three original v9 metadata records and separately
named new v10+plugin volumes. It never infers a volume name or creates
one, opens any original DB, copies original CODE, mounts a host volume,
calls a Docker command, or changes the live Portainer installation.

Result is an **ephemeral HMAC-bound observation** with
`source_data_and_code_migrated=false`,
`operator_host_writers_fenced=false`,
`operator_approved_v9_rollback_verified=false`,
`image_reference_in_compose_resolved=false`,
`production_ready=false`, `live_cutover_authorized=false`.
The HMAC is **not** a signed publisher attestation or consent token.
No unverifiable source JSON may set any production-ready flag.

Mandatory GitHub CI runs real `docker compose config --format json`,
tests the original verifier with a random disposable Ed25519 private
key and a real private on-disk archive, and exercises 34 adversarial
fresh/upgrade/source/volume/signature/rollback-scope cases. No runner
ever contacts a provider or the operator's host.

**Still required:** operator-host execution of the already CI-tested full-data+code one-use staging, hostwide
no-writer/restart fence, source+key+SMTP reviewed rollback, official
publisher/registry signing provenance, live Core/Runner egress/ingress,
explicit operator-approved deployment controller. None is granted here.

## Full original staged-install readback (second phase)

The independent preview alone does not establish that the v9 DATA+CODE
migration or rollback exists. `verify_original_v10_complete_install_bound_to_signed_preview`
runs the **actual first-party** `verify_original_v10_complete_offline_install`
again, using the original durable filesystem transaction and three
independently held original source/SMTP/adoption keys, and binds its full
readback to the signed OCI/Compose/volume preview using a distinct host
ephemeral HMAC domain. A JSON receipt or client-supplied `completed=true`
is never accepted as a substitute.

In upgrade mode, it refuses missing nine-service or encrypted-secret
parity, missing DATA+CODE rollback, unknown original plugin databases,
wrong volumes, missing SMTP Core-held WAL, or unauthorized mail replay.
In fresh mode, it rejects any phantom v9 state, legacy volume evidence,
or accepted SMTP claim. Neither mode grants live cutover or starts mail.

Two additional real nonroot **full original nine-service/eight-DB source**
OCI integration tests perform a complete one-use upgrade and a separate
fresh install before re-reading the full signed binding. The upgrade
test then tampers with the actual OCI archive bytes and verifies refusal
without changing the original source. Both are run in the existing
signed candidate OCI full migration workflow **in addition to** its
original fixed 15 one-use install tests; 34 fast synthetic/fresh/upgrade
signature/volume/mode/forgery tests remain mandatory in the separate
Docker Compose preview CI.

The source-backed scheduler adapter produces an **integer count** for
`original_historical_mail_not_requeued` (which can legitimately be zero),
not a Boolean. The release/staging bridge now checks the strict
nonnegative integer type, and includes the count inside its private HMAC.
Two additional adapter tests explicitly accept a genuine-shaped zero
count and reject a forged Boolean. These are unit-level adapter checks;
the independent full original nonroot OCI workflow performs the real
two-mode staging readback. The real OCI image is still CI-only and
the signing keys used in this proof are ephemeral test keys.
