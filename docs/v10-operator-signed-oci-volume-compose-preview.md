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
key and a real private on-disk archive, and exercises 29 adversarial
fresh/upgrade/source/volume/signature/rollback-scope cases. No runner
ever contacts a provider or the operator's host.

**Still required:** first-party full-data+code one-use staging, hostwide
no-writer/restart fence, source+key+SMTP reviewed rollback, official
publisher/registry signing provenance, live Core/Runner egress/ingress,
explicit operator-approved deployment controller. None is granted here.
