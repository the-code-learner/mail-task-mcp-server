# v10 signed OCI archive → immutable-image single-file Compose plan

**Preproduction operator review ONLY. Do NOT pass this output to Portainer
or `docker compose up` on any existing installation.**

## Actual gap closed

The original v10 candidate YAML deliberately contained
`REPLACE_WITH_VERIFIED_IMAGE_DIGEST` and
`/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN`.
Those do not demonstrate that the OCI archive, the owner-signed detached
Ed25519 release and the runtime boot command all refer to **the same
reviewed image bytes**.

`operator/v10_signed_runtime_compose_materializer.py` now produces a
private, deterministic single-file Compose review artifact with those
references replaced **only after independent verification**:

1. Verify the detached Ed25519 signature with the existing **operator-
   provisioned trusted public key** and monotonic release sequence.
2. Rehash and parse the exact local signed Docker-save OCI archive,
   including each layer and config, the actual rootfs/entrypoint/source SHA,
   amd64/nonroot user, no exposed ports and no embedded SMTP/cloud tokens.
   The signed release's OCI primary manifest digest must **match the real
   archived OCI leaf**, not a caller's string.
3. For an original v9 upgrade, audit all **three** actual v9 Docker named
   volume IDs/compose project labels/physical inodes (DATA, CODE, venv)
   against a separately supplied inspection; reject unknown aliases,
   reused new-volume names or cross-project source. Only original DATA
   and CODE are ever visible in the **separate** migration service,
   read-only. Original venv remains isolated and unused.
4. For a truly fresh install, remove the entire original legacy migration
   service and all original volume references: only **new** v10 and plugin
   volumes are declared.
5. Produce exactly one canonical JSON document, valid YAML 1.2 and
   Docker Compose configuration, in a newly exclusive-created owner-only
   0600 output file under a 0700 private directory. Fsync and rehash the
   file; never overwrite, follow symlinks, write directly into Portainer,
   upload, run, start or publish an image.

The source is a strongly audited inert Compose template, not an arbitrary
operator-supplied service definition. Reject unknown Docker service fields
such as `volumes_from`, `cap_add` or hidden privilege extensions; preserve
`read_only`, `network_mode: none`, `cap_drop: [ALL]`,
`no-new-privileges`, nonroot UID65532, `pull_policy: never`, no
ingress ports or restart, and explicit original/new volume separation.

**One actual image, two roles:** core and offline-migration are both
sourced from the same signed image digest and the source-baked Python
entrypoint added by #498. The generated Compose clears any inherited
base-image CMD and explicitly sets `--core` or `--offline-migration`.
Both service roles still **refuse start** until the trusted operator
cutover controller and global v9 writer/restart freeze are proven. No
operational daemon or email sending is claimed.

## Mandatory independent evidence

The standalone Linux UID65532 fast CI uses the original *real* tiny
Docker-save OCI-layout TAR factory, real Ed25519 signer, original signed
image-pair verifier and actual stat-backed three-volume inspection. Its
13 tests cover fresh/upgrade render, malicious service keys, corrupted
archive, foreign signatures, stale release sequences, wrong OCI digest,
volume-project aliasing, symlink/overwrite denial and no v9 leakage.

The signed source-compiled full Core+Rust OCI image and all original
rollback/SMTP/Wasmtime gates remain separately mandatory in #498. A valid
preview is not a registry publisher attestation; new volume nonexistence,
independent off-host custody, actual first-party Core startup, v9 global
stop/restart and production cutover are still unproven.

The canonical shipping candidate `postmaster-mcp-v10.candidate.yml`
remains deliberately unchanged and nondeployable. No main/v9 source,
Portainer, real user DATA+CODE, operator credentials, SSH or release
registry is accessed by these tests.
