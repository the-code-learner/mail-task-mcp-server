# v10 operator: one original one-use installation + actual signed OCI + single Compose bundle

**Preproduction ONLY — this bundle cannot authorize production migration.**

## Formerly disconnected operations

The source already contained verified but separately callable components:

- Original v9 nine-service DATA+CODE, encrypted secrets, pending SMTP
  FULL-WAL hold and rollback `complete_original_v10_offline_install`.
- Independently pinned owner Ed25519 release identity, source commit and
  complete archived OCI manifest/config/layers SHA verification.
- Signed release and original stage binding reverified by the trusted host
  `verify_original_v10_complete_install_bound_to_signed_preview`.
- A canonical single-file YAML/Compose with immutable signed image digest
  and physically inspected original v9 Docker volumes (or no v9 mounts
  in an actual first install).

`operator/v10_single_offline_handoff_bundle.py` now combines these
**in ONE operator call and re-verifiable HMAC receipt**:

1. Validate the completely disjoint original vs fresh mode arguments,
   private output destination, externally held unique 32-byte host
   evidence key and one-use nonexistent receipt and Compose files.
2. Authenticate Ed25519 manifest, actual source Git SHA, complete OCI TAR,
   original signed primary OCI leaf and live Docker-volume inspection
   **BEFORE any original candidate SQLite is created**.
3. Execute exactly ONE complete original first-party install or upgrade;
   any interrupted attempt remains for manual review and is never retried
   automatically.
4. Reopen original DATA+CODE, rollback, secrets, pending held SMTP WAL,
   private stage and signed OCI/Compose preview using the original
   first-party readback verifier (not a caller-generated status flag).
5. Render one actual canonical Compose document under an exclusive
   owner-private 0700 directory and owner-only 0600 file, with the same
   signed image digest; default profiles remain OFF, Core and migration
   runtime roles still refuse activation.
6. Reverify the signed release and entire actual source stage a SECOND
   time after writing Compose, then store one exclusive 0600 HMAC
   release/installation/Compose receipt binding signed manifest SHA,
   OCI archive SHA, exact image ref, original stage signed witness,
   original held-mail count and final Compose SHA256.
7. The independent `verify_v10_one_use_signed_offline_handoff_bundle`
   checks that receipt HMAC, source reverify, signed Ed25519 OCI archive,
   exact physical read-only Compose file SHA and source/rollback witness
   still match after any process restart. No original SQLite is opened
   by the operator unless the first-party verifier is explicitly called.

A missing receipt, a replayed stage, a forged release, a moved signed
archive, tampered YAML, wrong original v9 backup, wrong operator host
key or fresh/upgrade source mix must be refused.

The full OCI test suite uses real Linux UID65532, genuine synthetic
original nine-service DATA+CODE/rollback/no-send SQLite, a real
cryptography Ed25519 signer, a genuine OCI-layout TAR (not a mock
receipt), and seven positive/negative integration tests. It imports the
operator source by a **readonly** GitHub Actions source mount; the test
container has `--network=none`, readonly rootfs, no Docker socket or
user v9 volume, and no outbound provider calls.

## Why this remains nondeployable

The signed material describes ONLY a candidate and has
`production_ready=false`, `live_cutover_authorized=false`,
`operator_v9_restart_and_global_writer_fence_proved=false`,
`actual_Core_Rust_lifetime_started=false`,
`publisher_registry_provenance_verified=false`. There is NO Docker
compose create/start, host Portainer stack replacement, registry
push, auto-update, SMTP replay or plugin side effect.

#130 still requires a genuine operator-authorized host-global stop /
restart suppression, independent off-host custody, actual Core+Runner
stable service entrypoint with supervised rollback, separate v10 GHCR
publisher and full owner-approved cutover. This code never touches
`main` or installed v9; it is a stage+release handoff building block,
NOT the completion of production deployment.
