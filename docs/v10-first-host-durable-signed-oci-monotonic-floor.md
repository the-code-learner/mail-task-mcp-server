# v10 — private FULL-WAL monotonic release admission, original OCI CI only

**OSS DRAFT, NO user installation, source v9 volume, SMTP/IMAP, registry, release or Portainer access.** Stacked after #366 crash/rollback and #365 actual original signed OCI archive byte identity.

A detached Ed25519 signature plus exact image digest protects authenticity of a given release, but the prior verifier only checked an externally supplied monotonic sequence floor *in memory*. A new process could otherwise reuse a stale host policy if no independent persistent sequence is available.

The new original `ci/v10_monotonic_signed_oci_ledger.py` enforces:

1. Verify the **original complete Docker-save/OCI TAR**, source Git SHA, immutable primary executable OCI image-manifest leaf digest and ephemeral detached host-approved Ed25519 signature using the existing **same** coupled verifier. A JSON receipt alone is not evidence; invalid signatures/archives do not open or mutate the ledger.
2. Require an explicitly opted-in, pre-existing, private `0700` owned disposable **/tmp** root. The first ledger is only created with a separate explicit initialization flag; without it, a missing ledger fails closed. Never accept a symlink/nonregular database, different owner or mode more open than `0600`.
3. Persist one scope per independent v10 channel in actual SQLite `journal_mode=WAL` and `synchronous=FULL`, under a real `BEGIN IMMEDIATE` transaction. HMAC-SHA256 with a separate **32-byte host-only** test integrity secret covers exact source, image ref, archive digest, owner signing-key digest, release version and release sequence. No private signing keys, mail metadata, recipients, tokens, message bodies or credentials are stored.
4. Reject any validly signed repeated or lower sequence/version, swapped host HMAC, directly modified database, changed publisher public key or missing original state. Two actual Linux OS processes racing with the same signed release must yield precisely **one winner**. Separate real child process exits after FULL commit and another process independently verifies the next release.

Sixteen original signed OCI and real OS-process adversarial tests are mandatory inside the reimported, original source-revision-pinned, readonly, nonroot, `network=none` CPython3.12/Wasmtime image. No host binds/volumes/ports or external credentials. Seven independent host source/wiring audits prove the new CI mode cannot be skipped.

**Critical limitation:** this is a *local* persistence and replay-fence proof. A hostile operator with the ability to replace both the SQLite database and an older valid HMAC-sealed snapshot could still roll back the local floor. Production needs an **external** TPM/KMS/server monotonic witness and its own secure key lifecycle. The fresh initialization flag is test-only and cannot authorize an operator rollout. A correct local signed OCI archive digest also does not prove registry publisher provenance.

All results explicitly retain `external_monotonic_witness_verified=false`, `publisher_registry_provenance_verified=false`, `production_ready=false`, `live_cutover_authorized=false`. Actual installable v10 Core + multi-service Runner/Ingress/Egress, real source migration and reversible operator cutover are not implemented by this PR.
