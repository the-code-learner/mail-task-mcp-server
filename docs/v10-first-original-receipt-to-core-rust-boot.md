# v10 original one-use signed OCI / Compose HMAC receipt -> active Core+Rust

**Preproduction networkless OCI only. Not a real deployment, publisher,
cutover, v9 Portainer controller, SMTP worker or production authorizer.**

## The whole-system gap closed

The original v10 host already proved the original v9 DATA+CODE one-use
migration, verified nine services, external provider secrets, frozen original
SQLite/StoredFile rows and rollback, held original SMTP WAL; it also executed
the actual source-derived original signed JWT HTTPS/ASGI/FastMCP Core and
compiled Rust/Wasmtime Runner in one supervised PID-bound lifetime.

The offline operator CLI separately created a signed Ed25519 OCI archive,
immutable single-file Compose and owner-private one-use HMAC receipt.
Previously the original host did **not** require that exact HMAC receipt
before starting TLS. A disconnected successful installer receipt and
standalone successful Core service could be wrongly interpreted as one
integrated system.

Two new first-party components make the dependency explicit.

### Existing completed stage: attest, do not replay

`attest_v10_preexisting_completed_original_offline_install_by_host`
in `operator/v10_single_offline_handoff_bundle.py` is for the original
source-backed installation already completed by the first-party one-use
workflow. Its first operation verifies the actual signed Ed25519 release and
physical OCI TAR/leaf with independent expected source SHA, and reopens the
original completed installation, nine-service encrypted data and restore
evidence. **It never calls the mutating installer again.**

On success it creates the same immutable Compose and HMAC operator receipt
as the original one-shot assembler and reopens every witness to confirm
the identical result. Only upgrade mode is currently admitted for the
signed original-source Core host. Missing, incomplete, interrupted,
mismatched or already-attested installations fail closed without repair,
resume, staging replay or automatic mail re-send.

### Exact signed receipt is mandatory for real service ingress

`operator/v10_original_receipt_bound_core_runner_host.py` provides
`OriginalV10ReceiptBoundCoreRunnerHost` and two trusted-host factories.
The preferred canonical constructor checks the actual original first-party
install, external Ed25519 signer, OCI archive/leaf, Compose, original
source-bound HMAC and receipt BEFORE creating any private writable Core
SQLite/FileStore/Knowledge/Scheduler constructor. The compatibility
adapter for a preconstructed first-party original signed host checks the
same witnesses and refuses a different source stage or Core PID.

Every preflight independently reopens the actual HMAC receipt and signed
OCI/original-v9 backup, requires the original Core's stage and rollback
identity and compares the unique pinned HMAC, source SHA and Compose SHA.
The original Rust-child PID/signed HTTPS readiness remains the only
authority for accepting a request. After an explicitly requested clean
host shutdown the same receipt and original stage/rollback are reverified
again. A crash or uncertain stop cannot restart or promote the result.

The returned status is purposefully redacted. It cannot authorize Docker,
Portainer, public ingress, registry publish, provider mail, requeue,
automatic retry or live v9 replacement.

### Mandatory integration evidence

The original **source-built UID65532 read-only networkless OCI** runs
six new cases using the original nine-service DATA+CODE first-party
completed upgrade, actually signed OCI TAR and YAML/HMAC receipt, real
Starlette/Access JWT FastMCP over private TLS, and the compiled parent-pinned
Rust Runner: no-repeat attestation, live HTTPS/MCP clean stop, Compose
mutation refusal before listener, wrong HMAC or Ed25519 signer refusal,
and foreign job / deleted receipt refusal.

A distinct **canonical constructor** acceptance demonstrates that the
same genuine original signed HMAC and OCI bytes are physically reopened
BEFORE first-party writable Core creation, followed by actual private TLS,
signed MCP and compiled Rust child clean stop. The full source-built OCI
export also runs a **sixth real physical image TAR case**: the exported
source-commit/whole-TAR/OCI-leaf signer is used for the SAME original v9
migration receipt AND the actively serving first-party Core/Rust instance,
not two independent success dictionaries.

The separate fast workflow requires the exact source verifier calls and
no mutating installer in the read-only attestation path.

## Deployment remains blocked

- **No** independently trusted GHCR publisher attestation/registry release.
- **No** enforceable live Portainer v9 restart suppression/global writer
  freeze and post-scan race-proofed switch.
- **No** production image entrypoint activation or external operator
  transaction/cutover controller with tested orchestration rollback.
- **No** automatic SMTP uncertain-provider reconciliation or historical
  mail replay; the Core native WAL remains held.
- **No** arbitrary effectful third-party plugin sandbox admission.

The already-installed v9 stack, YAML, DATA/CODE, encryption keys, mail,
Portainer service and source repository `main` are never changed by these
tests. The approved output always retains
`production_ready=false`, `live_cutover_authorized=false`.
