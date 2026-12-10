# One complete original Postmaster v10 offline install/admission workflow

**OSS PREPRODUCTION / DRAFT ONLY. No running-v9 migration, Portainer,
external ingress, SMTP, release, upload, cutover, rollback on a real
machine or production readiness claim is implemented here.**

This directly coordinates and verifies, as ONE durable original
transaction, the first-party modules developed in #373–#376 and
all earlier source-pinned original V3/Ed25519/Core+Runner controls.

## Before: individually safe commands, unsafe incomplete orchestration

A user or automated installer could previously invoke original
`stage_verified_upgrade`, then privately inspect credentials and
mail, then make an assumption that all steps succeeded. A crash
between those commands or an incorrect stale source pin could
leave an otherwise valid DATA copy with missing external config,
unknown original v9 plugin secrets, an unaudited SMTP replay
hazard, or no verified original v9 CODE+DATA rollback.

## New real one-call workflow

`scripts/v10_original_complete_offline_install_workflow.py`
provides:

- `complete_original_v10_offline_install(workspace,job_id,mode=...)`
- `verify_original_v10_complete_offline_install(...)`

**Both run against disposable, nonroot, owned, private direct /tmp
fixtures, without Docker socket, `/data`, providers, host secrets,
non-loopback interfaces, real v9 mounts or mail workers.**

### Prior-version upgrade (`mode="upgrade"`)

1. **Independently pinned original FULL V3 v9 DATA+CODE** backup,
   original encrypted account keys, SQLite WAL-consistent snapshots,
   stored files, tracking, knowledge/projects, release preferences,
   empty directories, modes, symlinks, xattrs and all other original
   data. One-winner immutable `job_id` directory and fsynced
   `claim/stage/restore/verified` journal via original #373.
2. Actual verified **disjoint, complete original v9 rollback clone**.
   No in-place overwrite, destructive cleanup, automatic promotion,
   restart or fallback. A crash quarantines the one-use job.
3. **Private v9→v10 environment parity and encrypted-account
   decryptability**, configured SMTP/IMAP/Access credentials and
   state paths, externally owned 0600 files, exact Linux runtime
   UID, repeated transaction readback via original #374.
4. **Strict original nine-service semantic and unknown plugin-store
   inventory** via first-party
   `audit_strict_original_db_secret_inventory_v10`; all eight
   original known SQLite stores and three original secret containers
   must be classified. Unknown old plugin database/secret or changed
   original state triggers review rather than silent data loss.
5. The ORIGINAL v9 scheduled-mail × ReliabilityStore replay fence:
   original `scheduled-<job_id>` runtime idempotency, independent
   composer key, claims/SMTP attempts, latest frozen To/Cc/Bcc
   suppression and owner approval, from verified source.
6. Existing #375 **HMAC-authenticated v10 no-send archive**, all
   original mail statuses accounted for, future/past-due/paused/
   waiting-approval held, completed/failed/cancelled preserved
   without requeue.
7. Existing #376 **REAL first-party Core SMTP FULL-WAL** adoption,
   source and generation bound `held` only, zero attempts, no
   owner approval invented, no send, with independent HMAC
   authenticated one-use adoption witness.
8. **Re-run all original source/rollback, external private config,
   strict nine-service, no-send and real Core WAL verifiers**.
   Only THEN write an independent third-key HMAC-sealed private
   0600 fsynced `candidate-v10/v10-offline-complete-admission/
   complete.v1.json`. All previous independent witness files
   and journal rows must match; no shortcuts or implicit resume.
9. Readback opens and re-verifies EVERY original source, every
   actual private environment inode and HMAC, every Core SMTP WAL
   row/event chain, original full v9 rollback, and last admission
   file. Only a fixed redacted no-cutover receipt is returned.
   No raw passwords, email addresses, mail bodies, original job
   identifiers, secret paths or unkeyed hashes of credentials
   are returned.

Three **different independent host 32-byte HMAC keys** are mandatory:
original no-send ledger key, original Core-WAL adoption witness key,
and original complete-install receipt key. Private configuration
hashes and file identities are only included **inside a keyed
HMAC**, not published as unkeyed digests.

### New installation (`mode="fresh"`)

The same one-entrypoint controller explicitly selects the original
`prepare_fresh` source. It creates only the original pristine
install marker in a new private v10 DATA root, runs original
`preflight_fresh` and configured state path/UID controls,
and seals the transaction with the third host key. It REJECTS
every v9 backup, old environment, no-send source key, Core
adoption key or generation, and insists that no v9 rollback,
old mail or Core WAL was invented. The operator's existing
v9 can never be mistaken for a fresh install.

## Safe staging paths

#375 originally used only direct ephemeral
`/tmp/postmaster-v10-mail-adapter-ci-*/candidate-v10`
sources. The adapter now ALSO recognizes exactly
`/tmp/postmaster-v10-offline-ci-*/<validated-job>/candidate-v10`
to accept the SAME independently source-verified original
transaction. It still requires a genuine source SHA pinned
full original backup and source-stage readback, nonroot
CI flags, private files, loopback-only kernel interfaces,
no Docker socket/real data/external credentials. No arbitrary
parent paths are permitted.

## Mandatory independent evidence

**15 zero-skip actual original first-party nonroot OCI tests**:

- One genuine V3 nine-service v9→v10 full DATA+CODE, all known
  original database/key inventory, own/private external
  environment, independent complete v9 restore, HMAC
  no-send ledger and actual original Core SMTP FULL-WAL
  held row in ONE call with complete readback.
- Reopened Core journal, original replay identities, no
  SMTP attempt, plaintext/recipient redaction.
- Byte-identical v9 scheduler source and original rollback.
- Idempotence refusal (same one-use job cannot rerun).
- Wrong independently pinned backup SHA denied before job creation.
- Changed private SMTP/IMAP candidate config fails and
  quarantines the incomplete staged job.
- NEW unknown original plugin SQLite preserved in the full
  V3 archive BUT refuses admission before any mail import.
- Modified original staged scheduler denied despite final
  HMAC receipt; modified original v9 code rollback denied.
- Forged final HMAC receipt, changed runtime generation,
  wrong host HMAC, world-readable private environment denied.
- Forged original Core WAL status denied without SMTP.
- Truly new fresh installation no v9 source/rollback/mail.
- Two independent real Linux processes race for the same
  complete v9 upgrade, exactly one wins and is verifiable.
- REAL kernel SIGKILL **after successful Core WAL adoption
  but before complete-install witness**, refuses readback
  and replay of the already claimed job, all source data
  remains unchanged.

**Nine fast source gates** enforce original source function
reuse, exact phase order, strict unknown plugin/secret denial,
three independent keys, one-use fd+directory fsync and
mandatory actual zero-skip nonroot OCI tests. Every CI
container is signed/reimported original Git source, read-only
root, `network=none`, UID65532, zero host mounts/ports and
disposable /tmp. All previous original Core/Runner/SMTP,
WebUI signed owner, WIT Rust and real five-container Compose
upgrade/fresh/rollback regressions remain mandatory.

## Deployment boundary

This creates one **complete offline candidate acceptance**, NOT
an installed v10. The entire production Core/service host,
full plugin system with actual permissions, actual configured
operator volumes, external Access/JWKS, provider egress,
true scheduler release after signed owner review, safe phased
Compose deployment, release feed and separately witnessed
anti-rollback still need to be completed. All results say:
`owner_explicitly_authorized_active_mail=false`,
`automatic_delivery_allowed=false`,
`full_v10_daemon_operational=false`,
`production_ready=false`, `live_cutover_authorized=false`.

Do not stop or change Postmaster v9 on the operator's machine.
