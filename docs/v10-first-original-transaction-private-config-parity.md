# Original v10: transaction + secret and runtime environment admission

**OSS PREPRODUCTION DRAFT**, stacked on #373's source-backed
offline v10 first install and original v9 DATA+CODE upgrade with
independent full v9 rollback clone. No live v9 machine, provider
secrets, mail, Portainer, external network or release changes.

## Gap closed

The new #373 original offline controller provides actual atomic
one-winner stage/restore creation and a private fsynced journal.
But a byte-identical old DATA+CODE copy alone is **not proof** that
the replacement v10 application can decrypt accounts, locate
its original SQLite/file stores, keep its same SMTP/IMAP provider,
preserve original private runtime secrets and safely treat
existing queued email jobs.

These additional source-backed checks already existed in
`scripts/v10_install_preflight.py`, but were not connected
to a **single durable transaction's verified state**. A future
operator must not bypass that union by invoking a staging command
and treating its source hash as permission to switch servers.

## New read-only first-party acceptance stage

`scripts/v10_offline_transactional_candidate_acceptance.py`
exposes `audit_original_offline_candidate_configuration`.

- Reopens and **reverifies every private journal checkpoint** and original
  full DATA+CODE staged copy, plus separate lossless v9 rollback copy
  (with external backup pin), BEFORE any configuration analysis.
- Requires original already-validated nonroot runtime UID.
- Accepts fresh or prior-version upgrade explicitly; refuses
  mixing a fresh stage with legacy configuration or mistaking
  a v9 upgrade for a clean install.
- Validates both old private v9 and candidate v10 environment files
  as **independently owned mode-0600 regular files** under an
  owned mode-0700 /tmp private directory. No symlink or
  source-parent aliases. The old and candidate files must differ.
- Hashes private env bytes **only internally**, pins their file identities\n  and refuses hardlink aliases before invoking
  original `preflight_upgrade` or `preflight_fresh`.
  Never emits environment values, env hashes, filenames or secrets.
- Calls the **existing original source-backed strict audit** over
  the exact v10 stage from the transaction. This checks:
  application accounts/secret decryptability, original DB SQLite
  content and modes, configured file and key path parity,
  original private SMTP/IMAP/Access settings and passwords,
  state path mapping, legacy scheduled mail handoff and
  separate verified v9 rollback rehearsal.
- On upgrade, the source audit still explicitly refuses missing
  versioned legacy scheduler adapters, unverified referenced paths
  and already-due mail that cannot safely be deduplicated.
  The extra wrapper **does not** bypass these source rejections.
- On success, rechecks **every private journal checkpoint,
  entire original source-backed stage and v9 rollback again**,
  and rehashes the original/candidate private env files
  to detect concurrent mutation during the audit.
- Every exception or failure is mapped to **one fixed, redacted
  error**, never leaks sensitive provider values, filenames,
  key paths, SQL row content, or JWT/password contents.
- A successful acceptance receipt is still **candidate
  test-only** and states `requires_final_versioned_mail_adapter_or_strict_original_inventory=true`
  for an unpromoted upgrade; it cannot start an external worker,
  publish a port, install plugins or authorize migration.

## Required real tests

**Eleven mandatory zero-skip actual original source-backed OCI cases**:

1. Full original v9→v10 staged DATA+CODE, identical external
   passwords/config and separate v9 restore with configured
   SQLite and encrypted account decryptability.
2. Genuine fresh v10 stage with no phantom prior v9 recovery.
3. Changed candidate mail password denied; no secret in message.
4. Changed IMAP host or scheduled-job DB path denied.
5. World-readable or symlinked private candidate environment denied.\n6. Hardlinked secret file alias (including same-inode old/new) denied.
7. Original encrypted data/key changed after staging denied.
8. Extra file inside restored v9 code tree denied.
9. Wrong runtime UID and externally pinned backup digest denied.
10. Same old and candidate private file or unreadable old env denied.
11. Mixed origin and deleted rollback original SQLite denied.

Eight independent source gates bind these tests to existing
`v10_install_preflight` and `v10_offline_transactional_candidate_controller`,
strict external/private env rules, no secret echo, and the original
source-built nonroot OCI. All previous original Core/Runner/pidfd/PDEATHSIG,
signed image, SMTP no-replay, five-stage Compose, migration and rollback
regressions remain mandatory.

## No real operator authorization

This is **read-only acceptance of synthetic v9 fixtures in OCI**,
not a production installer and not final proof of all real v9 stores
or provider credentials. It does NOT run real outgoing mail,
public Access/JWKS ingress or complete production plugin installation.
Source-backed mail handoff can require a dedicated adapter,
which is not bypassed. All acceptance reports retain
`production_ready=false`, `full_v10_daemon_operational=false`,
`live_cutover_authorized=false`. The current Postmaster v9
machine remains completely untouched.
