# Postmaster v10 OSS — unified first-install and prior-version restore audit

**Development only.** This is an offline, read-only command that requires
ALL separately reviewed acceptance inputs at the same time: a fresh/upgrade
marker, complete original two-volume backup, externally anchored manifest
SHA-256, full logical SQLite/credential/blob integrity, future nonroot
container file access and private Portainer environment equivalence.

For a new Postmaster installation with no legacy data:

```sh
python scripts/v10_install_preflight.py --fresh \
  --staged /isolated/v10-fresh --candidate-env /secure/v10.env \
  --runtime-uid 10001
```

For an existing v9 installation after offline snapshot and staging:

```sh
python scripts/v10_install_preflight.py --upgrade \
  --staged /isolated/v10-staging \
  --original-backup /isolated/offline-v9-backup \
  --backup-manifest-sha256 PINNED_64_CHAR_SHA256 \
  --old-private-env /secure/old-postmaster.env \
  --candidate-env /secure/new-v10.env --runtime-uid 10001
```

Both invocations refuse mislabelled sources, missing keys, mismatched
external settings, corrupted blobs, SQLite record drift and incorrect
container ownership. Neither is allowed to set a deploy-success flag.
Every successful report explicitly says
`live_cutover_authorized=false`, `candidate_test_only=true`.

**Next work before actual install:** verified v10 OCI runtime, declared
startup entrypoint gate, fresh schema construction, restore against real
v9 fixtures/keys under a separate OCI test container, network and Portainer
permission proof, email scheduler/SMTP idempotency, external secret mounts,
cgroup sandbox and deployment controller safe rollback. Keep the old v9
YAML and all source volumes unchanged until separate acceptance.

An offline pass is NOT a guarantee that every external provider, email
account, secret-manager field, scheduled job or live Portainer installation
will behave correctly. The explicit test-only status prevents such claims.

## Opt-in strict ORIGINAL four-store / two-key gate

For v9.8-era sources with the complete original FileStore, SchedulerEngine,
EmailAnalyticsStore+LinkTrackingStore+GenericTrackedLinkStoreV983 and
MailAccountStore schemas present, add the flag --strict-four-store to the
offline upgrade command above. The stricter mode verifies more than
the legacy v3 staging inventory:

- The source DB and crypto-key SHA-256 pins are derived **only** from the
  backup_manifest records in the existing **externally pinned v3 backup
  manifest**. They are never inferred from the proposed target or a
  rehashed target snapshot.
- All original SQLite tables, original column values and row storage classes
  are compared against the proposed stage. Account IDs, disabled historical
  entries, default account, encrypted IMAP/SMTP ciphertext, mail job
  idempotency, exact tracked-file incarnation links and all stored binary
  blobs must survive.
- Both original and staged account Fernet keys decrypt the original and
  target account records correctly. Both raw binary tracking HMAC keys
  remain literally equal, including boundary whitespace.
- Every retry-eligible pending mail job still binds to the same **enabled**
  original sender account. An in-doubt SMTP handoff cannot be retried.
- The verifier still checks data/code backup inventories, POSIX ownership,
  the private external environment and requires a separate old-v9 rollback
  rehearsal. It does NOT run the candidate or start mail/worker threads.

The command's result reports strict_four_store_source_pinned=true and
the number of verified accounts/records, but never a credential, customer
email address, customer filename, raw key or private source path. When the
flag is omitted the result explicitly reports
requires_strict_four_store_or_versioned_legacy_adapter=true, **not** an
unqualified full-original-state guarantee. Older archives, missing legacy
tables, or account/analytics stores configured beneath the original code
volume require separately reviewed migration adapters. The strict mode is
intentionally fail-closed rather than synthesizing blank stores.

The fresh-install command MUST NOT accept the strict old-v9 migration flag;
a new user has no v9 secrets to migrate. **Even a successful strict upgrade
report always sets live_cutover_authorized=false**. Before installing v10 on
the actual machine, full signed-OCI Core/Runner health and every other legacy
state class must be proven, including external Portainer secret mounts,
knowledge/memory/skills/projects, plugin storage, preserved code artifacts,
rollback trust anchors and service side-effect isolation.

## Strict FIVE-store original memory/skill migration audit

The opt-in `--strict-five-store` upgrade flag extends all previous V3 manifest-pinned FOUR-store proofs (FileStore, scheduler, analytics/tracking, encrypted mail accounts, original Fernet and binary HMAC keys) with the **original v9 KnowledgeStore and KnowledgeScopeStore database**, identified by `CONTEXT_DB_PATH`. Its actual v9 default is `/data/knowledge.db`; custom locations under `/data` must be explicitly present in the old Portainer environment, copied and pinned by the original V3 backup manifest.

Both the original and the staged knowledge snapshots must exist as separate WAL-consistent, fully checkpointed original files: missing historical knowledge, missing scope/FTS5 schema, source alterations or uncheckpointed WAL **deny** rather than creating a blank store. Legacy knowledge paths in the old code volume, or old v7/v8 versions lacking the required v9.6+ knowledge/secondary scope schema, require separate reviewed version-specific adapters. No blind migration from an empty v10 default is ever certified.

The fifth-store proof preserves every original memory and skill, including disabled records, content, priorities, owner and project assignment, primary and secondary project scopes, tags, full revision and audit history, all FTS5 content and internal index/shadow tables, raw embedding BLOB values and model metadata, and SQLite AUTOINCREMENT sequence floors. An operator-provided externally pinned V3 manifest hash is mandatory. The target never decides its own source fingerprint.

On a real offline isolated archive, the preflight invocation adds `--strict-five-store` to the existing `--upgrade --original-backup ... --backup-manifest-sha256 ... --staged ... --old-private-env ... --candidate-env ... --runtime-uid ...` command. The five-store flag **implies** all four-store crypto and scheduler/tracking proofs; it does not require the separate four-store flag. The report includes only non-sensitive counts and `strict_five_store_source_pinned=true`; if omitted it explicitly sets `requires_strict_five_store_or_versioned_legacy_adapter=true` even when four-store verification was green.

Even when every strict-five-stage probe succeeds, the output continues to set `live_cutover_authorized=false`, `requires_real_v10_runtime_test=true`, `requires_portainer_cutover_and_rollback_proof=true` and `requires_external_secret_mount_audit=true`. No actual v9 machine, encrypted live credentials, SMTP provider or production volume is modified. Required remaining work includes verifying all other persisted v9 state, live mail/scheduler/tracking startup fencing, actual plugin Runner restrictions and an OCI release with independently authenticated rollback/provenance.

## Strict EIGHT-store source-pinned legacy user mail/contacts/preferences gate

Add `--strict-eight-store` to the opt-in v10 **offline `--upgrade`** preflight to require all previous original five-store V3 manifest parity guarantees AND exact additional state:

- The actual original v9.6.3 `MailboxCacheStore` SQLite (default `MAILBOX_CACHE_DB_PATH=/data/mailbox_cache.db`): every original mailbox role/flag and UIDVALIDITY, all cached RFC5322 `raw_bytes`, header bodies, parsed body text/HTML, seen/unread state, resource bodies, blocked remote URL metadata/classification, schema/meta, raw typed SQLite row and AUTOINCREMENT floor.
- The original v9.8.4 instance-global `ContactBook` SQLite at `/data/contacts-v984.db`: all saved AND ignored contacts, owner/project/source account metadata, notes and timestamps. `ignored` entries must NEVER be recreated as `saved` or deleted during migration. The old class has a literal default path rather than a declared environment-backed alternative; a custom injected source path needs a versioned operator adapter.
- The original v9.9 `TrackingApprovalStore` SQLite at `/data/tracking-approvals-v990.db`: exact one-use tracking-disabled intent hashes, operation, creation/expiry and **consumed_at** values (a spent approval may not become reusable). The original constructor has a literal default path and alternate programmatic path injection needs an explicit adapter.
- The literal original unsubscribe HMAC secret at `UNSUBSCRIBE_KEY_PATH` (v9 default `/data/unsubscribe.key`). Old and staged private 0600 key inode bytes must remain **identical**, including meaningful boundary whitespace and trailing newlines, rather than silently rotating tokens or normalizing the key.

The original SHA-256 values come EXCLUSIVELY from the independently pinned complete two-volume v3 backup manifest. Each original/staged SQLite database is independently integrity+foreign-key validated, checked for expected ORIGINAL schema, compared for **every** original typed row, original column and AUTOINCREMENT floor, and checked again before returning. The verifier never instantiates a legacy mutating writer; restore tests run those actual v9 APIs only against a third disposable clone. Missing original stores, non-default external paths, uncheckpointed WAL, deleted raw email bodies or tracking-disabled consent changes deny, not silently convert to empty state. Older v7/v8 versions lacking these historical stores require separate version-specific adapters, not invented empty rows.

An eight-store flag automatically implies complete original four-store encrypted mail/tracking/FileStore/scheduler key parity and the fifth knowledge/skills/FTS/embedding proof. If the flag is not present, `requires_strict_eight_store_or_versioned_legacy_adapter=true` is returned, even if all previous five stores were green. Fresh installation rejects all upgrade-only strict flags. Reports contain only item counts and always set `live_cutover_authorized=false`, `requires_external_secret_mount_audit=true`, and `requires_real_v10_runtime_test=true`. A strict eight-store green result is NOT complete-v9 inventory proof (legacy recipient suppression, plugin state, mailbox external provider, other files/credentials still need versioned checks), network/OCI confinement, safe rollback, real SMTP delivery testing, or release permission.

## Strict NINE-service original recipient/SMTP reliability proof (eight physical stores)

`--strict-nine-service` is the strongest current optional developer-only `--upgrade` preflight. It **implies** the entire externally pinned V3 manifest strict-eight-store proof, including MailAccounts/Fernet/Tracking HMAC, FileStore, scheduled mail, KnowledgeStore/FTS, MailboxCache raw email bodies, ignored contacts, one-use tracking approvals and unsubscribe key. It then verifies the **ninth actual original in-process first-party service**, `ReliabilityStore`, which shares the existing original `EMAIL_ANALYTICS_DB_PATH` SQLite file. Nine services does NOT mean nine independent database files.

`scripts/v10_strict_nine_service_preflight.py` uses a source SHA exclusively from the independently pinned complete original V3 backup manifest. It runs original and stage `audit_original_frozen_reliability_v10` on two separately frozen WAL-consistent snapshots, before releasing a redacted report. It requires the complete actual v9.5+ ReliabilityStore schema and guarantees that active unsubscribe, hard/soft bounce and manual suppression records have matching original action history; a previously manually unsuppressed recipient retains the unsuppress event; `soft_bounce_count` and delivery attempt numbers are valid; source reply/DSN history is structurally correct; and the same exact already-sent SMTP operation/recipient/message/idempotency tuple cannot be duplicated. The previous eight-store verifier still compares every original typed SQLite row and sequence floor.

An originally pinned but semantically corrupt source is **not** certified simply because its stage matches byte-for-byte: actual full-V3 tests deliberately snapshot an original pre-existing inconsistent suppression state or duplicate `sent` attempt with a correct valid manifest and require rejection. A missing original ReliabilityStore (older v8 schema) needs a reviewed, version-specific adapter, **not** an empty replacement that could re-mail an unsubscribed recipient.

The CLI report contains non-sensitive fields `strict_nine_service_source_pinned`, `strict_nine_service_active_suppressions`, `strict_nine_service_suppression_history_events`, `strict_nine_service_already_sent_smtp_attempts`, and `strict_nine_service_original_reliability_sha256`. Without this opt-in flag, `requires_strict_nine_service_or_versioned_legacy_adapter=true` is always emitted even when eight stores pass. `--fresh` rejects the flag. Successful ninth-service preflight **still** returns `live_cutover_authorized=false`, `requires_real_v10_runtime_test=true`, `requires_external_secret_mount_audit=true`, and `requires_portainer_cutover_and_rollback_proof=true`.

CI tests only complete disposable two-volume v9 archives, separate stage/rollback clones and genuine original `ReliabilityStore` user-data writers. It invokes no SMTP/IMAP/network or live server process. This protects losslessness and recipient semantics; real Core/Runner OS confinement, source signed provenance, actual host launch/rollback and complete version adapters remain mandatory before the user's real-machine testing.

## Strict source SQLite/secret inventory sentinel (beyond nine known original services)

Even when all previously pinned **eight original persistent SQLite databases and nine first-party service groups** are verified, an older v9 installation might contain unknown plugin CRM, mail-processing or task databases and private signing/encryption keys in either original `data` OR `code` volume. The original complete V3 backup already captures those files byte-for-byte, but **a physical copy alone does not establish that the v10 plugin understands their original schema or still has the same cryptographic identity**.

The opt-in `--strict-original-db-secret-inventory` flag extends the already complete `--strict-nine-service` audit. `scripts/v10_original_db_secret_inventory_gate.py` loads the **independently SHA-pinned original full V3 backup manifest** from both volumes and explicitly reconciles all eight original known SQLite paths (the original configured FileStore, Scheduler, Analytics/Tracking+Reliability, encrypted MailAccounts, KnowledgeStore, MailboxCache, Contacts and one-use TrackingApproval ledger) and three original exact key files (Fernet mail accounts, binary tracking HMAC and unsubscribe HMAC). The six configurable database and three configurable key paths are resolved only from the original private Portainer environment: **never inferred from the candidate itself**.

Every original V3 record is enumerated with a bounded 200,000-record budget. A database in `code` or `data` not among those eight known original source locations, or an unclassified `.key`, `.pem`, `.p12`, `.pfx`, `.env`, `.env.*`, `.credentials` or `.secret` file, immediately blocks automatic migration and requires a **reviewed versioned extension/plugin adapter**. It also examines the first 16 bytes of original non-FileStore source files to detect genuine `SQLite format 3\x00` databases disguised with non-SQLite extensions such as `.cache`/`.dat`. Already verified user-uploaded FileStore blobs under their configured `files/blobs` root are correctly excluded from this active-plugin-store heuristic.

The entire original directory/code tree, xattrs, symlinks, original bytes and stage remains protected by `verify_upgrade_stage`, independent of the per-service semantic validators. The sentinel returns only aggregate original SQLite/secret/file counts and an anchored evidence SHA, never original paths, account email addresses, secret contents or customer project names. It **does not silently delete, rotate, initialize or migrate any unknown plugin state**. A full valid V3 backup with one original plugin CRM SQLite or key copied correctly to stage must still be rejected from automatic v10 release admission. CLI usage is the existing complete `--upgrade --original-backup ... --backup-manifest-sha256 ... --staged ... --old-private-env ... --candidate-env ... --runtime-uid ...`, plus `--strict-original-db-secret-inventory`.

**Precisely bounded proof:** this sentinel covers database files and recognizable secret-file path patterns, NOT arbitrary opaque plugin files (for example custom `.json`/binary containers without known signatures), all externally mounted Portainer secrets, unrecognized remote SaaS credentials, or signed plugin schema compatibility. Such files remain physically preserved by the V3 manifest but their real application semantics still demand **complete plugin/opaque state adapters**; the result therefore keeps `requires_any_other_plugin_or_opaque_state_adapter=true`, `requires_independently_reviewed_oci_and_live_rollback=true`, `live_cutover_authorized=false`. Without the new flag, the unified preflight sets `requires_strict_original_db_secret_inventory_or_plugin_adapter=true`. An original-v9 source with missing legacy databases, versioned schema differences, extra plugin databases or unowned secrets cannot be silently certified. No test or deployment runs on the real v9 machine.
