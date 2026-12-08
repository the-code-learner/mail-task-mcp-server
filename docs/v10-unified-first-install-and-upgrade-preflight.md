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
