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
