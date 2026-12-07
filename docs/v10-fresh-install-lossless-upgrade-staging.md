# Postmaster v10 data-preserving installation: fresh + previous-version upgrade

**Development-only, non-deployable staging contract** (stacked on PR #131).
The requirement is that BOTH first-time installs and ANY existing v9.x
installation must reach v10 without losing any state, keys or files.
Core emails, accounts, Files, contacts, tracking, structured data, tasks,
future scheduled messages, memory/skills and release preferences count.

## Existing installation: do not cut over to an empty volume

1. Discover exact REAL Docker volume IDs using
   scripts/v10_discover_volumes.py on **mounts-only** inspection.
   Do not assume the Compose logical name mcp_data is the volume ID.
2. Get explicit maintenance approval; stop ALL v9 writers and mail workers.
   Create a verified offline v9 snapshot covering BOTH original /data
   and /opt/postmaster using scripts/v10_migration_safety.py (PR #131).
3. Compute `sha256sum <backup>/postmaster-v9-backup-manifest.json` and
   pin/store that SHA-256 OUTSIDE the backup on secure operator storage.
   This independent anchor detects replacement of the manifest itself.
4. Prepare an entirely NEW, absent destination outside both original
   volumes and backup. Example (offline test only):

```sh
python scripts/v10_state_transition.py --stage-upgrade /isolated/v10-staging \
  --backup /isolated/v9-offline-backup \
  --expected-manifest-sha256 THE_PINNED_64_CHAR_SHA256 \
  --protect-root /path/to/old-v9-data --protect-root /path/to/old-v9-code
python scripts/v10_state_transition.py --verify-stage /isolated/v10-staging \
  --backup /isolated/v9-offline-backup \
  --expected-manifest-sha256 THE_PINNED_64_CHAR_SHA256
```

5. The new persistent v10 data root is **/isolated/v10-staging/data**.
   That root contains a byte-preserving copy of all old `/data` files,
   SQLite logical backups, keys, Stored Files, and empty directories.
   The *entire* old code volume is also preserved within that new root
   under `.postmaster-v10-migration/legacy-code`, including its
   `current` symlink and all update/config artifacts. Nothing is deleted
   from the original volumes, which stay available for rollback.
6. The saved v9 stable/beta channel preference is preserved in
   `.postmaster-v10-migration/legacy-release-preference.json`, but
   any pinned v9 numeric transport/beta selector is **not** applied to
   the new independent v10 OCI release feed. The original source bytes
   remain preserved for manual/automated compatibility translation.

## Truly new installation (no old state)

```sh
python scripts/v10_state_transition.py --prepare-fresh /isolated/v10-new
python scripts/v10_state_transition.py --verify-stage /isolated/v10-new
```

The v10 data root begins intentionally empty except for a private
`STAGED_NOT_ACTIVATED` install-mode marker. No v9 backup, old volume name
or legacy credentials are required. The v10 Core will initialize its own
schema on the new persistent /data volume when a real deployable image
and audited activation protocol are ready. **Do not use the draft OCI
or placeholder Compose candidate as if v10 already runs.**

## Mandatory final gates (NOT implemented as live cutover here)

- Reconcile private Portainer stack environment/secret values separately:
  MAIL_EMAIL/PASSWORD, custom IMAP/SMTP, OAuth/account secrets, provider
  keys and any externally mounted files. These are not inside v9 volumes.
  Do not print secrets or upload stack YAML to CI/GitHub.
- Verify original encrypted key files can decrypt a representative
  fixture *and* actual account data using the correct v10 services.
- Verify every SQLite schema, rows, record owner/tenant association,
  queued email, scheduler lease, Stored File ID/hash, tracking counters,
  knowledge/memory/skill and structured-data business invariant.
- Confirm that no v9 and v10 process ever write the same volume at once.
- Dry-run on a separate Postmaster v10 environment with **no mail sending**
  and no arbitrary community ZIPs, then test failed cutover/rollback.
- Only an operator-approved, independently verified Portainer controller
  may start the versioned OCI image after all readiness gates pass.
- Keep old v9 volumes and offline backup immutable until a separately
  confirmed rollback window has elapsed; never prune/migrate in-place.

## Security and integrity limits

The offline backup tool's `--stopped-confirmed` flag does not itself stop
external writers. Its backup manifest is not signed: the new stage therefore
requires a separately pinned SHA-256 manifest digest. Missing external
secrets and app-level restore checks intentionally keep the stage's
`authorized_for_live_cutover` field FALSE. Rootless OCI UID mapping,
external non-volume settings and metadata ACL/xattr compatibility require
validation on the eventual production container before this feature can
be declared a lossless automatic updater. All CLI output is redacted.

Both paths create a brand-new staging root and never alter the installed
v9 YAML, Portainer stack, release feed, or external provider data.
**Backup format v3:** The original safety snapshot records all empty
real directories and their permission bits, includes them in its copy and
independent verifier, and rejects incomplete earlier file-only snapshots.
A v1 manifest is NOT sufficient evidence for a lossless transition.

Version 3 snapshots additionally store SHA-256 digests of the **full
logical SQL contents** of each original WAL-aware database before and
after the offline copy. SQLite page-file/WAL sidecar hashes can change
on their own without a logical write; format v3 compares complete SQL
rows/schema and original non-DB byte hashes instead of treating SQLite's
read-only journal maintenance as an application write. It refuses
orphaned WAL/SHM files and still requires all v9 writers stopped.
Earlier snapshot manifest versions must be recreated and re-pinned.
