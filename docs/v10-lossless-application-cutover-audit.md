# Postmaster v10 — application-level, read-only lossless cutover preflight

**Development only.** Follow the existing two-volume backup + stage flow
from PR #131 and PR #223 before running this independent audit.

The new nonroot v10 OCI image cannot be deployed safely just because
the new data volume has the right filenames. This audit enforces:

- full SQLite `integrity_check`, `foreign_key_check` and logical SQL row
  digests against the verified v9 offline snapshot, without printing rows;
- decrypting every IMAP and SMTP Fernet credential in `mail_accounts`
  using its original preserved key, without starting MailAccountStore
  (which would migrate/create state on construction) or leaking plaintext;
- verifying every default Stored File metadata SHA-256, byte length and
  actual on-disk content-addressed blob;
- checking all directories and files are POSIX-owner-accessible to the
  **actual proposed nonroot v10 OCI UID** (for example 10001), with
  writable SQLite files; no automatic chown/chmod, especially not in v9.

Example, on an offline clone with the appropriate owner/UID assigned
to the NEW staging volume only:

```sh
python scripts/v10_cutover_audit.py \
  --audit-upgrade /isolated/v10-staging \
  --backup /isolated/v9-offline-backup \
  --expected-manifest-sha256 THE_PINNED_64_CHAR_SHA256 \
  --runtime-uid 10001
```

For brand-new installs:

```sh
python scripts/v10_cutover_audit.py \
  --audit-fresh /isolated/v10-fresh --runtime-uid 10001
```

**Important limits:** The preflight currently knows the default legacy
mail-account key/DB naming variants and default Stored File root. Real
Portainer installations may have custom env paths and separately managed
secrets. Those require *additional* explicit operator reconciliation and
real v10 service-level decryption/file-read/queued-mail tests. This is
read-only acceptance evidence, NOT permission to start v10.

Existing data remains untouched. `authorized_for_live_cutover` always
remains false; no update, Docker socket, sending, schema writes or
plugin execution is performed. Keep old v9 volumes for rollback.