# Postmaster OSS v10: lossless **new Core-owned state** recovery

Original v9 two-volume snapshots and rollback are NOT sufficient once
v10 begins creating its own permission Broker, authority ledger,
encrypted email drafts and SMTP anti-replay quarantine. Without an
independent exact snapshot of its private 0700 security mount AND
the separate 0600 Fernet key, a later v10 update can silently lose
the user's new drafts, permissions or anti-duplicate evidence.

`scripts/v10_native_core_private_recovery.py` adds a separate
**development-only** offline no-overwrite private Core backup:

- Requires an explicit operator assertion that ALL old/new Core writers
  are stopped; it does not stop or freeze them automatically
- Requires exact local nonroot Core owner, 0700 root and private-only
  regular file/directory inodes (no symlinks, hardlinks or ACL/security
  xattrs without dedicated adapters)
- Inventories every Core private file, nested/empty directory, complete
  SQLite SQL schema/rows/WAL state, file modes, user xattrs and key bytes
- Uses SQLite official backup API to snapshot even committed WAL data
  into a DIFFERENT new path, never writing old Core pages
- Re-checks the original before AND after backup, checks immutable
  private copy's logical SQLite state and every non-DB byte again
- Opens restored ciphertext using the exact copied key and verifies
  every draft's stored SHA-256; missing/wrong key fails CLOSED
- Proves all imported old v9 queued SMTP jobs remain
  `QUARANTINED_NEVER_EXECUTE`; records entire Broker permissions DB
- Emits a private mode-0600 manifest, whose SHA-256 the operator must
  preserve OUTSIDE the snapshot, separate from the data it attests
- A separate `--copy-only-restore` accepts only externally pinned
  fully verified snapshot and restores into a NEVER-EXISTING disjoint
  directory owned by the SAME nonroot UID, without overwriting an
  old Core or original v9 installation

Recovery does not authorize or perform deployment, SMTP submission,
original v9 schedule replay, arbitrary guest plugin execution or
actual Portainer rollback. All receipts explicitly include
`live_cutover_authorized=false`. A future UID10001 cross-owner
production cutover must separately use a privileged isolated copy
policy: this utility refuses to change original owners.

End-to-end tests use REAL original v9 account and scheduler stores,
new Core Fernet drafts/Broker/grants and SHA-pinned original v9
backup+rollback: private draft ciphertext+key survive a real offline
restore and Core reboot; owner/project isolation, quarantined original
SMTP jobs and full original v9 snapshot remain intact. Negative
tests cover damaged ciphertext/keys, tampered manifest/digest,
foreign files, overwritten targets, symlinks, insecure file modes
and absence of explicit stopped-writers assertion.

NEVER include this new private Core directory as original v9 data in
a first-time migration. It is a THIRD, independent state scope that
must be accounted for explicitly in future v10→v10 upgrades.