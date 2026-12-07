# v10 OSS — v9 rollback rehearsal from a pinned, complete offline backup

Before any live upgrade, the administrator must prove that the *original*
Postmaster installation can be restored. An isolated rehearsal is safer
than finding out after a failed migration that the only backup is unusable.

This developer tool requires the full v9 **data AND code** snapshot from
the preceding migration safety work, with externally pinned manifest SHA.
It creates a NEW directory holding both reconstructed legacy roots,
including complete SQLite databases, encrypted keys, Stored Files,
pending scheduler mail, empty folders and relocated `/opt/postmaster/current`
symlinks. No existing volume is mounted writable or modified.

Example OFFLINE on a safe separate maintenance host:

```sh
python scripts/v10_v9_restore_rehearsal.py \
  --rehearse-restore /isolated/recovered-v9 \
  --backup /isolated/verified-v9-backup \
  --expected-manifest-sha256 PINNED_64_CHAR_SHA256 \
  --protect-root /real/old-data --protect-root /real/old-code
python scripts/v10_v9_restore_rehearsal.py \
  --verify-restored /isolated/recovered-v9 \
  --backup /isolated/verified-v9-backup \
  --expected-manifest-sha256 PINNED_64_CHAR_SHA256
```

The verifier checks EVERY backed-up file hash, POSIX file mode, symlink
target, folder mode (including empty folders), and the logical content
of each SQLite database. This checks that the original state could be
restored as a filesystem clone, and that corrupted clones are rejected.

An optional `--offline-rollback-rehearsal` path to the *unified*
`v10_install_preflight.py --upgrade` validates an already-created
rehearsal read-only and records that evidence in its redacted report.
Without it, the unified preflight records false and remains test-only.

**Limitations:** A successful offline clone does NOT prove that the
original v9 runtime started correctly under Portainer, that the old
environment/secret mounts are available, or that scheduled emails will
not be duplicated on rollback. Those need an isolated application-level
test and explicit admin deployment authorization.

Both tools always report `live_rollback_authorized=false` and
`live_cutover_authorized=false`. No v9 runtime, YAML or volume is changed.