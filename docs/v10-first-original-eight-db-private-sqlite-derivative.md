# v10: original eight-store private writable SQLite derivative (preproduction)

This is a CI-only, nonroot, network-disabled, one-use derivative of the
full original nine-service v9 DATA+CODE upgrade stage. It never writes
to the original v9 installation, original V3 backup, staged v9 copy,
Portainer, a real user account, SMTP or IMAP.

## Why this step exists

The strict original read-only signed Core already proves all eight first-
party database source classes while HTTPS and the actual Rust Runner run.
Those SQLite handles must NEVER be repurposed as writable v10 databases.
Previously there was no standalone, independently checked private writable
copy for later v10-only schema adapters, migration of project/user ACLs
and new version-owned state. A future daemon cannot safely initialize
tables or WAL on the historical protected read-only source tree.

## Host-only process

1. Reopen the original complete offline v9 DATA+CODE installation and
   independent v9 rollback; reverify original Ed25519 signed offline
   image/Compose/volume preview, no-SMTP owner-held WAL and immutable
   eight-database source mount.
2. Require the exact 0700 owner-private sibling directory
   candidate-derived-v10-sqlite under the verified 0700 offline workspace.
   Reject /data, Docker socket, all provider creds, root UID, symlink,
   unexpected directory entries, uncheckpointed WAL/SHM/journal and aliases.
3. Take a nonblocking Linux kernel flock on the directory. Copy all
   eight original pinned kernel FD bytes with pread into a NEW 0700
   pending directory, 0600 files, preserving source SHA256 exactly.
   No SQLite connection or original first-party constructor is allowed
   to modify the original source.
4. Authenticate the independent private copy with SQLite quick_check
   and table count, source inode, SHA256, complete eight-name inventory,
   and an externally host-keyed 256-bit HMAC manifest. Fsync each file
   and its private directory, then rename pending to immutable candidate
   name and fsync the parent. Never overwrite or resume a partial candidate.
5. Reopen and verify the signed source, HMAC manifest and every copied
   file independently before admitting it as an INITIAL WORKING COPY.
   Readback receipts expose only booleans and counts, never addresses,
   account keys, SQLite payloads, private paths or host HMAC key.

Ten nonroot original source-backed offline OCI tests prove eight independent
copies, actual SQLite write isolation, explicit opt-in and HMAC denial,
second-publisher refusal, crash partial quarantine, symlink and mode
denial, WAL and same-byte inode replacement refusal, signed archive
tamper denial, OS flock one-writer admission and manifest tamper denial.

## Deliberate release limitations

A mutable derivative invalidates its ORIGINAL SEALED BASELINE SHA
readback; a future versioned migrator must introduce its own signed
generation/transaction ledger before any app service writes to it.
This component DOES NOT create a v10 writable daemon, migrate secrets,
migrate original per-project access control, run WIT plugins, copy every
possible unknown plugin file/secret, or start scheduler/SMTP/IMAP/network.
Stored-file blob content and unknown plugin data still live in original
read-only/source backup and require independent duplication/adoption.
Fresh installation still has an independent v10 schema creation path.

Production migration remains blocked by actual v9 writer/restart
exclusion, Portainer operational rollback, signed independent publisher,
kernel plugin sandbox and external SMTP at-most-once recovery. No
production_ready or live_cutover_authorized flag can become true here.
