# v10 private first-party StoredFile content derivative (nondeployable)

Original V3 DATA+CODE source, rollback, SMTP WAL and the eight independent
SQLite working copies remain byte-for-byte unchanged. Never touch real
installed v9/Portainer/data; CI-only nonroot network-disabled snapshot.

## Purpose

Cloning all eight first-party SQLite databases is insufficient to preserve
the user files referenced by FileStore's `stored_files` table. v10 also
needs a separately owned working-copy of the content-addressed blobs.
Without it, a future writable runtime might show file metadata while
silently retaining the only copy of the actual bytes under a v9 volume.

## Verified source to isolated target

1. First reverify the independent private eight-SQLite derivative, its
   signed original nine-service stage, archived v9 backup, held SMTP WAL
   and host-keyed HMAC manifest. The trusted first-party FileStore source
   must share the EXACT physical mounted source and have its own full
   source DB/StoredFile SHA256 digest before any copy.
2. Require the exact 0700 owned companion root
   `candidate-derived-v10-blobs` in the same verified private workspace.
   Use a nonblocking Linux kernel directory flock. No user/provider
   credentials, guest paths, live v9 volumes, or arbitrary data paths.
3. Inventory the original content-addressed blob root, including every
   valid digest-named orphan blob not referenced by any current row.
   Refuse unrecognized files/symlinks/hardlinks, unexpected `.incoming`
   data, wrong ownership, writable-by-other source modes, SHA mismatch,
   missing referenced file, overlarge or mismatched-size files.
4. Copy each original blob with `os.pread` from an O_RDONLY/O_NOFOLLOW
   source FD to a brand-new 0600 target inside an O_EXCL 0700 directory.
   Validate every SHA256 again, fsync blobs and directories, seal a
   host-keyed HMAC manifest bound to BOTH the first-party FileStore
   metadata witness and the independent private eight-DB manifest.
   Atomically rename only after source, byte parity and manifest pass.
5. Reopen source and copy independently; refuse source inode replacement,
   renamed/mutated copy, unexpected extra target file, HMAC disagreement,
   partial crashed candidates and second publishers. Only counts and
   booleans are returned to host; no blob bytes, file ID, original owner
   names, HMAC keys or private paths appear in the readiness receipt.

Seven further original signed offline OCI cases cover full first-party
blob parity, private-only tamper, denied reused signing keys, crash partial
quarantine and second copy, same-byte source inode replacement, extra
target content refusal and kernel writer-lock exclusion. Together with
the prior derivative and Core stages, the mandatory suite becomes
64 authentic signed Core/HTTPS/Rust cases + 10 private SQLite cases
+ 7 original StoredFile blob cases, with zero skipped tests.

## What this does NOT complete

This is a snapshot of the first-party StoredFile blob store only.
Other opaque files/secrets and plugin-private data require separately
versioned discovery and migration. No v10 writable FileStore instance
or MCP route is bound to the copied data, no permissions are granted,
and no old tracking approval or scheduled SMTP job is reauthorized.
Original account/project ACL migration, producer-side generation ledger,
replay-safe recovery, complete secret relocation and Portainer cutover
are still blocked. `production_ready=false` and
`live_cutover_authorized=false` are unconditional.
