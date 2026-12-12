# Original v9 SQLite physical source freeze during v10 owner-only recovery

**OSS Core-only preproduction.** This gate neither writes v9 data,
starts SQLite, launches SMTP/WIT/Runner, grants permissions nor
authorizes a v10 migration. Its only purpose is to detect otherwise
silent *physical source file changes* after a verified v9 backup has
been frozen and all source writers have truly stopped.

## Why this additional gate exists

The original 9-service DATA+CODE, rollback, private crypto,
eight SQLite stores, scheduler and SMTP owner WAL verifier already
checks logical state and release manifests. But a real networkless
CI found that the original synthetic `analytics.db` **raw bytes**
could shift during repeated signed owner review, even though no
SQL row change or sender was observed.

Diagnostic tests isolated the change to a later original
source readback, not a forged JWT, TLS server startup or a
competing process. Original fixture `ReliabilityStore` connections
use WAL mode, and `with sqlite3.connect() as conn` commits but
does not ensure immediate closure of the Connection. A later
garbage collection / WAL checkpoint can adjust physical DB
pages. The nine-service CI fixture now finalizes unreachable
SQLite handles **BEFORE freezing the V3 source backup** and
continues to require exact post-freeze raw hashes.

These facts demonstrate a fixture/lifecycle risk, not proof
of lost original rows. Issue #405 remains open pending
independent operator-grade source quiescence.

## New host-owned, raw-byte-only attestation

`OriginalV9SQLitePhysicalFreezeGateV10` accepts a
**trusted Core-provisioned nonroot original v9 data root** (preserving
its original POSIX mode, e.g. 0755, while refusing any directory
writable by group or others),
an independent 256-bit HMAC key and an explicit, independently
justified declaration that all v9 writers are stopped.

It does NOT import the `sqlite3` module, even with mode=ro.
It scans at most 128 original regular SQLite files and
recognized WAL/SHM/journal sidecars, bounded to 512 MiB each
and 1 GiB total, and records the exact sorted identity of
each. For each file it uses only `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`
and streaming `os.read`, with initial and final
`fstat/lstat` comparison of original inode, POSIX uid/mode,
link count, size, `mtime_ns`, `ctime_ns` and SHA-256 contents.
The keyed HMAC seal also binds relative names and each file's
original raw metadata, not just row counts.

Every host re-audit repeats the entire byte/inode inventory
without opening any SQLite connection. Missing, added,
replaced, symlinked/hardlinked, modified or checkpointed
source databases/sidecars cause an immediate fixed redacted
denial. Owner and guest content is neither read into a
diagnostic response nor logged. The guarded object is
PID-bound, cannot silently be inherited after `fork`,
and never touches anything outside its explicit source root.

## Actual migration supervisor integration

The current owner-only original mail restart supervisor now
**requires** an `OriginalV9SQLitePhysicalFreezeGateV10`
bound to the SAME original v9 DATA root as its trusted
`OriginalMigratedMailRecoverySourceV10`. Before and after
**every** original nine-service HMAC SMTP WAL readback, it
checks that the physical original source remains exactly
the one frozen before restart. The independent kernel
`flock`, WSGI RS256 owner session, TLS and owner
quarantine checks remain mandatory.

A physical source change denies a new guest/owner request
or further review, never resetting a delivery state or
re-enabling SMTP. This is intentionally more restrictive
than logical SQL-only state equivalence during the
preproduction owner-review phase. The code does not
rewrite or repair the source; recovery requires separate
operator investigation.

### Verification

A standalone CI requires 16 non-skipped real Linux
original physical file tests: clean read-only hash,
original SQL row changed, identical replacement inode,
permissions changed, new/missing DBs, newly added WAL
or removed existing WAL, orphan sidecar, symlink,
hardlink, incorrect/missing root, invalid host
opt-in, wrong host key, fork attempt and confirmation
that the gate contains no SQLite/writer/send API.

Because the module is now **mandatory** in the
original nine-service supervisor, the stacked original
networkless OCI CI also reruns all 10 actual original
V3 DATA+CODE migrated SMTP crash-recovery cases,
5 real signed owner HTTPS+OS lock lifetime tests,
17 kernel SIGKILL tests and original source contracts
with the same physical freeze present throughout.

## What this cannot prove

A HMAC file snapshot is **detection**, not an OS
write-blocking mount or proof that a v9 daemon has
actually stopped. The installer must independently
shut down and wait for all original v9 writers before
the backup, ensure WAL-aware logical parity, secure
original v9 data as read-only in a genuine isolated
migration mount/namespace, and preserve the original
v9 DATA+CODE plus separate rollback on disk.

The output cannot be used as evidence of external
SMTP delivery; all `in_doubt` states stay quarantined.
The existing v9 live instance, `main`, Portainer,
user volumes, independent messaging plugins and
external provider services are unchanged.

Open release blockers: #405 original SQLite
quiescence, #381 original SMTP cross-DB crash
reconciliation, #394 effectful generic WIT,
#130 complete signed offline/upgrade and rollback.
