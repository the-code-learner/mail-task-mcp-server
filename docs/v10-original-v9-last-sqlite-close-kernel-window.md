# v10 original v9 SQLite final-close source mutation gate — real Linux CI

**PREPRODUCTION synthetic-only #405 regression; NOT deployment permission.**

## Why this matters

The original v9 `analytics.db` physical SHA256 may change on the **last
open SQLite connection closing**, including a WAL checkpoint, even while
SQL logical rows are unchanged. A source-v9 backup and its fully read-only
v10 stage cannot safely assume that a single empty process scan means
all old writers have finished their lifetime.

Before using the last-close state as a release proof, the operating-system
guard must continuously cover the **entire** read-only acceptance window.

## New substantive kernel/source implementation

`ci/v10_original_v9_last_writer_stable_window.py` combines existing
original native `/proc` writable-fd / MAP_SHARED writer inventory
**restricted to the actual UID65532 current test process** with a
continuously armed **real Linux inotify** watcher (all original DATA+CODE
file and directory inode metadata, content writes, renames, deletion and
overflow) and an independent physical file witness. The witness reads
original files only with `O_RDONLY|O_NOFOLLOW` file descriptors and checks
fstat before/after, hardlink count 1, inode/mode/mtime/ctime, SHA256 and
source-tree directory structure. It **does not** open any original SQLite
connection, so the verifier itself cannot trigger an unwanted WAL close.

Admission order: original writer scan → arm kernel watcher → raw physical
snapshot → watch check → original writer rescan → independent safe
read-only action → watch check → writer rescan → physical resnapshot →
final watch check. Transient writers opening, touching and closing original
pages or files *between* scans must fail; aliases linked and unlinked
between scans fail even when the file byte digest is unchanged. For
future operator use, this requires a separate complete Docker creator/
restart fence and a kernel-enforced read-only mount; neither is implemented
or falsely claimed by this synthetic test.

**Ten actual Linux UID65532 regression tests** cover:
clean final-close after SQLite WAL commit/checkpoint; real still-open
native SQLite writer FD refused; an actual new SQLite writer and its
final connection close *during* the watched window; an independent
`exec` writer opening and closing before rescan; independent `exec`
readers preserving original raw bytes; transient hardlink alias create+
unlink; symlinks/insecure roots, out-of-scope paths and opt-in refusal;
source CODE inode rename restored between scans; repeated independent
exec source read stability. No mocked SQLite, inotify or procfs.

The CI never accesses installed user volumes, user credentials or
Portainer. Sources are generated in a fresh `/tmp/postmaster-v10-last-close-ci-*`
subtree, all explicitly nonroot and no SMTP/IMAP/network.

## Release-blocking limitations

This gate intentionally **does not stop original v9 writers**. The full
existing kernel procfs scanner requires root for ALL host PIDs and is NOT
relaxed: the UID65532 tests pass only their own actual process PID and
therefore deliberately do not prove a global negative writer inventory.
It cannot promise against another unobserved process before the watch,
an adversarial privileged process, a later Docker restart,
untimed `mmap` changes invisible to inotify, or any interval outside
the guarded action. It cannot authorize installation or change automatic
scheduled-mail behavior. Keep the final native host + Docker restart
authority and original signed Core/Runner installation gate pending;
#405 remains open until *production* original-v9 writer stop/restart
and raw-byte invariant evidence is complete. No direct user-machine tests.
