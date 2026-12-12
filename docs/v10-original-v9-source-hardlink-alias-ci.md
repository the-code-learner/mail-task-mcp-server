# Original v9 DATA+CODE single-inode-link gate (v10 CI only)

**Preproduction draft / #405 / #130. No main, Portainer, installed v9, personal DATA/CODE, SMTP, rollout or release changes.**

## Why the Docker path inventory needs an inode guard

The existing Docker source inventory checks writable host bind mounts using
canonical paths and resolves symlink aliases. An external **hardlink** to
`analytics.db`, a scheduler WAL, an original mail file or CODE is different:
the host pathname may be unrelated to either original DATA or original CODE
even while the file has the **same Linux device and inode**. `realpath()`
cannot discover this shared inode. A stopped container or orchestrator may
later start with a writable bind to the outside hardlink.

This adds a bounded, read-only `os.fwalk(..., follow_symlinks=False)`
metadata admission for **every regular file under both original roots**.
Every file must be a regular, single-link file (`st_nlink == 1`).
Canonical source directories, bounded depth/counts, symlinks, FIFOs,
devices, duplicate roots and changing root metadata fail closed. Nothing
changes the original file, and the gate never reads mail, SQLite bodies,
private credentials or network data. It returns counts and a digest over
file *metadata*, not filenames or private content.

The root-only disposable host Docker inventory executes this check before
examining container mounts. In isolated Linux tests, hardlinks outside
original DATA/CODE, hardlinks inside another directory, hardlinked original
CODE and nested data aliases are all rejected **even with no matching Docker
mount name and no visible running writer**. Twenty-two mandatory tests also
prove unchanged file bytes/inodes/times after an admitted source inspection,
reject unsafe special files, and verify independent copies remain allowed.

## Strict limits

This is **not** a production host-wide source-freeze lease and does not
prevent another privileged actor from creating a new hardlink *after* the
check. A rapid create/unlink race cannot be excluded by metadata inspection
alone. Continuous inotify/Docker event source watches, host native process
PIDFD/procfs inventory, kernel-RO OCI mounts and source-byte witnesses
remain mandatory and are not replaced. Existing legitimate hardlinked
legacy source files must be diagnosed and preserved, never deleted or
silently rewritten to make a preflight pass. Operator-approved quiescence
and rollback/SMTP no-replay controls remain open blockers.

Do not deploy, migrate or promote from this CI-only proof.

## Second-pass source identity fence (follow-up)

The host inventory now verifies the *unmodified supplied root paths* before calling any path canonicalization. This refuses a symlinked DATA/CODE root instead of silently turning it into an accepted path. Metadata-only fwalk performs **two full, identical source-tree walks** covering every root, nested directory and regular file, hashing device/inode, mode, UID/GID, nlink, size, mtime_ns and ctime_ns. Each open directory FD is compared to its original path before and after child enumeration. CI forces equal-byte inode replacement, chmod, late hardlink creation, same-byte rewrite and nested directory replacement between the two scans. These must all refuse; no Docker command may execute when root validation fails. A new privileged writer after the final scan is still possible; only mandatory continuous kernel/source/host fencing can mitigate that separate TOCTOU.

## Real kernel Docker bind alias negative proof (follow-up)

In addition to the 22 source metadata/race tests, a separate host-only step constructs **another** synthetic DATA+CODE fixture under the CI `RUNNER_TEMP` (not the original nine-service migration source) and hardlinks its disposable analytics file into a path outside both protected roots. It then runs an actual no-network, read-only, nonroot Docker container with a **RW bind on that unrelated hardlink**. The exact Docker inspect ID/name/restart-policy/mount list is checked; the old pathname-only inventory sees no overlapping source path while the new single-inode-link gate refuses the source both before and during the live container. Cleanup removes only the newly created CID/alias. Source file bytes and inode remain unchanged; hardlink operations change file ctime as expected, therefore the original nine-service protected fixture is never used for this destructive metadata demonstration. Twelve strict negative parsing/scope tests and the real Docker host step are mandatory. This does **not** prevent new hardlinks after the last inspection or provide hostwide no-restart authority.

## Closing the transient-link event gap during kernel-watch window

A point-in-time single-link scan can miss a newly created hardlink that was unlinked before the next scan. The existing original DATA+CODE `OriginalSourceInotifyWatch` already arms `IN_ATTRIB` on source **file inodes**; a hardlink created outside the watched directory increments `st_nlink` and generates a kernel event on the original watched inode. Three new mandatory real-Linux unit cases prove creation, create+unlink without byte changes, and a short-lived independent child process leave a persistent fail-closed inotify event even when `st_nlink==1` again. The actual host nine-service cross-OCI workflow now first performs the create+unlink-after-inventory race on an *independent disposable fixture*, demonstrates that both later point-in-time inventories are clean while inotify refuses, and only then runs original kernel-RO migration with continuous watcher. This is additive evidence, **not** a substitute for host-wide write prevention or a permanent event stream across watcher restarts.
