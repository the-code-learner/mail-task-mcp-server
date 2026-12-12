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
mount name and no visible running writer**. Fifteen mandatory tests also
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
