# Postmaster v10 copy-only nonroot OCI UID conversion — no old volume chown

New v10 native OCI uses a nonroot UID (default 10001). A legacy v9
state volume may be root-owned or owned by a different UID and must NOT
be mounted writable or recursively changed merely to start v10.

Development-only `scripts/v10_uid_reowner.py` is an explicit root-run
one-shot OFFLINE converter, used in a separate sandbox container with
all original snapshot and staged input volumes mounted READ-ONLY.
It accepts an already validated NEW candidate staging root, a NEW
nonexistent and disjoint destination, target UID/GID, and, for upgrade,
the externally SHA-pinned original complete version-3 v9 backup.

Before copying, the script re-verifies the new candidate against the
full original snapshot (including SQLite logical rows, schema, xattrs,
directory modes, all Stored Files, encryption keys, scheduler and code).
It copies the entire staged data tree into another new directory,
rechecks all content, file modes, symlinks, directory/xattr inventory,
then changes UID/GID ONLY in the NEW copy. It rechecks original file
inventory and all original bytes after reowning, verifies that EVERY
target inode is owned by the new runtime UID/GID, and re-runs the
original pinned v9 staged verifier. The original owner and permissions
remain intact in the backup and isolated rollback clone.

Only successful conversion writes a private 0600 provenance note
outside the state root with `live_cutover_authorized=false`. A failed
partial copy is retained for diagnosis but MUST NOT be mounted as ready.

The converter itself needs limited root capabilities for chown and
must never run in the runtime Core/Runner container. In CI, a
disposable Docker process with `network=none`, read-only input mounts
and ONLY a new destination bind proves actual owner conversion.
The final runtime container remains unprivileged and cannot access
the old v9 volume writable or acquire container admin privileges.

These checks do not replace the authority to stop old v9 writers
throughout cutover, a verified production Portainer controller,
real immutable image provenance, the remote MCP authentication plane
or plugin kernel isolation #136. No release, live YAML or production
volume ownership changes are made.