# Original v9 SQLite: real kernel-enforced read-only DATA mount

**Status: OSS Core v10, disposable CI acceptance only.** No production
deployment, no actual operator v9 volumes, no Portainer, no external
SMTP/IMAP/network or plugin integration.

## Why an HMAC or chmod alone is insufficient

The source-frozen guard in draft #406 and the authenticated HTTPS
tamper checks in draft #407 detect altered original SQLite pages,
different inodes, new WAL/SHM sidecars and unexpected metadata after
the full nine-service v9→v10 upgrade. That detection prevents
subsequent signed owner review, but it does not *prevent a process
from writing the source in the first place*.

A normal file with mode `0444` is not a kernel-enforced source
freeze: an owner process can chmod it back, and a privileged process
can bypass DAC permissions. The production installer must also
prove that all v9 writers have stopped and use an isolated,
read-only filesystem mount/namespace during migration.

## New explicit VFS admission mode

`OriginalV9SQLitePhysicalFreezeGateV10` now supports
`require_kernel_readonly_mount=True`, a **trusted Core-only
constructor setting**, never a plugin, WIT or HTTP parameter.
In that mode it checks Linux VFS `os.statvfs(root).f_flag &
os.ST_RDONLY` when first pinning the original DATA filesystem
and **on each subsequent physical HMAC re-audit**. Merely
chmod'ing ordinary writable files can never satisfy it. The
read-only VFS state is reported in the diagnostic receipt as
`kernel_readonly_source_mount_verified=True`; it does not
grant SMTP, rollback promotion, new operation or worker authority.

The existing nonproduction fixture that constructs the synthetic
original v9 source under a disposable writable `/tmp` uses
the default `False` and does not claim mount enforcement.
Production migration remains blocked until the true mount
mode is coupled to the complete signed installer.

## Real, isolated Docker bind-mount acceptance

The new GitHub Actions workflow creates exactly TWO synthetic
SQLite databases on the temporary GitHub Actions runner
before the sandbox starts. It closes the SQLite handles,
normalizes their journal mode to `DELETE`, sets the source
directory to 0700, files to 0600, and gives ownership to
UID/GID 65532.

A Docker Python process then starts with **all** the following:
- Synthetic source bind-mounted `/original-v9:ro`, enforced by
  Linux VFS; not merely `chmod`.
- **Network=none**, dropped Linux capabilities,
  `no-new-privileges`, unprivileged 65532:65532,
  read-only root filesystem and bounded process/memory resources.
- Repository source bound read-only, no original host
  Postmaster volume, Portainer socket, production credential,
  external network service or actual SMTP.

Eight real OS-backed tests prove: the source is genuinely
VFS read-only, the HMAC physical freeze can be audited
repeatedly without modifying original data, direct
`O_WRONLY` SQLite opens and unlink/rename are denied by
the kernel, original WAL creation and new SQLite files
are denied, SQLite itself cannot execute a valid write
transaction, an independently chmod-protected but
**writable** scratch volume is rejected by the
`ST_RDONLY` requirement, and forged weak HMAC keys
cannot pass admission or reveal source paths.

The synthetic source is removed only after checking the
exact runner-temp prefix. No original user data is
mounted or modified.

## Remaining release blockers

The test proves Linux mount behavior for an isolated
container, **not** that the user's v9 daemon has stopped,
nor a complete source-pinned nine-service migration
with this read-only mount. A production installation
must stage and verify original v9 DATA+CODE, independent
v9 rollback, all encrypted keys and external
configuration in a separate stopped-writer namespace,
then bind the original DATA read-only with no writable
alias inside the Core/Runner plugin process tree.

The supervisor must require the VFS-read-only setting in
that actual deployment host mode; presently this mode
is optional in preproduction. Source quiescence issue
#405 and scheduled SMTP crash recovery #381 remain
explicitly open. There is no signed public v10 release.
