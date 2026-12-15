# Dedicated source superblock fence — disposable CI only

The earlier #502 contiguous five-writer handoff was cooperative: native procfs,
Docker inventory/events and inotify detect writers, but do not prevent a new
write open. A per-container read-only bind protects only that namespace.

This additional mandatory Linux root-host proof creates a **new tmpfs
superblock**, builds the actual original nine-service fixture on it with the
existing isolated builder, and adds a pre-existing RW bind alias outside the
source path. It then executes the exact five-writer quiescence from #502,
including restart policy disarm, pidfd reaping and removal of stopped Docker
mounts. No previous fixture or real operator filesystem is remounted.

Under the same cooperative controller window, the kernel must refuse a
whole-superblock remount while an original RW descriptor is open. After
closing the descriptor and rechecking inventories, remount the **filesystem**
(not just a bind) read-only. Verify mount IDs, device, inode, superblock
options and statvfs on source and existing alias. Actual root write-open
and new nonroot Docker nominal-RW bind write-open must fail with EROFS.
No mutation is attempted after an unexpected successful open. The Docker
probe is a separate known pre-verification event; all unexpected Docker
events during the original read-only OCI verifier remain refused.

Keep the superblock RO throughout the real original nine-service migration,
inotify guard, pre/post physical source hashes and global writer inventories.
The DATA, CODE and env trees share the same dedicated filesystem and are
byte/inode/metadata checked; no source SQLite connection is created by
the barrier. The original source full regression remains mandatory.
The cooperative lock is outside the dedicated filesystem. The source remains
RO even after controller release and on a failed verification; cleanup uses
only plain unmount, never remount RW, lazy/forced unmount or recursive deletion
of its contents. A separately exec'd native UID0 probe must also receive EROFS
through both direct and alias paths.

**Limits:** tmpfs proves kernel enforcement for a dedicated filesystem,
not persistence or compatibility with existing Docker volumes sharing a
host filesystem. A privileged actor with mount authority can deliberately
undo the remount; a generic Docker restart is not equivalent to such a
remount. A real production operator must first establish dedicated,
persistent source storage, a trusted external controller and rollback
protocol; otherwise refuse this strategy. No automatic remount of user
volumes, host-global CAP_SYS_ADMIN defense, actual cutover, SMTP, Portainer,
provider or plugin effect is authorized. #405 and #130 stay open.
