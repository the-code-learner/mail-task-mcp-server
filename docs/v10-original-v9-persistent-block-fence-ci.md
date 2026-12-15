# Persistent original source block fence — disposable preproduction CI

#535 proved kernel whole-superblock read-only enforcement on tmpfs, but
tmpfs cannot retain an operator's source across shutdown or cold mounts.
This proof repeats the full original nine-service fixture on a brand-new
root-private 1 GiB sparse ext4 image and exact CI-owned loop device.

- Format **only a newly allocated regular file**, not a block device or
  existing source. Pin backing-file identity, loop association and kernel
  block major/minor; mount a dedicated ext4 filesystem with no nested mounts.
- Build the original synthetic nine-service DATA/CODE/env directly on it.
  Run the existing actual five-writer source quiescence and superblock
  fence, including late native/Docker alias EROFS and actual OCI migration.
- Leave the source read-only through controller release. Record exact
  DATA/CODE/env byte, inode and metadata witnesses, unmount both owned
  aliases normally and keep the same persistent block device.
- Set the actual block device read-only and verify its kernel state. Cold
  mount read-only with journal replay prohibited (noload), require the
  same filesystem/inode identity, refuse a filesystem-only remount RW and
  verify EROFS. Repeat the real independent original OCI migration under
  inotify, global writer inventory and Docker lifecycle evidence.
- After cold unmount compare SHA256 of the entire persistent backing image,
  not just SQLite rows, including filesystem metadata and journal bytes.
  Only detach the exact owned loop; no setrw, lazy unmount, broad deletion,
  source repair, actual mail delivery or production authorization.

This is a persistent-storage kernel proof, not an instruction to reformat
existing Docker data. Real operator deployment still needs approved
persistent storage discovery/provisioning, trusted external controller
authority, signed cutover/rollback procedure and explicit operator approval.
A privileged actor can revoke a block RO flag or write the backing file;
the trust boundary does not include hostile root/CAP_SYS_ADMIN. Do not
claim reboot-persistent kernel flags; the cold mount here occurs after the
controller's first lifecycle, on the same verified loop device. #405/#130
remain open pending actual production-safe deployment integration.
