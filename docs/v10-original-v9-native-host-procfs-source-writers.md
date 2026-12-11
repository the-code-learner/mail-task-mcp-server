# v10 original v9 — native-host Linux procfs writer denial (preproduction)

**Only a disposable GitHub Actions runner.** This does not inspect installed v9/Portainer, real user DATA or CODE, credentials, SMTP, plugin processes or any machine under the operator's control.

The earlier v9→v10 proof established that two independently supervised **Docker** SQLite writer containers had to exit before an independently started OCI could mount the original nine-service/eight-DB DATA and CODE trees read-only. But `docker ps` cannot see a native Python process started on the host. A clean Docker inventory is therefore **not** an all-writers-stopped certificate.

## Kernel-level checks

The new host-only negative gate on Linux enumerates `/proc/[pid]/fd`, verifies actual file **device/inode** against bounded DATA and CODE tree inventories, and parses the kernel's `/proc/[pid]/fdinfo/<fd>` flags to distinguish real read-write/write-only descriptors from read-only readers. It also denies any open original source directory file descriptor (a read-only directory FD can be passed to `openat(O_CREAT)`) and checks `/proc/[pid]/maps` for `MAP_SHARED` writable original file mappings **even after their original FD has been closed**. It follows actual fstat/mapping identity rather than process name, command line, text path, or Docker name. Missing permissions, corrupted procfs metadata, excessive resource counts or missing required source roots fail closed.

The GitHub-only host supervisor exercises two native Python `sqlite3` processes, each running as UID/GID 65532 and holding a real `mode=rw` SQLite connection to **synthetic original** `analytics.db` or `scheduler.db`. An all-container Docker inventory is completely clear while both native writers are still detected. The host pins separate real pidfds and refuses original v9 upgrade admission while both live, then again after only the first one has been SIGKILLed and reaped. After the second pidfd confirms termination, it establishes the frozen DATA+CODE physical source witness.

A third independent host-native process opens `analytics.db` via an external symlink alias in **read/write** mode without opening SQLite. The kernel identity audit still detects and denies it; after SIGKILL and pidfd exit, the source DATA+CODE SHA/inode inventory remains identical. Then the existing Docker multiwriter and restart-policy probes, detached SQL/WAL/SHM forensic proof, and full independent read-only OCI V3 nine-service migration run.

Thirteen mandatory real-Linux unit cases exercise regular write/read-only descriptors, directory openat authority, code-tree write FDs, `MAP_SHARED` writable memory with an already closed FD, private mappings, symlink aliases, disjoint files, invalid PID scopes and symlink source roots. A source tree with symlinks is not followed during inode indexing.

## Explicit nonclaims

A procfs snapshot is **not** an exclusive host-wide writer lock: an entirely new process can open DATA after the scan. Native mmap and FD enumeration also cannot identify every actor that merely has *future filesystem path write authority*. Privileged host activity and alternate mount namespaces, restart supervisors, other container engines and host Linux namespace visibility can all undermine an unsupported production admission. The signed, operator-authorized installer must acquire exclusive host lifecycle control, stop and prevent restarts of all v9 services, and keep source files protected and independently restorable throughout rollback verification. A failure to inspect any native process must refuse admission, never optimistically assume safety.

The process-kill mechanism in this CI-only proof sends signals through the specifically pinned Linux `pidfd` to **newly created synthetic child processes**. It neither offers nor performs a command to kill unknown production processes. All actual original mail sends stay disabled and every receipt explicitly reports `production_ready=false`. Issues #405, #381 and #130 remain open until the complete signed migration and rollback workflow is verified.
