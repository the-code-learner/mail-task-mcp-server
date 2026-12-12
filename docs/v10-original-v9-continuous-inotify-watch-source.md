# v10 original v9 — Continuous Linux kernel source watch through OCI migration

**Scope: disposable synthetic GitHub Actions fixtures only.** No production DATA/CODE, installed v9/Portainer, real mail account, privileged operator command, SMTP, release or change to `main`.

The earlier migration proofs verified original nine-service/eight-SQLite-store V3 physical integrity with real independent OCI containers and host PIDFD verification for Docker and native Linux SQLite writers. However, each point-in-time `/proc` + Docker inventory leaves a gap: a native writer may open original source files **after** the first scan, modify them and terminate **before** the next scan. Neither scan would identify it.

## Continuous host-owned negative admission

The GitHub runner's independently supervised host controller now acquires a cooperative `flock(LOCK_EX|LOCK_NB)` on a uniquely created test file **outside original DATA/CODE** and installs Linux `inotify` watches on the complete bounded synthetic source file+directory tree, before taking the immutable source witness. It then verifies full kernel DATA+CODE file metadata/inode/SHA, rejects any known native fdinfo / shared writable mmap writer and Docker source writable mount, launches and waits for the independent nonroot networkless **OCI B** with original DATA/CODE/environment mounted via kernel read-only VFS binds, and rechecks the kernel event queue, full host writer inventory and the entire raw source witness **before releasing** its host-owned lock.

Any file create, delete, rename, edit, chmod, close after write, watch invalidation, unmount or inotify queue overflow triggers immediate fail-closed admission, even if a writer has exited by the final process scan. The default `--network=none --read-only`, UID65532, dropped capabilities, no Docker socket and original nine-service signed SMTP/no-replay checks remain required.

A separate integrated negative exercise, on a fresh synthetic test directory **outside** DATA/CODE, runs a real native Python writer after an idle `/proc` inventory and after the kernel watch is armed. The writer exits before the next `/proc` inventory, which is also clean. **The inotify watch nevertheless refuses the migration window.** Fifteen actual Linux negative/positive regression tests cover transient create/delete, rename/rename-back, file and code-tree writes, same-content writable closes, chmod, symlink alias opens, late independent native writer, source root symlinks, invalid reuse and benign original reads.

Only when all watches remain quiet, the post-stage full DATA+CODE physical source witness exactly matches the pinned original and independent V3 nine-service RO OCI verification reports all mandatory no-replay/rollback invariants does this **CI-only** stage emit a non-production success receipt. No new target activation or mail worker starts.

## Nonclaims / release blockers

**This is NOT a global lock on uncooperative writers or a production-atomic freeze.** `flock` coordinates only processes that use the same lock; inotify is a detector, not a Linux write-prevention mechanism; source mappings modified via `mmap` do not reliably emit inotify events. Independent raw physical hash/inode/meta checks detect resulting net modifications, but a transient mmap write followed by exact restoration could evade this approach. Linux watch quotas, event queue overflow, watcher setup races, inaccessible mount namespaces, privileged host writes, alternate container engines and external restart supervisors are not solved. Unknown original processes can still open files after an observer's scan.

To safely upgrade a real installed v9, a future signed, operator-approved installer must enforce a **host-wide authoritative stop/no-restart policy** and an independently provable original source freeze, plus full WAL-aware original preservation and rollback verified with source credential migration. The tests in this PR are useful regression evidence for this design, not an operator command or permission to attempt real migration. Keep issue #405 and related #130/#381 open.
