# v10 original v9 host SQLite writer PIDFD quiescence — disposable CI only

**OSS Core preproduction; no v9/main, no Portainer, no operator DATA or CODE, no SMTP, no plugin execution, no release, no actual migration.**

This proof extends the full original nine-service/eight-SQLite-store cross-OCI source staging in PR #409. A read-only bind mount inside a new container **cannot** stop a v9 process outside that container from writing to the original files. The host must enforce a lifecycle barrier *before* it exposes the source to the read-only migration namespace.

## Mandatory independent host/kernel lifecycle exercise

1. The first independent nonroot networkless OCI creates the original synthetic nine-service v9 DATA+CODE fixture, closes and exits.
2. On the disposable Actions host **only**, a second nonroot networkless OCI starts with a **writable** bind of that synthetic DATA tree. It opens the actual original synthetic `analytics.db` through SQLite `mode=rw`, queries the real schema and retains an open SQLite descriptor without writing or sending any mail. The host inspects the actual container process PID and verifies a file descriptor whose kernel device/inode matches the original database.
3. The host opens an authentic Linux `pidfd` for exactly that independently observed process. A positive PID or a Docker container name alone cannot authorize an upgrade. Admission is refused while the pidfd is live, even though a separate verifier *could* otherwise receive a RO bind of the same original data.
4. The host issues SIGKILL **only** to the uniquely created synthetic container CID, waits for Docker exit code 137, verifies that the **same pidfd** has become readable/terminated, confirms Docker no longer reports a running process and **only then pins** original DATA+CODE physical source witnesses. The SQLite writer may legitimately change database bytes or journal sidecars *before* this boundary; that is reported diagnostically, not misclassified as a frozen-source violation. Strict physical invariance starts only after the writer is quiescent.
5. The existing independent networkless OCI B can now be launched with separate kernel-VFS read-only DATA/CODE/env mounts. Its original SQLite HMAC, entire DATA/CODE inode+byte digests, exact mountinfo/alias inventory, full V3 backup and nine-service state migration must still pass.
6. Nine additional mandatory Linux tests refuse live pidfds, absent trusted observation, ordinary files, pipes and closed descriptors, and accept real child SIGTERM/SIGKILL only after kernel exit.

## Independent pre-quiescence forensics

A separate bounded original-source reader captures the raw SHA-256,
file sizes, inode metadata and existence of the synthetic
`analytics.db`, `analytics.db-wal`, `analytics.db-shm`, and
corresponding scheduled-mail database sidecars both before the writer
is launched and after its kernel-confirmed exit. The SQL logical hash
is calculated solely from a fresh private copy of database+WAL+SHM,
never from a SQLite connection to the original. It reads schema and
bounded rows, hashes them locally, and emits only digests and sidecar
presence, not message content, recipient data, secrets or SQL rows.
Seven no-skip negative/positive tests enforce this boundary.

The first live CI exercise observed **physical source drift before
quiescence**, so the originally attempted comparison against the
pre-writer bytes correctly refused. With detached SQLite logical
forensics in all-green [Actions run 48825864886](https://github.com/the-code-learner/mail-task-mcp-server/actions/runs/48825864886),
the controlled change is now narrowed to **`analytics.db-shm`**:
the raw `analytics.db` SHA-256 is identical before and after the
writer, the independent SQL logical hash is identical, and the WAL and
SHM both exist before and after. This is **not** a reproduction of
the earlier independent observation that `analytics.db` itself
changed SHA-256 in issue #405, whose exact cause remains open. The corrected migration boundary
pins the ORIGINAL raw source only AFTER the final writer exit and
continues to require bitwise and inode invariance from that moment
through real V3 read-only backup and staging. We do not change,
silently remove or checkpoint a source WAL to make this pass.
Logical equivalence between the pre- and post-writer snapshots is
additionally required here because this particular synthetic holder
executes only a read-only SELECT; this does not assert that a real
v9 application has no legitimate writes before quiescence.

This is a **host-controlled CI demonstration of the stop-before-RO ordering** with an actual original-schema SQLite read/write handle. It is not a complete v9 production writer inventory: the test deliberately knows and owns the one synthetic container it starts. A real installer must discover and securely pin **every** v9 container/process, prevent any restart or second host write, establish an exclusive host-wide lifecycle gate and retain immutable source/rollback proof. A pidfd from one known process is insufficient to exclude an unknown concurrent writer, and a RO bind does not protect against privileged host writes in other mount namespaces. A SIGKILLed SQLite writer may also leave a valid but uncheckpointed WAL; the next original V3 read-only stage must fail closed if it cannot prove WAL-aware parity without touching the original files. No test may erase that WAL merely to get CI green.

Only the generated `RUNNER_TEMP/postmaster-v10-original-nine-ro-*` disposable test tree and its uniquely named synthetic holder are accessed. Both independent OCI runtimes are UID65532, `--network=none`, `--read-only`, with capabilities dropped and no default Docker socket. The Actions **host** needs Docker access to supervise the lifecycle; the child never receives it. None of these checks grant `activation_allowed`, `production_ready` or autonomous SMTP replay.

Release-blocking issues [#405](https://github.com/the-code-learner/mail-task-mcp-server/issues/405), [#381](https://github.com/the-code-learner/mail-task-mcp-server/issues/381) and [#130](https://github.com/the-code-learner/mail-task-mcp-server/issues/130) remain OPEN.
