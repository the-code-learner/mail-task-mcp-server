# v10 original v9 DATA+CODE — real Docker restart-policy disarm before source freeze

**Preproduction GitHub CI only. No installed v9/Portainer, real user DATA/CODE, personal credentials, SMTP/IMAP/network or main/release changes.**

## Why stopping a PID is NOT a source freeze

The real v9→v10 migration safety issue #405 and host-global readiness #130 require proof that **all original v9 writers have stopped and cannot reappear** before pinning source bytes. The earlier real Linux PIDFD original SQLite writer tests proved a writer had exited; Docker multiwriter inventory also refused unknown or restartable RW bind mounts. However **SIGKILLing a Docker process that has `--restart=always` does not stop that Docker service**: the daemon can spawn the same container again with a new Linux PID and reattach the *same writable original DATA mount*. A point-in-time `/proc` or PIDFD observation after SIGKILL can temporarily show no writer while the restart occurs.

This new evidence uses **actual Docker daemon restart policy behavior**, not a mocked expectation.

## Live disposable fixture

A root-only GitHub Actions host helper, guarded by the existing `_source_host_root()` (requires the newly exported private UID65532 synthetic nine-service DATA+CODE, `GITHUB_ACTIONS`, exact run ID, zero pre-existing original RW aliases and no real `/data` mount), creates one known container that runs nonroot, networkless, `--read-only`, without privileges or SMTP and with one **RW bind of only the disposable source DATA**. Its process sleeps; it never opens or changes SQLite. The control process:

1. Confirms the source-byte+inode DATA and CODE digests before touching Docker and verifies **every** Docker container inventory refuses any unexpected RW alias.
2. Starts its own container with `--restart=always`, checks its full 64-hex CID, exact synthetic name, exact `/repo` readonly checkout mount, exact source DATA RW bind, and running kernel PID through narrow Docker `inspect` fields — no environment, secrets, command or logs. It waits until the daemon policy has become effective, then opens a **real Linux PIDFD** for that exact known synthetic container task, rechecks its Docker CID/mount/policy/PID and sends `signal.pidfd_send_signal(..., SIGKILL)`. This represents an **unexpected kernel process death**, not `docker kill` (which Docker can intentionally treat as a manual stop and thus suppress automatic restart).
3. Confirms **the same CID** actually restarts with a **new Linux PID**, while Docker still reports `restart=always`; source admission continues to deny it even though the previous PID is dead. No source bytes or SQL can be considered frozen.
4. Disarms only the test-owned CID using `docker update --restart=no`, checks exact identity/mount/policy again. The RW mount is still LIVE, and source admission must **still deny**. Then kills it, confirms actual Docker exit 137, verifies `Running=false`, `Restarting=false`, `Pid=0`, `restart=no`. Even stopped, the source-bound container remains denied until an explicit `docker rm` removes its mount metadata.
5. Removes only that known synthetic CID; all-Docker source inventory must now be empty, and original synthetic DATA+CODE byte+inode/mtime/ctime hashes must be identical to those from before the restart. Existing PIDFD/native process, Docker create/start event history and continuous source inotify windows then independently execute the full nine-service/eight-original-SQLite-store cross-OCI kernel read-only V3 migration.

Separate **17 strict parser/source contract tests** reject wrong CID/name/run ID, restart-policy drift, impossible running/host-PID states, malformed inspect data, untrusted or re-rooted writable DATA bind, writable checkout mount, unknown mounts/aliases and duplicate mount paths. They cannot change any container. The additional test requires unexpected process-death evidence via `pidfd_send_signal`, never unverified naked PID or manual Docker CLI stop before the restart check. The live proof is a mandatory workflow step, not an optional or skipped demonstration.

## Security scope and release blockers

The host helper can change/kill/remove **only the exact container it created and observed in this run**, never an existing v9 writer. It refuses to "fix" any unexpected Docker containers, Portainer processes, native host writers or real user volumes. It is intentionally **not an operator installer** and does not provide production host-wide no-new-writer authority: a Docker/Portainer supervisor may create a new container during or after the check; other runtimes and privileged host processes require separate fencing. The related Docker event window detects unexpected starts during migration, but daemon history is not a trusted permanent lease.

True v10 release still needs a narrowly authorized stop/disarm of **all actual v9 services, restart policies and external orchestration**, an independently verified source/rollback for DATA+CODE+secrets/SQLite WAL, authenticated operator promotion, and the original SMTP ambiguity review with zero automatic replay. Do not deploy from this proof; keep #130/#381/#405 open.
