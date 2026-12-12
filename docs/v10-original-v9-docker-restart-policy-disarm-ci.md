# v10 original v9 DATA+CODE — real Docker explicit restart after dead PID and disarm before source freeze

**Preproduction GitHub CI only. No installed v9/Portainer, real user DATA/CODE, personal credentials, SMTP/IMAP/network or main/release changes.**

## Why stopping a PID is NOT a source freeze

The real v9→v10 migration safety issue #405 and host-global readiness #130 require proof that **all original v9 writers have stopped and cannot reappear** before pinning source bytes. The earlier real Linux PIDFD original SQLite writer tests proved a writer had exited; Docker multiwriter inventory also refused unknown or restartable RW bind mounts. However **SIGKILLing a Docker process that has `--restart=always` does not stop that Docker service**: the daemon can spawn the same container again with a new Linux PID and reattach the *same writable original DATA mount*. A point-in-time `/proc` or PIDFD observation after SIGKILL can temporarily show no writer while the restart occurs.

This new evidence uses **actual Docker daemon restart policy behavior**, not a mocked expectation.

## Live disposable fixture

A root-only GitHub Actions host helper, guarded by the existing `_source_host_root()` (requires the newly exported private UID65532 synthetic nine-service DATA+CODE, `GITHUB_ACTIONS`, exact run ID, zero pre-existing original RW aliases and no real `/data` mount), creates one known container that runs nonroot, networkless and read-only without SMTP, with one **RW bind of only disposable source DATA**. Its process sleeps; it never opens or changes SQLite.

**Important observed Docker nuance:** on the GitHub-hosted Docker daemon, neither a manual `docker kill` nor a direct kernel PIDFD SIGKILL of the fixture resulted in an *observed automatic* `restart=always` during the bounded CI interval. These failed tests are not evidence of an autonomous restart and are not represented as one. Instead the new live test proves the narrower, real, operationally important fact: an external Docker/Portainer actor can restart the **same source-bound container ID** with a new Linux PID despite the earlier writer's death. Both before and after the restart, Docker still reports the policy `restart=always`. That is enough to invalidate any source-freeze decision based only on the death of the previous PID.

The controlled proof:

1. Pins all DATA+CODE raw bytes, file identities and metadata, then starts its own known `restart=always` CID with exactly the original DATA RW mount and readonly checkout; source admission denies the running writer.
2. Opens an actual Linux **PIDFD** for the test-owned kernel PID, checks CID/name/mount/policy, deliberately invokes **`docker restart --time=0`** (simulating explicit external supervisor reactivation) and confirms through the PIDFD that the previous process exited. The **same CID** has a **different live Linux PID**, while source RW authority and `restart=always` persist. Every source inventory continues to deny it.
3. Disarms only this test-owned CID using `docker update --restart=no`. While still running, that source-bound writer is denied. It then kills/stops the fixture, checks exit 137 and `Pid=0`, and demonstrates that a stopped but RW-bound container remains denied.
4. **Even with policy `no`**, an external `docker start` can start the *same* CID again with a new PID and source RW bind. That newly running writer is also denied; the test stops it again and removes the known CID. No policy value by itself prevents an external orchestrator from starting the service.
5. The all-Docker source inventory must be empty and original synthetic DATA+CODE byte+inode/mtime/ctime hashes must still match. Existing native PIDFD/procfs, Docker create/start event history and continuous source inotify windows then independently execute the full nine-service/eight-original-SQLite-store cross-OCI kernel read-only V3 migration.

Separate **17 strict parser/source-contract tests** reject wrong CID/name/run ID, restart-policy drift, impossible running/host-PID states, malformed inspect data, untrusted or re-rooted writable DATA bind, writable checkout mount, unknown mounts/aliases and duplicate mount paths. They cannot change any container. The additional test requires genuine Docker supervisor restart + kernel PIDFD observation, and explicitly forbids falsely claiming auto-restart. The live proof is a mandatory workflow step, not an optional or skipped demonstration.

## Security scope and release blockers

The host helper can change/kill/remove **only the exact container it created and observed in this run**, never an existing v9 writer. It refuses to "fix" any unexpected Docker containers, Portainer processes, native host writers or real user volumes. It is intentionally **not an operator installer** and does not provide production host-wide no-new-writer authority: a Docker/Portainer supervisor may create a new container during or after the check; other runtimes and privileged host processes require separate fencing. The related Docker event window detects unexpected starts during migration, but daemon history is not a trusted permanent lease.

True v10 release still needs a narrowly authorized stop/disarm of **all actual v9 services, restart policies and external orchestration**, an independently verified source/rollback for DATA+CODE+secrets/SQLite WAL, authenticated operator promotion, and the original SMTP ambiguity review with zero automatic replay. Do not deploy from this proof; keep #130/#381/#405 open.
