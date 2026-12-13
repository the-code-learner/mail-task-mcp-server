# v10 original v9: ONE root-host five-writer quiescence → immutable RO OCI

**Non-deployable GitHub Actions proof — preproduction OSS only.**
No original user install, real Portainer, SMTP, IMAP, /data volume,
external plugin or provider is accessed.

## System gap addressed

Previously the original v9 nine-service source had **separately passing**
Docker restart-policy, two-container writer, two-native writer, pidfd
Linux final-close and final inotify+independent OCI read-only proofs.
Those passing in separate GitHub Actions steps do not prove that one
controller can perform a contiguous handoff: the last v9 SQLite
connection might close/checkpoint while an unrelated Docker container
still has the original source mounted writable, or a source-bound
container could remain explicitly restartable after `restart=no`.

`ci/v10_original_v9_one_host_quiesce_then_real_oci_handoff.py` now
executes a **single CI host-owned window** with five truly concurrent,
independent original-source writable surfaces:

1. Two separate native Linux root-owned `analytics.db` and
   `scheduler.db` SQLite processes with live writable inode descriptors,
   and separately pinned `pidfd` handles.
2. Two genuinely separate nonroot Docker original-v9 SQLite holders,
   each opening original DATA through a writable bind. Pin each Linux
   PID and keep a distinct `pidfd`.
3. A third, unknown Docker container with another writable original
   source alias and `restart=always`. Verify exact CI-created name,
   ID, source mount identity, restart policy and live Linux PID before
   any action.

The root host must **refuse source freeze while ANY is still active**.
It explicitly disarms only the owned unknown alias to `restart=no`,
proves that a still-running writer remains denied, SIGKILLs it, waits
for the exact Linux pidfd exit and Docker code 137, verifies that a
**stopped** container with RW source mount still blocks freeze, then
removes the exact Docker CID so an untrusted future `docker start`
cannot reattach that original mount.

It then kills/waits/removes both independent Docker SQLite holders
and SIGKILLs/reaps both native SQLite writer processes using their
original Linux pidfds. Only after ALL five are terminated and all
writable Docker source mounts removed does it run **both root-only
global Docker and native /proc FD+MAP_SHARED inventories** over original
DATA+CODE.

Still under the same cooperative host `flock`, the controller arms
Linux inotify on every original source directory/file, pins raw file
metadata/inode and SHA256 original DATA+CODE, starts a **new, separate**
OCI B process with VFS-readonly original DATA, CODE and environment
bind mounts, and verifies the **real original nine-service upgrade**
using the original first-party code, SQL, mail, cryptographic secrets,
suppression and rollback test fixture. It reconciles Docker
`create/start` lifecycle events to admit only that exact RO OCI
container, checks inotify after the process, reruns both global writer
inventories and compares all original DATA+CODE raw bytes and metadata.

Error handling only cleans up the five actors created by THIS CI
script, using their exact container IDs/PIDs, and removes only
owned, constant-named synthetic markers and the CI lock. Unknown
running containers, other people's stacks, original source paths or
installed Postmaster v9 are never stopped or modified.

## Release blockers still open

This is substantive whole-system integration in one host controller,
**not production host cutover**. The kernel `flock` is cooperative;
a root/Portainer actor not participating in the lock can create a
new writable source or restart a legacy stack later. Docker events are
retrospective and can be truncated. There is not yet a production
operator-signed immutable deployment token binding the independent
off-host monotonic authority, GHCR release provenance, original v9
final source snapshot and owner-approved stop/rollback.

The OCI B test stages synthetic v9 DATA+CODE, but **does not start
the continuously serving production Core** or authorize SMTP. All
unknown-provider `in_doubt` mail and effectful WIT events stay
held/review-only; arbitrary user ZIP plugin execution stays denied.
Keep issues #130, #133, #136, #381, #394 and #405 open until their
full production-ready checks are satisfied.

This workflow must pass on the exact GitHub branch HEAD before
merging into canonical preproduction. No `main` changes.
