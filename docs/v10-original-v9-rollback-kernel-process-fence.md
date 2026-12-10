# v10 OSS — actual original v9 rollback PROCESS gate + kernel socket quarantine

**Stacked on GREEN #347 → #346 → #345 → #344 → #343 → #342 → #341. Development-only, no production deployment and no user machine state.**

## Why another runtime fence was needed

The original v9 rollback receipt in #343 said that autonomous scheduled SMTP could not safely resume. However, that result was a READ-ONLY AUDIT — it did not itself constrain the actual host's process spawning. Someone who restarted an original v9 mail scheduler outside the new controlled entrypoint could cause resend of an email already marked in doubt or accepted by v10.

This development milestone adds a REAL process-start barrier plus actual Linux syscall isolation for the only allowed read-only recovery probe. It does NOT claim to prevent an operator from independently running an unmodified old v9 binary outside the guarded entrypoint. A future installer must exclusively own and lock down all v9/v10 service entrypoints, containers, host mail listeners and SMTP credentials. That is a hard live-cutover prerequisite.

## OriginalLegacyRollbackProcessFenceV10

First-party source: src/postmaster/core_v10_legacy_rollback_process_gate.py.

- Enforces the EXISTING immutable source-pinned #343 original v9 rollback audit, original v9 frozen scheduler physical SHA256, complete externally verified V3 source manifest, original #341 SMTP×ReliabilityStore replay evidence and current #342 durable SMTP handoff journal event chain. On any invalid/tampered/changed evidence, ALL supervised admission fails closed. It does not claim to verify the whole original v9 full backup independently.
- Uses an existing, owner-only mode0700 **private nonroot directory** and a **mode0600 on-disk SQLite database**, real WAL, per-connection synchronous FULL, integrity/FK checks, BEGIN IMMEDIATE and atomic revision CAS. The state row is signed HMAC-SHA256 using a separate HOST secret which is not written to SQLite or included in receipts; wrong host key, changed original source, rewrites and replayed control tickets fail.
- Process state is sealed -> probe_running -> probe_stopped. A disposable read-only process START must be durably committed as probe_running BEFORE any subprocess launcher is invoked. One finished child may be independently reaped/acknowledged, after which a new explicitly authorized read-only probe can run. If it is killed or crashes, the state stays probe_running **on disk across new process instances**; even explicit reinitialize/host restart cannot rearm it, and there is no auto-reset or auto-resume API.
- reject_autonomous_v9_mail_worker ALWAYS raises before any Popen regardless of owner, old SMTP state, prior accepted receipt, replay history, source backup, or requested mode. There is deliberately no method to spawn the legacy ScheduledEmailService. The only possible operation is inspection under a **separate genuine Linux socketless/writes-contained process launcher**, and the development host must verify its compiled kernel profile independently. Mere booleans are NOT production host attestation; the code and tests are hard restricted to POSTMASTER_V10_DEV_ONLY=1 and a disposable nonroot setting.

All receipts are redacted: counts, approved SHA evidence, process phase, revision and unconditional production_ready=false, live_cutover_authorized=false, v9_autonomous_scheduler_restart_authorized=false, real_mail_socket_egress_authorized=false.

## Actual pre-exec Linux kernel enforcement, not a Python socket patch

The original first-party ci/v10-core-eight-service-kernel-launcher.c is extended with one **EXACT additional CI child allowlist** (fixed executable script, fixed argument mode). This is NOT a generic launcher command. The existing original eight-service child remains allowlisted, and the original fully socketless guest launcher in ci/v10-core-no-network-launcher.c is untouched. Both accepted modes receive precisely the SAME seccomp and Landlock filters and original nonroot no-new-privileges constraints.

The immutable compile-byte SHA witness is generated after compiling the exact C source and checked again before each original process exec. The parent opens the canonical Python ELF by O_NOFOLLOW fd, validates SHA and permissions, passes only that fd through the separate compiled launcher, then checks the C filter proof byte was emitted AFTER both kernel policies installed and the actual /proc/PID/status indicates additional seccomp filters, NNP and Seccomp mode 2.

**The actual offline original v9 rollback read-only child**:
- Opens one frozen original scheduler.db via physical verified SHA256, SQLite mode=ro&immutable=1, query_only, integrity check and sees the original one-time scheduled mail still pending. Does not run any legacy scheduler worker.
- ACTUALLY CALLS Linux AF_INET and AF_INET6 socket() and AF_UNIX datagram socket(), and requires EPERM from the kernel. A permitted AF_UNIX stream cannot connect to arbitrary peers: actual connect() returns EPERM. Only internal AF_UNIX SOCK_STREAM socketpair is usable for Python asyncio internals.
- ACTUALLY ATTEMPTS a write to another existing writable /tmp tmpfs path and requires Landlock EACCES/EPERM; writes are confined to the private 0700 original disposable workroot, with no host volumes. It never has access to a production SMTP provider or mail secrets.

A real parent starts TWO separate child OS processes. The first is kernel-verified, exits cleanly and is independently reaped; the HMAC/full-sync WAL process record transitions probe_running -> probe_stopped. A second explicitly admitted recovery child is kernel-verified and then killed by **actual SIGKILL** (not mocked). The new host process state is opened again and MUST refuse rearm or a legacy SMTP worker because probe_running was not acknowledged. Original frozen v9 source and v10 SMTP WAL event hashes must be identical before and after the process exercises.

## CI contract (new PR)

- 16 real SQLite + original nine-service v9 immutable scheduled mail + HMAC process-state cases, including real source changed after boot, SMTP journal changed after boot, previously accepted send, inherited unknown host key, corrupted SQL HMAC, source wrong V3/replay pin, double admission, manual child acknowledgement, unacknowledged crash, stale ticket, wrong permissions, unsafe kernel admission and no real v9 scheduler Popen.
- 16 new static gates, previous 232 → 248 admission tests.
- A separately started OCI with UID65532, read-only rootfs, no host mounts, network=none, cap-drop ALL, no-new-privileges and no secrets invokes --ci-original-rollback-kernel-no-mail. It runs the 16 tests and the TWO genuine C-kernel-fenced OS subprocesses, one actual SIGKILL, and checks a single bounded non-sensitive JSON receipt on the GitHub host.
- All existing #347 16 signed owner safe preview, #346 19 real signed WSGI+ASGI owner mail approval/revocation, #345 20 real RS256 consent, #344 24 actual unchanged v9 ScheduledEmailService guarded send, #343 38 real persistent rollback quarantine, five cross-container original SMTP WAL SIGKILL+no-replay processes, four HTTPS watchdog Core PIDs, 125 real signed Rust Wasmtime/WIT, MCP SDK JWT, signed TLS→MCP→Rust and full original v9 synthetic migration and rollback checks are retained.

## What this does NOT complete

This is **not the production persistent Core daemon**. The kernel profile intentionally forbids all IPv4/IPv6 socket creation and therefore cannot perform normal IMAP/SMTP access, including via approved providers. Future production mail capability must use a separate strictly authenticated mail-egress broker, signed host-permission/recipient policy, private and rotatable credentials, remote SMTP ambiguity reconciliation and independent kernel/network isolation while the Core remains confined.

A real production rollback installer must suppress the **original v9 entrypoint and all autonomous mail workers at the infrastructure/service supervisor level** and prove no unguarded process can start. New source code alone cannot retroactively disable a v9 daemon independently launched from an old container. Full migration of all v9 services, plugin storage, HTTPS configuration and secrets must precede any live deployment; no live Portainer, /data or real SMTP/IMAP is accessed here.

**No main merge, release, actual v9 user data, real email send or machine test. production_ready=false and live_cutover_authorized=false.**
