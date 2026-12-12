# v10 — first supervised ACTUAL eight-service Core in original locked OCI

**OSS developer-only, stacked on #331 → #330 → #329. Not a production daemon, installer, release or mail server.**

## Why this step matters

#330 proved a genuine SDK/ASGI FileStore, signed Access bearer and Rust
Wasmtime IPC process inside the original Python 3.12.16 Debian trixie
digest-pinned, **offline-built** read-only nonroot OCI. #331 proved 70
original v9 fresh/upgrade/rollback cases in the same container. Neither
proved actual simultaneous original operational services, supervised process
lifecycle, revocation after SQLite tampering or their guaranteed shutdown.

This step uses **the already implemented real** `CoreV10LiveOperationalReadiness`
and `CoreV10LiveFileMcpReadiness` with the original first-party fixture
`RealSevenOrEightServiceCoreOperationalTests`; that fixture constructs the
actual `SchedulerEngine`, `ScheduledEmailService`, `EmailAnalyticsStore`,
`LinkTrackingStore`, `GenericTrackedLinkStoreV983`, `MailAccountStore`,
`KnowledgeStore`, `KnowledgeScopeStore`, `PermissionBroker`, real FileStore,
real signed Core Access session and real MCP SDK. **Mail/Scheduler worker
threads never start**; original frozen source databases and crypto keys are
independently hashed and rechecked for this synthetic, in-memory-rooted test.

## Actual Linux subprocess supervision

`ci/v10_container_supervisor_probe.py` is an explicit opt-in *parent*
running inside the original OCI image. No external ports, access to the
host Docker socket, credentials, /data or bind mounts are available.
It starts `ci/v10_container_supervised_child.py` as a REAL separate
nonroot Python process with a **new process group** and a minimal,
deny-by-default environment. The parent supplies a fresh random challenge
through inherited private stdio, validates original Core PID identity,
enforces strict bounded deadlines for readiness and health, refuses
unexpected frames and always terminates the child process group.

The child will not construct any original services before verifying its
parent PID, opt-in mode, network interface set `{lo}`, nonroot UID and
private challenge. It then genuinely opens the original Core's ASGI lifespan
(including the FastMCP session manager), proves the actual **eight-service**
readiness receipt, and performs signed HTTP browser read and real MCP SDK
read-only FileStore tool call. Any attempted MCP delete is explicitly
rejected with HTTP **403**.

The supervisor executes three independent subprocesses:

1. First original eight-service Core startup → three independently initiated
   host readiness rechecks → real ASGI/MCP HTTP reads → explicit `STOP` →
   SDK lifespan exit, readiness revoked, complete original frozen database
   and mail crypto key parity verified.
2. Second **new PID** eight-service Core repeats the same entire cycle to
   detect stale sessions/threads, ambiguous restarts or unsafe process reuse.
3. Third new PID starts with all eight real first-party services and proves
   three host checks. The host then requests a *synthetic test-only tamper*
   that changes a temporary original Scheduler job's status to
   `sending`. The real Core read-only ingress must return **503**,
   revoke its active readiness and never contact SMTP. The child exits and
   the parent verifies the process has terminated.

All modes are local static opt-in names:
`--ci-synthetic-smoke`, `--ci-synthetic-migration` and
`--ci-supervised-services`. The entrypoint always refuses ordinary
startup, production roles and unexpected arguments.

## What success does — and does NOT — establish

A green result means **three independently created, actually running
Core/Python service processes** under a watchdog were started, probed
repeatedly and shut down, with the original eight-service snapshot and
SMTP/scheduler worker fence surviving in an isolated CI-only container.

It **does not** mean the production v10 daemon is complete. Specifically
the signed original Rust kernel sandbox launcher is present but is *not*
attached to this live eight-service process: the tested container uses Docker
`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges`
and only a private /tmp tmpfs, not a separately verified production seccomp
profile for the full future daemon. The private pipe challenge is a process
correlation proof, not an operator-signed host attestation. External TLS
ingress, SMTP/IMAP, real sending/receiving, full worker scheduling,
disaster recovery, production migrations, Portainer and user v9 data remain
untested here.

As always `full_v10_daemon_operational=false`,
`kernel_fence_attached_to_live_service=false`,
`external_tls_ingress_verified=false`,
`real_user_data_loaded=false`, `production_ready=false`, and
`live_cutover_authorized=false`. No `main` merge, image publication or
server deployment occurs.

The next meaningful project step is **a source-anchored long-lived complete
Core/Runner service launcher with explicit host-signed state and network
permissions**, plus multi-container restart/rollback rehearsal. SMTP/IMAP
and scheduler senders must remain disabled until a separate reviewed,
fail-closed operational policy is completed.
