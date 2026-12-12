# Original migrated v9 mail owner HTTPS: lock lifetime and crash-proof shutdown

**OSS v10 preproduction, still draft, no operator machine,
SMTP egress, live volumes, automatic workers, plugin payloads or
deployment authorization.** This is a follow-up to the full
nine-service source+SIGKILL networkless tests in draft #403.

## The gap closed

The first original recovery supervisor (#403) retained a real
Linux `flock(LOCK_EX|LOCK_NB)` while independently inspecting
original frozen v9 DATA+CODE, rollback, private scheduler and
HMAC Core owner SMTP WAL. It constructed an original authenticated
owner-only TLS host whose callback re-audited the source before
and after HTTPS requests. But a careless Core caller could call
`supervisor.close()` while that TLS host still had an active
socket or Uvicorn task: releasing a cooperative lock while HTTP
review was active defeats the host lifecycle guarantee.

## New enforced host-level fence

`OriginalCoreMailRecoveryOwnerReviewOnlyV10` now owns a
`threading.RLock` guarding source readback, creation and shutdown.
Only **one** original signed owner TLS host may ever be constructed
under an individual kernel recovery lease, even with concurrent
same-process callers.

Calling `close()` while the tracked original owner TLS host still
has an active Uvicorn task, server, socket or port raises a
fixed non-sensitive denial and **retains the original kernel
reservation**. The trusted Core must first await
`host.stop()`, at which point the server has stopped accepting
requests, its tasks have completed and the local socket has been
closed. Only then does `close()` invalidate the independent
source-audit callback, release the OS-exclusive lease and allow
an independently restarted reviewer process.

The same RLock ensures a concurrent source re-audit cannot
interleave with a same-process manual closure of the OS lock.
Original signed owner WSGI continues to check RS256 Access JWT,
source identity, one-use native HMAC SMTP WAL and strict
two-confirmation Origin+CSRF. No code ever calls
`worker.start()`, `ScheduledEmailService.process_once()`,
an SMTP provider, or changes the original v9 SQL state.

### Actual original networkless TLS acceptance

Five NEW zero-skip actual original V3 v9 DATA+CODE source
tests are executed in the independently built disposable
nonroot UID/GID 65532, read-only, `--network=none` OCI.
The container has only a loopback interface and private
synthetic keys/certificates:

1. After an actual SIGKILL in the original SMTP
   `in_doubt` crash window, start the original loopback
   HTTPS server, authenticate the *real ephemeral RS256*
   source owner, GET original uncertain delivery, POST
   signed owner quarantine, stop the server, release the
   lock and prove no replay.
2. While the REAL loopback Uvicorn TLS listener is
   running, an attempted owner supervisor close is
   rejected and another process/caller cannot obtain
   the exclusive kernel lock. Only `host.stop()`
   permits eventual release.
3. Two competing original owner HTTPS hosts under
   the same lease are refused; forged signed-owner JWT
   receives denial over the real TLS socket.
4. Actual OS SIGKILL of the Core recovery supervisor
   process *after* original source validation releases
   its lock. An independently resumed parent process
   reacquires the **same lock inode**, re-audits nine
   original v9 services, and still has no mail replay.
5. An independently exec'd, fresh nonroot Python Core process
   (with NO inherited SQLite or TLS descriptors) cannot acquire
   the parent's still-live OS exclusive recovery lock while
   the original signed HTTPS owner UI serves a real request.
   A first CI attempt using raw os.fork() from a live asyncio/
   TLS process exposed byte-level source analytics.db churn;
   rather than weakening immutable v9 source assertions,
   this test now models the safe independently started process
   boundary and retains exact original byte-for-byte checks.

These cases are additional to the 10 full original
nine-service SMTP crash/source/owner tests and 17
standalone kernel flock/SIGKILL tests already in
the same CI; all are mandatory without skips.
Source backup and independent rollback remain
bitwise unchanged throughout.

## Remaining nonclaims

The TLS server is still *development-only* inside
a networkless disposable CI container. The lock
is cooperative, not a way to make two SQLite DB
transactions atomic. This does not authorize
a production mail worker, effectful external WIT
plugin, owner delegation, real SMTP delivery,
v9 Portainer modification, v10 publisher release
or a user-machine migration.

Full lossless original DATA+CODE install and recovery,
production supervised ingress, owner-managed new
operation semantics and independent anti-replay
rollback are release blockers tracked in #381/#130.
Provider-specific integrations belong solely in
their independent repositories.
