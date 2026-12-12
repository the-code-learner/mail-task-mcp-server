# Original v10: one fail-closed HTTPS Core + kernel-parent Rust Runner supervisor

**OSS PREPRODUCTION DRAFT ONLY. No real operator volumes, mailbox
credentials, SMTP/IMAP/network egress, live Portainer or release promotion.**
Stacked on #370 Core-parent Rust Runner lifecycle, #369 real original HTTPS
Core host, #368 proven five-stage independent Compose migration/rollback,
#367 signed OCI floor, #366 real SIGKILL and #365 original signed image archive.

## Runtime advancement

Prior drafts had two independently reusable but **separately started**
components: source-verified eight-service JWT/MCP HTTPS Core and
compiled Rust/Wasmtime Runner spawned by the genuine Core process.
That left a genuine **availability/security gap**: the Core could remain
ready and answer requests when its Runner died, until a trusted host
synchronized both lifecycles.

`src/postmaster/core_v10_runner_supervisor.py` now provides a single,
one-use `OriginalV10CoreRunnerSupervisor`, constructed only by
the trusted host from the original already-composed eight-service
`Starlette` + `CoreV10LiveFileMcpReadiness` application, original
source-built mode-0500 Rust executable and independently pinned
SHA-256, private mode-0700 socket directory, ephemeral private TLS
identity and reviewed already-signed WIT fixture identity.

Startup is atomic for admission: spawn real Rust via the original
`OriginalV10CoreRunnerProcessHost` **as the exact kernel child
of the authenticating Core process**, verify Linux pidfd,
owned 0600 UDS, original signed component WIT operation,
then and **only then** open the genuine 127.0.0.1-only TLS
Uvicorn/Starlette/FastMCP eight-service Core listener.

An additional host-only ASGI wrapper inside
`OriginalV10LoopbackHTTPSHost` is STRICTLY MORE restrictive than
the existing first-party Core JWT/owner permission gate:
for **every HTTP request**, before passing any JWT, browser,
FileStore/MCP arguments to original Core, check actual Rust child
poll state, **pidfd**, original socket owner/mode and supervisor
liveness. If any check fails, immediately revoke
`CoreV10LiveFileMcpReadiness` and return **503**. Even a request
arriving before the asynchronous background monitor's next tick
cannot reach the original FileStore, MCP SDK, signed WIT or mail
surfaces while its Runner has died. Untrusted guests cannot enable
the predicate or create a grant.

The supervisor also monitors real Rust child, original Core HTTPS
Uvicorn task and original Core readiness continuously. On a
failure: close future admission synchronously, mark the previous
incarnation irreversibly fenced, keep the already-revoked HTTP
listener for a bounded **503 response-drain period** (450 ms)
and then automatically stop Core HTTPS/FastMCP and terminate/reap
the pinned Rust child. Manual shutdown follows the same order:
first revoke Core readiness, then stop the HTTPS listener, then
reap Runner. Neither failure nor shutdown can reopen the old
socket, restart guest work or start SMTP/scheduler send workers.

## Concrete CI evidence required

**14 mandatory real OCI cases, zero skipped:**

- Truly original source-backed eight-service Core and verified signed
  RS256 JWT/MCP HTTP calls over TLS **while** the real original
  compiled Rust Wasmtime Runner has executed a typed WIT operation.
- Kill Rust with a real kernel `SIGKILL`, prove that a new **real
  TLS request returns 503**, then verify automatic Core and Runner
  shutdown, no original SMTP attempts or scheduler worker threads.
- Real `SIGTERM` to Rust, unexpected Uvicorn exit, and original
  scheduler SQLite tamper each revoke readiness and reap both
  components automatically.
- A separate Linux process with the same UID tries the Runner socket:
  original `SO_PEERCRED` **exact Core PID** rejects it before JSON;
  genuine TLS/JWT/browser remains available to the actual Core.
- Deny double start, wrong binary SHA, forged signed WIT digest,
  world-readable TLS key, an unrelated Starlette app, missing dev opt-in,
  stale socket after `SIGKILL`, and loss of socket pathname despite
  the original Rust process still being alive.

**9 independent fast CI source/wiring audits** verify startup ordering,
kernel pidfd liveness, synchronous 503 before original JWT/MCP,
failure monitoring and ordered cleanup. The 14 mandatory real
cases run inside the source-built, signed and reimported original
OCI image with UID/GID65532, readonly root, `network=none`,
no external host ports or mounts, no provider credentials and a
private disposable `/tmp`. The original migrations/rollback,
Compose, SMTP non-replay and previous 125 Rust WIT regression
checks remain mandatory, not replaced by these tests.

## Not a complete or deployed v10 yet

The Rust `--ipc-smoke` launch is intentionally bounded to the
compiled and verified original synthetic WIT fixture; this is
**not** a production signed-plugin daemon, unlimited registry,
installer, real continuous SMTP/IMAP worker, external provider
broker, ingress with independent real Access/JWKS credentials,
full v9→v10 adapter, host release signature distribution, or
real migration controller. The live v9 remains untouched.

Do NOT split the Runner into a separate Docker container using
only matching UID. Original `SO_PEERCRED` requires the exact parent
Core PID, so cross-container dispatch would need a separate
cryptographically authenticated, replay-safe host identity
protocol before that alternative is reviewed.

Every acceptance receipt explicitly carries
`full_v10_daemon_operational=false`,
`production_ready=false`, `live_cutover_authorized=false`.
No source branch here authorizes changing a live user's current
Postmaster v9 service.

## Real long-lived service lifecycle, not another bounded readiness probe

`src/postmaster/core_v10_service_lifetime.py` adds a true
`OriginalV10CoreRunnerServiceLifetime.serve()` coroutine around the
already first-party eight-service HTTPS/MCP Core and compiled Rust
Wasmtime Runner supervisor. Unlike the prior finite acceptance probe,
the service remains running **indefinitely until its trusted Core owner
requests shutdown, Linux SIGTERM/SIGINT arrives, or an observed Runner
or HTTPS failure occurs**. There is no timer, retry, daemon restart or
automatic SMTP activation. Shutdown fences the original Core readiness
and HTTP admission before stopping the listener and reaping the Rust
kernel child. A simultaneous requested shutdown plus Runner failure
is a **fault**, never a graceful or deployable success receipt.

The actual Core process must be the same kernel process that owns the
Runner: the service lifetime refuses forked re-use, reentry,
untrusted/non-approved shutdown reasons, restart after stop, root UID,
non-POSIX execution and missing explicit original development opt-in.
Optional SIGTERM/SIGINT registration is only allowed on the original
main Python thread. A cancellation still runs the original ordered
supervisor cleanup; `wait_until_ready()` returns the actual bound
HTTPS socket only after signed Core+Rust readiness and JWT/MCP
admission have been verified.

Seven additional **genuine** CI tests execute inside the existing
nonroot/networkless, immutable source-pinned OCI image, on top of the
unchanged 14 Core+Runner tests. They exercise a real sustained HTTPS
loop against the original signed JWT/MCP SDK, trusted graceful stop,
kernel SIGKILL fault, unexpected Uvicorn exit, original scheduler
tamper, asyncio cancellation, and hard no-second-start. No original
v9 operation, user volume, sender, external network or SMTP scheduler
is enabled. This is progress toward a running v10 daemon but it still
depends on the existing **developer-only synthetic eight-service Core
assembly**, not yet a production factory or operational mail provider.
No automatic Portainer cutover is implied.

## Actual host-process SIGTERM, not a simulated callback

A further eighth independent case now spawns a **separate genuine
nonroot Python Core process** with original signed eight-service
JWT/MCP/HTTPS and compiled Rust Wasmtime Runner. The child registers
Linux SIGTERM handling in the main loop, verifies signed HTTPS+MCP
before sending a bounded `ready` message, and remains blocked in
the long-lived host service until its supervising CI parent sends an
actual kernel `SIGTERM`. It must independently prove `exit(0)`,
a fully reaped Rust child, revoked Core readiness, closed HTTPS socket
and zero SMTP/scheduler sends. The CI parent enforces bounded
readiness/exit waits and kills only the disposable child on timeout.
No user-v9 volumes or service credentials are present; the original
source-pinned OCI image remains networkless.

## Source-bound original offline stage and long-lived HTTPS/MCP guard

The new host-only `scripts/v10_original_signed_stage_runtime_guard.py`
links **both real original first-party systems** that had previously been
proved separately. Before starting any HTTPS listener or Rust process,
`OriginalV10SignedStageCoreRuntimeGuard.serve()` independently re-runs
the existing `verify_original_v10_complete_install_bound_to_signed_preview`.
This requires a genuine one-use v9 nine-service DATA+CODE stage with
source-pinned rollback, encrypted keys, original SMTP **HELD** Core WAL,
physically verified signed OCI archive, independently pinned Ed25519
public key and original v9 Docker/Compose volume mapping. The fresh path
must have no original v9 volumes or phantom queued SMTP.

**While the real HTTPS/MCP and kernel-child Rust Runner are active**,
an independent asyncio watchdog periodically re-runs the original
source readback in a thread. A change to the original staged source,
signing bytes, signed archive, legacy rollback, candidate config,
backup metadata or SMTP held journal triggers the existing first-party
Core 503 admission fence, closes HTTPS and reaps Rust, with no automatic
mail retry or process restart. A final full source recheck is mandatory
after a graceful shutdown. The verifier never accepts client-provided
`verified=true` claims or mutable event receipts. Its proof is never
a deployment or SMTP authorization.

**Important remaining architectural boundary:** This guard ensures
that original signed staged installation exists and remains intact
*concurrently with* a real source-backed Core service, but the Core app
itself is still built from distinct original development read-only
stores, **not opened from the migrated staged database tree**. No real
production install, Portainer cutover, hostwide v9 writer fence,
plugin guest filesystem authorization or SMTP activation is implied.
Correct Core instance assembly from the verified new v10 volume is the
next blocker; this guard does not conceal that gap.

Seven real nonroot OCI end-to-end cases extend the original 15 complete
offline DATA+CODE cases and the original two signed-stage binding cases:
upgraded held-SMTP source+rollback bound to a genuine long-lived signed
MCP/HTTPS Rust child; independent fresh-install stage; tampered OCI
archive and changed encrypted application configuration refused before
any process starts; signed OCI bytes changed during active HTTPS revokes
the Core and reaps Rust; original staged scheduler SQLite bytes changed
while serving revoke the Core; explicit opt-in and one-use/no-restart
requirements are enforced. No external send, v9 live volume, network
provider or release action can be performed.

The stage watchdog is now **self-fencing** too: an unexpected validator
exception, cancellation or early exit is not allowed to strand HTTPS
with a terminated integrity observer. The Core supervisor closes its own
request-admission gate and reaps Rust even when the evidence thread
itself fails. An eighth genuine networkless OCI case deliberately crashes
the observer while the original HTTPS/Wasmtime pair is live and demands
complete fail-close without any mail transport.

## Real staged eight-database SQLite handles inside the Core process

The prior bridge rechecked a genuine complete original staged installation
while the Core's actual HTTPS app used separate disposable stores. The new
`scripts/v10_original_stage_sqlite_core_mount.py` opens **the eight
original migrated SQLite databases** in the same Linux Core process
that owns the supervised Rust Wasmtime child. It independently re-runs
the complete first-party offline install verifier before opening any FD.
It resolves six original configured paths from the source V3 backup and
private original/candidate configuration, plus the two fixed historical
contact and tracking-approval databases, never from MCP/browser/guest
inputs. It checks every inode, owner-only mode, one-link identity, the
independently pinned original manifest SHA256 of each actual database,
refuses live WAL/SHM/journal sidecars, and starts an immutable/query-only
SQLite transaction on every real staged file.

The existing signed-stage guard opens these real DB handles **before**
it permits the first-party HTTPS/MCP/Rust startup and rechecks them
during every stage-integrity poll. Any switched source inode, altered
scheduler, unexpected WAL, missing table or unsigned changed file
causes the original 503 Core fence and Rust child reaping. All SQLite
handles are closed on success or failure. Truly fresh installs do not
invent old v9 database handles. Additional real nonroot OCI cases
verify all eight actual source handles and their schemas during signed
HTTPS/MCP calls, independent fresh no-v9 boot, forbidden hardlinks and
WAL, missing explicit opt-in and inode swapping while running.

**Not yet complete**: the existing 8-service application's *own*
FileStore/Mail/Scheduler/Tracking/Knowledge objects still point to
separate test sources. Opening these physical migrated handles makes
the staged data real and accessible to the trusted Core host, but does
NOT yet wire all eight services to these new handles or produce a
full deployable Postmaster daemon. No v9 volumes, Portainer, SMTP,
public ingress, plugin install or official OCI publication is changed.

**Physical legacy file mode compatibility:** original v9 SQLite snapshots
preserve each source file's POSIX mode exactly. The trusted read-only
bootstrap therefore accepts historical owner-private or world-readable
`0644` SQLite *file* modes only under the verified owner-only `0700`
v10 stage root; it still rejects any group/other **WRITE** bits, symlinks,
hardlinks, stale journal sidecars and inode drift. It never silently
changes modes of original files or rewrites SQLite data. Two additional
tests cover a genuine copied legacy `0644` mode and refusal of `0666`.

## Cross-process original SMTP adopted WAL exact one-winner kernel stage lock

An existing original full OCI SMTP WAL adoption test encountered a
rare **zero-winner** race when both original independent processes
performed concurrent SQLite-intensive *preclaim* source verification.
The original one-use O_EXCL stage directory correctly denied unsafe
adoption, but it did not ensure progress under safe concurrent readers.
The first-party original
`scripts/v10_original_scheduled_mail_core_wal_adoption.py` now holds a
**Linux fcntl.flock(LOCK_EX)** on the already-existing owner-private
0700 stage DIRECTORY inode for the entire source/held-WAL readback,
original Core WAL prepare, HMAC fsync commit and final source
verification. It requires a real owner-private inode under O_NOFOLLOW,
pins the kernel inode before/after acquiring the lock, and creates
**no new lock file** in staged user data. The old one-winner and
SIGKILL/quarantine assertions remain unchanged: one successful
adoption wins, the other refuses, a failed/crashed winner cannot be
silently resumed, and no mail is ever sent. The lock does not
quiesce any running operator v9 writer or authorize production cutover.

## Original migrated FileStore served through first-party signed Core MCP

The new host-only scripts/v10_original_migrated_file_store_core_binding.py
defines OriginalV10MigratedCoreReadOnlyFileStore, a REAL first-party
FileStore subclass bound to the previously verified original V3 DATA+CODE
stage file SQLite and its original content-addressed blobs. No FileStore
constructor touches the stage: its normal initialization mutates files,
directories and GC. Original SQLite is read immutable/query_only with
per-handle inode/owner and WAL refusal, all original blob SHA256 and
metadata rows are validated; save/import/edit/delete/GC and writable
database connections are denied before any side effect. Browser status
redacts private source/backup filesystem paths.

The source-backed OriginalV10MigratedCoreFileReadiness extends the
genuine CoreV10LiveFileMcpReadiness and rereads actual source state
before every authenticated Core JWT/SDK MCP call or browser request,
rejecting any modified source identity. The paired real Starlette
application is assembled using the existing create_v10_core_files_app.
With the other original preproduction seven service fixtures the
running Core still has eight source-backed services and one kernel-child
Rust Runner, while ONLY its original FileStore is wired to the migrated
SQLite and blobs. No stage-to-principal implicit owner remapping.

Seven further real original offline OCI cases cover original source
read/list/bytes/Base64, no mutating methods, owner-private bounds,
live stage blob mutation, real signed HTTPS/MCP/Wasmtime with the actual
migrated FileStore gateway, and refused mismatched source/gateway.
All original v9 DATA+CODE, rollback, secrets and SMTP held WAL stay
unchanged; no production-ready claim, Portainer, external ingress,
SMTP provider or third-party plugin execution is introduced.

Remaining: the other seven application service objects still rely on
disposable test sources; owner identity migration and complete first-
party operational bootstrap on actual v10 volumes are pending.

## Original staged KnowledgeStore + scope service bound into the same Core

The new host-only scripts/v10_original_migrated_knowledge_core_binding.py
opens the previously V3 source-pinned actual migrated Knowledge/Context
SQLite file as a first-party KnowledgeStore AND KnowledgeScopeStore.
Neither original constructor is called because both can create schema,
scope index tables and FTS. Their real first-party get_item, list_items,
lexical_search, embedding and scope lookup methods now read using
immutable/query_only SQLite; CREATE, update, embedding writes, delete,
scope synchronization and writer connections are denied. Exact source
inode and physically pinned V3 SHA256 are verified on each use.

OriginalV10MigratedKnowledgeReadiness subclasses the existing first-
party live Core knowledge source policy, pins original history,
revisions, multi-project scopes, FTS5 and embedding bytes from the
genuine staged snapshot, and invokes the source inode check on every
browser/MCP readiness verification. The existing original Core HTTPS
and MCP application may now combine BOTH migrated FileStore and
migrated Knowledge/Scope actual service objects alongside six other
separately sourced preproduction service fixtures. The real Rust
Wasmtime child still has no direct access to either staged service.

Six new real isolated OCI cases verify genuine historic memory/skills
and scope reads, disabled mutators/no rewritten SQLite, opt-in,
knowledge inode replacement denial, signed live eight-service JWT/MCP
TLS with *both* migrated services and fail-503/reap on source mutation.
Original owner identity remapping and production plugin execution
remain blocked, as do the other six application service mount gaps.
