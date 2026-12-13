# v10 true first install: real native signed Core, NO migrated v9 source

**PREPRODUCTION / DRAFT ONLY. Not an installable release and NOT safe for the
operator's existing v9/Portainer machine.**

## First real native fresh application runtime

A clean v10 install must NOT manufacture an original v9 backup, pretend to
have old email records, attach a legacy account or reuse migrated Data/Code
to make migration-only factories pass. The original source-verified 9-service
v9 upgrade constructor cannot correctly start a brand-new installation.

The new host-only module scripts/v10_fresh_first_party_signed_core.py
introduces assemble_original_v10_first_fresh_signed_core_by_host(...).

1. Verifies the **ACTUAL** original source-free offline fresh transaction,
   exact signed developer Ed25519 OCI archive and original inert normalized
   Compose candidate, then checks zero legacy held SMTP jobs, no original
   rollback/source volumes, no production authority.
2. Before any fresh database creation, validates the trusted private
   nonroot UID 65532 workspace, denies preexisting/symlinked first-install
   working roots, forbids /data and Docker socket access, active SMTP/IMAP
   secrets and external provider access. Kernel flock(LOCK_EX|LOCK_NB)
   keeps the entire Core generation exclusively owned by one original PID.
3. Constructs ORIGINAL first-party FileStore, KnowledgeStore and
   SchedulerEngine against genuinely NEW private SQLite databases and
   content-addressed file blobs; not renamed source-v9 databases and not
   fake implementation classes. Seeds **zero** v9 owners/projects, has no
   mailbox/account credential or SMTP/IMAP provider.
4. Adapts the existing signed Source Core's actual one-JWT/one-FastMCP
   SDK/ASGI tool attachment, strict JSON-RPC whitelist, per-action broker
   session fence and progressive catalog metadata (optional) to this fresh
   native Core. The same three grouped first-party MCP tools implement
   FileStore, Knowledge/FTS5 and Scheduler manual-only task registry.
   No plugin installs, WIT dispatch, mail sending, automatic scheduler
   worker or foreign source data are exposed.
5. The first authenticated principal creates their own fresh owner row
   *only on the JWT-signed Core create_project action*. Knowledge and
   manually created reminder mutations reject direct calls without
   authenticated Core signed-context guards; the agent cannot pick an
   owner ID or project group or directly execute a mail/provider job.
6. Reopens the actual complete signed fresh install/OCI verification AFTER
   real SQLite initialization and rejects a changed signed source/archive.
   A failed partial initialization leaves its dedicated directory
   quarantined; it is never deleted, reused or auto-promoted.
7. The fresh Core now adds an **independent HMAC-signed generation HEAD**
   across all original first-party SQLite/WAL/blob bytes and an externally
   supplied head SHA required BEFORE any second-generation SQLite open.
   The separate fresh service lifetime attaches the compiled original
   Rust Runner, drains SDK before sealing HEAD under a live exclusive lock,
   then reaps the kernel-pidfd child. Fresh native KnowledgeStore and
   SchedulerEngine now append separately HMAC-signed events INSIDE the
   exact original per-domain SQLite WAL mutation transaction. Generic
   after-commit plugin WIT delivery, **production-trusted** external monotonic
   publishing, SMTP/IMAP, production image and deployment remain blockers.

## Mandatory true first-install end-to-end OCI acceptance

tests/test_v10_actual_first_fresh_native_signed_core.py is added to the
nonroot networkless ORIGINAL complete-install GitHub Actions acceptance. Its
eight zero-skip cases run the same real offline fresh transaction and signed
archive verifier used by upgrades. An actual signed JWT/ASGI/MCP SDK call
then creates a project, a manual-only reminder and a Knowledge memory on
the actual original first-party databases, and reads back the committed
state together with a FileStore byte object. Unknown owner, arbitrary
plugin invoke and forbidden mailbox actions are rejected at the original
source-neutral strict Core ingress.

The third acceptance launches the ACTUAL source-built SHA-pinned Rust/Wasmtime
Runner under the fresh Core PID before its no-fork guard, binds a real
127.0.0.1 TLS listener and performs authenticated tools/list, project,
Knowledge and manual reminder writes through HTTPS. The trusted host stops
Uvicorn/SDK first, then releases the private Core lock, then reaps the
exact Rust child; it re-verifies the same signed fresh archive/installation.
The first clean TLS stop signs an independent HMAC physical HEAD over
files.db/knowledge.db/scheduler.db, all exact WAL/SHM sidecars and blob
directory membership. For the combined host, a **separate trusted host journal**, held under its
own Linux directory flock outside the first-party workspace, publishes the
exact independently HMAC-signed generation HEAD *while the original first-party
root lock is still held*. The next same-host factory derives the SHA and
generation ONLY from that independently keyed append-only journal, never from
MCP/HTTP or from a highest local witness file, BEFORE opening any SQLite.
The second clean stop advances the head from generation 1 to 2. A crash
between local seal and external journal append is quarantined, not replayed.
No automatic restart is claimed.

Two additional source-free negative cases verify that an unsealed stop can
NEVER reopen the working databases and that a forged independently pinned
HEAD, an altered real SQLite byte or a mismatched Ed25519 archive prevents
Core construction BEFORE any first-party DB is opened. Neither negative
test erases or rewrites user data, and no mail is ever replayed.

A sixth test now forces both first-party event appenders to fail AFTER
original KnowledgeStore FTS5+revision and SchedulerEngine job+history
mutations but BEFORE SQLite COMMIT; both domains roll back atomically.
Genuine signed JWT/MCP operations then commit exactly one independent
HMAC event per domain, preserved across HEAD 1 and HEAD 2. Generic WIT
plugin subscriber delivery is NOT enabled.

The seventh source-free case checks new SQLite WAL/SHM and StoredFile blob
file permissions 0600 throughout the full signed Core lifetime, even under
an initially permissive process umask, and restores the original mask on close.
The eighth tests independent host journal anti-duplication, exclusive Linux
lock, HMAC append-only chain and corruption refusal. The REAL signed
Core+compiled Rust TLS restart case now derives its previous HEAD from
that verified outside journal with no manually supplied head SHA.

The acceptance also tests that incorrect source commit and unrelated
signed fresh installation receipt cannot create any private Core root.
Every source-free installation test keeps all disjoint synthetic original
v9 fixture bytes unchanged; the production machine is never accessed.

This is integrated into the full source-backed container probe, explicit
source readiness manifest and the CI Python compile/changed-path contract.

## Remaining release-blockers — do not hide them

The original source-migrated v9→v10 host now runs real Core+Rust under two
signed independent HEAD generations. The new fresh Core now has a **distinct real original Rust pidfd child and
bounded loopback TLS/SDK lifetime** rather than a fake v9 source wrapper.
It now has an independent per-generation HMAC HEAD with a separate
witness root, a trusted **durable host-outside HMAC journal** and an optional
manual pin for diagnostic tests. The host journal proves bounded on-host
chain continuity only: a privileged host administrator restoring the entire
journal AND its HMAC key can still roll back both. A **truly independent
production monotonic authority/publisher**, host-level crash recovery
controller, generic
after-commit native HMAC event-to-WIT delivery/ack and complete plugin/mail domains
still have to be integrated before any real operator deployment. Fresh-installed mail accounts,
credential vault, tracking and analytics are not initialized or approved.
The signed developer OCI archive in these tests is NOT the published
rootfs nor official publisher-signed production release. The deployment
single-YAML still has a deliberate nonexistent entrypoint and digest.

The migration path still requires actual original v9 global writer-stop
and no-restart fence (#405), cross-SQLite crash-ambiguous scheduled mail
review before any sending (#381), effectful plugin grants and isolation
(#128/#136/#394), immutable release + rollback/Portainer operator cutover
(#130/#133), and separately retained monotonic host HEAD.

Both modes stay production_ready=false, live_cutover_authorized=false.
