# v10 original signed JWT Core → exact kernel-child Rust Runner → HMAC event WIT

**Whole-system preproduction integration. No production deployment authority.**

This milestone connects two previously independently tested v10 groups
IN THE SAME ORIGINAL SOURCE-MIGRATED PROCESS:

- The genuine **nine-service original v9 DATA+CODE → eight private
  SQLite plus StoredFile blobs** clone, with independent immutable
  source/rollback, real FileStore+Knowledge+Scheduler writes and optional
  host-approved cached mailbox, served through one original JWT/ASGI/
  FastMCP **TLS 127.0.0.1** Core.
- The **original Rust/Wasmtime Runner** built from the pinned 128-crate
  Cargo.lock and spawned as the exact Linux kernel Core child, authenticated
  by PID + UID + pidfd + SO_PEERCRED, supervised by the same
  `OriginalV10MutableCoreRunnerSupervisor`.
- The already existing generic `CoreGenericTransactionalEventOutboxV10`
  and `CoreGenericEventHandoffV10` HMAC source and one-use SQLite
  WAL handoff, `CoreAuthorityLedger` signed Access session,
  `ScopedPermissionBroker` exact actor ACL and selected resources, and
  `OriginalCorePureWitEventBridgeV10` pure numeric WIT proposal.

## Host dispatch boundary

The supervisor now owns a **host-only** method
`dispatch_pure_original_wit_event_by_host`, not registered as an MCP,
WebGUI, task action or plugin-facing API.

It accepts **actual RS256 signed Access JWT headers** from the trusted
Core host, NOT a model-supplied principal or installation identity, and
requires all of the following before any WIT byte:

1. Same actual alive original v9-derived writable Core with its original
   Linux exclusive SQLite/blob locks, signed JWT session, and host-approved
   owner/project scope.
2. Same actual source-built **kernel-pinned Runner** socket and PID;
   no unrelated Runner process/same-UID path replacement.
3. Exactly the independently approved `com.postmaster.extensions`
   import-free WIT fixture, original installation SHA and generation 3.
   Verify the **actual loaded WIT** with a Rust IPC probe.
4. Same `CoreAuthorityLedger` instance and underlying PermissionBroker
   as the authenticated signed Core, NOT a parallel synthetic guest DB.
   The event bridge session callback must match the true signed Access
   JWT's current, revocable host session ID.
5. The original source event's **complete HMAC source chain** must
   validate. The original tenant, host-authenticated principal hash
   and exact resource-handle hash must match the signed JWT and
   host-selected resource, even before the existing event bridge checks
   exact schema/type/source-payload digest.
6. Active plugin installation/generation, scoped resource capability,
   host-owner approval and current WIT contract are independently
   rechecked against the real Core broker before the guest IPC and again
   before accepting a result.
7. The generic Core event bridge commits
   `prepared → in_doubt` to **FULL synchronous WAL before the
   actual guest IPC**. If the guest crashes, source/permission changes,
   worker is SIGKILLed or a response is lost, the event **must not be
   resent automatically**. Only this fixed, pure, import-free numeric
   WIT fixture may receive a verified synthetic scalar. Its accepted
   local receipt is **not a provider-side delivery confirmation**.

This integration never creates a new MCP tool or permits arbitrary
community plugin ZIPs, remote HTTP/IMAP/SMTP, contact updates, file
modifications, external sends or privileged guest APIs.

## Actual original-source Linux acceptance

Three mandatory **original nine-service DATA+CODE** source-backed,
nonroot `--network=none` OCI tests:

- Real signed Access JWT session → original writable Core + TLS
  `tools/list` → source-backed HMAC synthetic contact transaction
  + original resource and actor hashes → same original kernel-child
  Rust Wasmtime WIT event and durable one-use source handoff. The
  previously registered three Core MCP tools remain unchanged; a
  duplicate invocation refuses without a second attempt.
- A mismatched source resource handle or changed numeric source
  payload fails BEFORE any real Rust event WIT or even creating an
  event handoff attempt.
- Missing selected-resource grant, revoked original RS256 Access Core
  session and inactive/incorrect actor refuse execution and leave
  the event HMAC source unchanged.

All three tests must also **cleanly close the actual Runner and real TLS
server**, seal one original eight-private-SQLite/blob HMAC generation
and independent host HEAD with the same two Linux kernel locks, and
prove the original v9 DATA/rollback files unchanged. They increase
strict staged original acceptance from **132 to 135** cases and leave
every existing CI/restore/SMTP no-replay/Rust test enabled.

## Remaining production blockers (explicit, important)

- The demonstrated generic synthetic contact event is committed in its
  **own** same-domain SQLite with its outbox, not yet within each
  original migrated FileStore/Knowledge/Scheduler write. The original
  eight-SQLite HMAC seals deliberately reject hidden table additions,
  so this requires explicit schema-versioned migration and coordinated
  source event hooks, not a fake cross-DB atomicity claim.
- The original pure numeric WIT fixture has no external side effects
  and therefore its terminal acknowledgement **does not authorize
  provider-side effects**, scheduled mail delivery or plugin event
  outbox replay.
- Full generic plugin installation/supervision, dynamic MCP catalog,
  per-plugin WebGUI/service APIs, per-plugin WASM capabilities and real
  resource egress/secret broker are still pending. No arbitrary ZIP
  may run until **actual** Portainer/Linux network/FS/isolation tests
  and permissions #136/#394 are complete.
- Externally durable monotonic host HEAD, crash recovery for unsigned
  original private writes, actual source-owned SMTP ambiguity review,
  and complete versioned first/fresh install/migrate/rollback also
  remain production release gates.

**production_ready=false / live_cutover_authorized=false.** Neither
`main` nor the operator's installed v9/Portainer volumes are modified.
