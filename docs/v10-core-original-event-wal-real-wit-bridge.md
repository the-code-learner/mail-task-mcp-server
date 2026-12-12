# v10 original Core SQLite event -> actual Rust/Wasmtime WIT: one-use acceptance

**OSS, draft, development-only.** This is the first actual native
Core-event-to-Wasmtime integration on the signed v10 migration chain. It
runs only an import-free, pure numeric Rust fixture. It has NO network
imports, external provider effects, SMTP, user data access or production
startup. Do not extrapolate its receipt to an effectful plugin.

## One actual end-to-end path

1. A verified Core host modifies a synthetic original contact row inside
   `BEGIN IMMEDIATE` on a private 0600 SQLite FULL WAL; in the SAME
   transaction it calls `CoreGenericTransactionalEventOutboxV10.append_under_domain_transaction`
   to append a HMAC-signed after-commit event. Domain and event commit
   together. Its opaque source event is never guest-supplied authority.
2. The actual original `CoreAuthorityLedger` and
   `ScopedPermissionBroker` attest host actor, logged-in session, resource
   ACL, exact installation tenant/artifact SHA/generation, selected
   `contacts.edit` permission and original event WIT surface. The broker
   holds a real SQLite `BEGIN IMMEDIATE` permission fence for the
   preflight. There is NO fallback when the principal/owner/plugin grant
   is missing.
3. `CoreGenericEventHandoffV10` HMAC-audits the original source row
   and registers a one-use target attempt. The host repeats the actual
   broker check, then durably commits `prepared -> in_doubt` on the same
   Core event WAL *before any guest IPC*. If a crash occurs after this
   point, the attempt is quarantined, NOT retried.
4. Before arming the attempt, the Core rereads the **original
   committed source event** after verifying its full HMAC chain. The
   original event's sealed payload SHA-256 must equal the canonical
   digest of the numeric scalar, tenant, original authenticated actor,
   WIT event surface and host-resolved resource. The scalar in the
   integration test is read from the original Core domain contact row
   inside the same transaction that signs the event. An agent cannot
   choose a different, yet otherwise valid, scalar after that commit:
   it is denied BEFORE a guest attempt is consumed. Original event
   principal, tenant and schema are independently matched as well.
5. Only then does the existing `CoreWitExtensionDispatcher.propose`
   call the actual native Rust/Wasmtime `com.postmaster.extensions`
   import-free `on_event` numeric WIT export over a peer-authenticated
   Unix socket. It rechecks original logged-in session, Core resource
   actor policy and selected scoped grants before AND after the awaited
   IPC. The fixture cannot mutate Core or access network/files.
6. The trusted Core verifies the exact returned tenant, tool surface,
   installation identity and bounded scalar. It repeats an independent
   broker/owner/session reservation and records a HMAC-bound digest of the
   pure WIT result as terminal `accepted`. No guest-provided receipt or
   payload digest alone can authorize an effect.
7. If the Runner fails, times out, the request is cancelled, the plugin
   or user permission is revoked, or the actor disappears after step 3,
   the WAL still records `in_doubt`. There is NO autonomous replay,
   queue restart or grant restoration. Owner/manual review is separate.

This bridge explicitly accepts **only the original fixed synthetic
development WIT fixture** (import-free numeric proposal, one
`on_event` export, scalar 0..7, bounded output 0..127). It rejects
any arbitrary plugin artifact or effectful WIT contract. A v10
production dispatcher must use independently reviewed typed WIT
contracts, host resource resolution and actual kernel isolation, and
must not reuse the synthetic numeric proof as receipt of an external
provider effect.

## CI gates

The new GitHub workflow builds the real locked Rust Wasmtime Runner,
requires non-root Linux, real `SO_PEERCRED` authentication, then runs
thirteen **non-skipped** integration cases: actual source domain update +
event WAL + Core session + SQLite scoped grant + Rust WIT numeric
execution + terminal durable ack; missing grant, wrong actor ACL,
cross-tenant request, forged event source, missing owner approval,
stale signed generation, lost Runner after pre-IPC arm, scoped-grant
revocation after actual guest result, asynchronous cancellation after the arm, post-commit scalar
tampering, source event SHA tampering, and actor/tenant/resource/schema
canonical digest mismatches. It separately reruns all **25 existing original
transactional source + actual SIGKILL handoff tests**.

## Critical remaining blockers

This proves an **actual pure WIT execution**, NOT generic plugin-event
delivery for arbitrary signed Wasm, exactly-once external effects, a
published stable v10, lossless migration into a user machine, or
operational supervisor restart. In particular:
- The source event and handoff are in one SQLite, but the Core broker
  authorization database is independent. A final grant check and
  SQLite acknowledgement cannot be atomically coupled across those
  databases. This is safe only for the import-free, side-effect-free
  numeric development probe.
- Production needs a durable worker with independently bounded retries,
  no-replay for uncertain external effects, actual receipt attestation,
  idempotent dispatch, owner review and permission-epoch fencing.
- Original v9 DATA+CODE staging, all existing accounts/projects/email,
  clean first-install, signed independent OCI publisher, safe WebGUI/MCP
  migration and one-YAML rollback must all pass real host admission
  tests before touching live data.

The entire implementation is Core-owned and provider-neutral. Any
actual messaging/provider integration belongs in its independent
plugin repository, not here.
