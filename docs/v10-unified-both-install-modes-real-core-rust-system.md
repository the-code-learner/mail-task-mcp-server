# v10 original system: ONE factory, BOTH actual install modes, one Core+Rust

**Scope: 2026-12-13 OSS preproduction only. NO live installation, Portainer,
operator v9 volumes, provider egress, live SMTP/IMAP, production key, plugin
guest execution or public network. Keep the v9 operational.**

## Why the integration must be at the system boundary

Previously the original v10 candidate had an extensive proven offline
migration path for all nine genuine original v9 application services and,
separately, a real signed JWT/ASGI/FastMCP three-domain Core and compiled
Rust/Wasmtime Runner live over TLS. The entirely new first-install path
had a valid original offline transaction but no real native Core+Runner.

The v10 system must never pretend a fresh install has a v9 history.
Similarly, a valid signed image or v9 rollback from another candidate
must never authorize a different already-constructed Core.

The host-only v10_both_modes_original_host_boot.py therefore offers
assemble_original_v10_both_modes_core_runner_by_host(...), returning
V10BothModesOriginalHost. This SINGLE entrypoint handles either mode:

### Upgrade (existing installed v9)

- An independent Ed25519 developer release-manifest signer, exact archive
  bytes and immutable source commit; inert single-YAML preview and inspected
  v9 Docker-volume identities; full original one-shot DATA+CODE stage,
  all source secrets and original account state, legacy scheduled-mail
  HOLD in the real SQLite WAL and independent exact v9 restore are
  **rechecked before constructing any new private writable Core**.
- Its source mount must match the SAME original v9 stage and rollback
  used to construct the Core. Alternate valid receipt IDs are refused.
- A single trusted OS Core owns all eight source-derived private SQLite,
  FileStore blobs, native FileStore/Knowledge/Scheduler writers and
  source-HMAC same-transaction Knowledge/Scheduler atomic events.
- The same signed Core additionally attaches source-approved read-only
  mailbox (one JWT principal+tenant to one known original account),
  progressive reviewed plugin metadata, JWT/ASGI/FastMCP and the exact
  compiled Rust Runner as its Linux kernel child.
- Two separately host-HMAC sealed clean generation/HEAD receipts are
  mandatory across any explicitly operator-pinned source-safe restart.
  An ambiguous crash never becomes a clean restart or SMTP replay.

### Fresh (zero original v9)

- The actual original one-shot fresh offline transaction and signed
  developer archive/manifest are reverified with NO old Compose volumes,
  no imported historical SMTP jobs and no fabricated legacy database.
- Real original first-party FileStore, KnowledgeStore, SchedulerEngine
  are initialized only in disjoint private empty SQLite/blob storage under
  one nonroot exclusive kernel directory lock. No v9 owner seeds,
  provider secrets, mailbox accounts or scheduler workers exist.
- The same signed JWT session/broker and actual MCP SDK/ASGI tool router
  handles authenticated FileStore, Knowledge, owner/project creation
  and manual-only reminders, rejecting untrusted owner/project JSON.
- The exact source-built Rust/Wasmtime Runner is started as an OS child of
  that Core PID; its SHA256/pidfd/SO_PEERCRED identity is checked before a
  real ephemeral loopback TLS/SDK port is admitted. On host shutdown, SDK
  drains before releasing fresh private SQLite flock, then reaps the Rust
  child. The original signed fresh archive/transaction is verified again.
- Fresh now emits native KnowledgeStore and SchedulerEngine source events in
  the SAME first-party SQLite WAL mutation transaction, separately HMAC
  protected with actor/tenant/resource/source proof and no plaintext.
- A clean stop HMAC-signs the full first-party SQLite/WAL/blob snapshot
  under the still-held exclusive kernel lease. A next-generation host
  MUST supply an independently pinned HEAD SHA and pass exact physical
  before-SQL verification. Unsealed crashes and changed source bytes are
  refused with no automatic restart or mail replay.
- The independent *external monotonic host HEAD publisher* and real
  after-commit authorized WIT subscription/delivery remain blocked; they
  are not implied by the local signed HEAD or the source event journal.

## Unified host interface and release policy

The common wrapper has a single preflight_by_host(), serve(),
wait_until_ready() and request_shutdown_by_host("operator") interface,
plus exact runner_pid. It refuses to pass both fresh and upgrade host
arguments, cross-mode signed archives or any signature/source mismatch.

It refuses unauthorized host calls, does not expose a plugin tool endpoint,
never starts an agent-selected process and cannot call Portainer or Docker.
It uses only the existing trusted host-approved builder for each mode and
returns explicit mode/release limitations. No general plugin interface
is needed for deployment control; external plugins must never be permitted
to manipulate the host's install-mode or original DATA/CODE.

The full original nonroot networkless source-backed OCI acceptance tests
the BOTH-mode factory on:
1. Actual original nine-service upgrade → first full Core+Rust TLS/MCP
   generation with native source HMAC events, 4th mailbox read-only
   account fence, reviewed catalog → verified independent HMAC HEAD 1;
   exact separate signed source-pinned second original host generation
   with real Rust TLS/MCP → HMAC HEAD 2. v9 backup/source unchanged.
2. Actual fresh first install → native signed first-party FileStore,
   Knowledge, Scheduler and broker/MCP CRUD without any old source.
3. Actual fresh source-free first install → original compiled Runner
   SHA256/parent PID/pidfd/Unix peer authorization, real TLS/FastMCP
   signed project, Knowledge and reminder calls and ordered shutdown.
4. Negative wrong source commit, unrelated signed installation, caller
   owner injection, mailbox account injection, plugin invocation, and
   no accidental inherited original SMTP account or mail job.

All existing dedicated SMTP/DSN no-replay, signed local developer OCI,
Docker compose refusal, native WIT isolation and original v9 kernel source
forensics tests remain mandatory. NO skipped offline OCI source case passes.

## Critical missing pieces before an operator deployment

1. Official pinned, independently publisher-signed reproducible full v10
   image and genuine Core/Runner entrypoint; neither synthetic developer
   archive nor CI-only OCI probe is an actual deployable image.
2. Complete installed runtime mail/analytics/account provisioning, durable
   Settings and plugin package state. Fresh clean signed HEAD1→HEAD2 and
   source-atomic native events are implemented offline; trusted external
   monotonic HEAD publishing and operator-approved recovery still missing.
3. Real original v9 host-global stopping of ALL writers and permanent
   old-auto-restart fence before any physical source snapshot. Especially
   explain live analytics.db physical SQLite drift / FD fork issue #405.
4. Crash-safe SMTP sending/in_doubt against both original Scheduler and
   native Core WAL; no automatic retry/replay without verified acceptance
   or explicit owner review (#381).
5. Real arbitrary signed effectful WASM plugin installation, Core-granted
   Android-like capabilities, Wasmtime/Linux isolation and external
   egress, native after-commit event → generic WIT durable ack with manual
   review on ambiguous crash (#128/#136/#394).
6. Immutable independently signed production OCI + versioned single-YAML
   operator-owned v9 upgrade/fresh install, true zero-loss migrator,
   host-approved reversible cutover and validated v9 rollback (#130/#133).

The explicit host result and Compose provenance remain
production_ready=false / live_cutover_authorized=false. No developer
fixture should be operated against actual installed v9 DATA or user host.
