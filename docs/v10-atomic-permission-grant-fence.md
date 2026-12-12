# v10 — SQLite grant revoke / Core effect transactional fencing

**Status: isolated development prototype, not enabled by v9 production.** This draft PR is stacked on the real typed CRM WIT vertical slice in PR #149 (which stacks on #148/#147/#146/#144 and reuses broker #135). No production data, Portainer YAML or live MCP code is modified.

## Why this exists

The original v10 CRM Core write path checked the user and plugin permission immediately before writing, but the Permission Broker and contact domain were separate SQLite files with separate transactions. A concurrent grant revoke could commit **after the authorization check but before the Core contact UPDATE**, permitting a write based on an already-revoked grant.

## Implemented

`src/postmaster/plugin_atomic_permission_v10.py` adds a **trusted Core-only `SqliteAtomicGrantFence`**. For a local Core SQLite domain transaction, it:

1. Requires an actual disk-backed `main` database and an independent existing Permission Broker SQLite file on the same filesystem; rejects in-memory DBs, existing transactions, WAL/MEMORY/OFF journaling, weakened synchronous modes and alias/path collision. No external file path is accepted from a plugin.
2. Attaches the Broker DB using a fixed internal alias and starts `BEGIN IMMEDIATE` on the single connection, reserving write access across the attached databases. This *serializes revokes issued through the Broker SQLite ledger* with Core mutation transactions, even if they originate from separate connections/threads/processes.
3. Revalidates the host-provided exact `PermissionDecision` grants against the attached broker ledger using the **actual grant ID, plugin ID, artifact SHA-256, operation, visibility, selected resource or all-authorized scope, expiry and not-revoked flag**. Nothing in guest output can mint a decision, broaden a grant or select a broker path. Plugin-owned implied grants are explicitly unsupported by this limited fence.
4. Reads and updates the synthetic CRM contact under the same transaction, matching the tenant and expected optimistic revision, and appends the `crm.priority.updated.v1` outbox row with the contact write. Any validation, guest proposal or outbox failure leaves both domain records unchanged.
5. Commits *before* detaching the permission ledger. A competing revocation either linearizes before the reserved lock (so the write is denied), **or after the Core write+outbox commit**. The domain transaction never releases the broker lock before committing.

The trusted Core actor/tenant/resource/catalog policies still run through `BrokeredToolHost.pre_effect()` **before** the combined SQLite transaction. Doing these Python broker callbacks *after* obtaining the SQLite writer lock risks lock inversion with the Broker's Python write mutex. The new in-transaction exact-grant verification eliminates this check-to-use hole **for broker grant revocations**, without claiming an atomic fence over all in-memory permissions or external services.

## Evidence and security tests

- Deterministic two-thread test holds a live two-DB transaction while a separate revocation request tries to commit: revocation must not complete until after the domain commit.
- Explicit revoke *between Core preflight and lock acquisition* must be detected and fail without a contact or outbox update.
- Revoke already committed before acquisition, changed plugin digest, expired grant, invalid decision, stale contact revision, invalid guest priority, outbox insertion failure, and unsupported SQLite WAL/memory/preexisting transaction are all negative cases.
- The previous real Rust/Wasmtime WIT → authenticated IPC → Core SQLite CRM tests are run again through the fenced ContactStore path by the existing WIT CI.

## Limits before production

This is **not** a universal distributed revocation fence. It is valid only for the local SQLite rollback-journal ledger and domain DB on the same filesystem, with all grant revocations through the *same* Permission Broker database. It cannot cover PostgreSQL, separate hosts, HTTP requests, filesystem writes, external APIs, WebSocket streaming or a Core service already using WAL. Those require a commit authorization token / generation-based lease or an equivalent transactional coordinator.

An actor/resource ACL or Tool Catalog retirement exists in Python memory, not in this locked SQLite ledger: it can still change after the preflight callback. Production must persist or generation-fence these authority sources too, or apply additional context-specific transaction locks, including actual user/tenant/account ACLs. Existing Core contact data and ACLs are NOT migrated; only a synthetic table is modified here.

SQLite `BEGIN IMMEDIATE` and cross-file rollback journal behavior is checked via real concurrent connections. This does not establish a general crash-recovery guarantee on every host/filesystem; production needs explicit power-failure simulation, backups, SQLite feature/config parity and multi-process soak tests before enabling it. Core-side audit for denied/partial dispatches remains a separate requirement. Do not merge this draft as complete production permission security.
