# v10 — transactional authority over sessions, actor ACL and plugin installation

**Isolated development prototype only. No user login provider is wired and v9 production is unchanged.** This draft stacks upon the local grant/commit fencing in PR #150, real WIT CRM execution in #149 and authenticated Rust IPC in #148.

## Scope of the security improvement

The previous two-file SQLite `BEGIN IMMEDIATE` fence serialized **Permission Broker grant revocations**, but user logouts, per-resource actor ACL updates and plugin deactivation were in-memory host callbacks. Those could be revoked just after the pre-effect check, leaving a gap before the SQLite Core write.

This branch adds a **durable Core-owned authority ledger** in the existing Permission Broker SQLite database. All three authorities now participate in the same reservation and write-commit ordering as the Core grant and synthetic CRM contact+outbox.

- `v10_core_sessions`: opaque random host-issued session IDs, verified caller principal+tenant, expiry/revocation time and monotonically increasing revision. The session ID is **never sent to a guest, WIT component or plugin-controlled MCP argument**.
- `v10_actor_resource_acl`: explicit per-tenant, principal, resource and operation allow/deny state plus revision. Default deny. ACL updates are host-only, requiring explicit authenticated authorization.
- `v10_plugin_installations`: exact tenant/installation/plugin/digest, Runner generation, activation state and monotonically increasing revision. Old artifacts cannot disable newer digests. Installer must source VerifiedArtifact and generation from **trusted attestation**, not a manifest claim.
- `AuthorityTicket`: host-internal preflight snapshot containing only Core-owned identifiers and revisions, issued after verifying the currently authenticated session, installed artifact and matching actor ACL. This is **not a guest bearer token** or an authentication mechanism.

## Cross-plane call sequence

1. Core binds `TrustedCaller` and an opaque session ID from its **host-authenticated context**; a plugin must never supply these. The trusted installer registers the exact `VerifiedArtifact` and Runner generation. Core also keeps existing `BrokeredToolHost` plugin-grant/actor checks.
2. Before the real typed CRM WIT invocation, `CrmWitProposalDispatcher` issues an `AuthorityTicket` against the persisted Core policy. The guest still receives only bounded engagement, not a session, tenant, contact ID, grant or credential.
3. After the Rust/Wasmtime proposal, the Core pre-effect callback rechecks live broker grant and actor policy. To avoid a Python lock inversion, this callback executes **before** the SQLite two-file write reservation.
4. `ContactStore.commit_proposal` with `authority_required=True` starts the existing combined SQLite fence and revalidates the original grant, session identity+revision+expiry, actor ACL revision/allow state, exact plugin digest+generation+enabled state and resource/operation **under the held SQLite ledger writer reservation**.
5. The Core performs a tenant-scoped optimistic-revision UPDATE and inserts its event/outbox row in the same transaction. Competing revokes/logout/ACL changes/disable operations either commit *before* this fence and prevent the write, or commit *after* the Core domain+outbox transaction. No arbitrary guest DB access exists.

The prior unprotected `ContactStore` mode is preserved **only through explicit `authority_required=False` opt-out in isolated legacy synthetic tests**. The default now requires a host-issued authority ticket (`authority_required=True`) and fails closed if it is missing. This is not a switch enabled in production Postmaster; no production-facing plugin API is activated.

## Concrete tests

The dedicated Python CI exercises session logout, ACL revocation and plugin disable between ticket issuance and Core commit; original and new session isolation; stale actor ACL revision even after re-approval; old/new digest+Runner generation isolation; tenant/principal/resource mismatch; invalid/unauthorized host mutations; and three separate-connection/thread races in which the Core holds the combined transaction while a concurrent logout/ACL revoke/disable must wait.

The Rust WIT pipeline exercises real Wasmtime guest execution and subsequent Core rejection of session logout, ACL revocation and plugin disable while a request is in flight, plus generation replacement. Both regression and outbox rollback tests remain.

## Remaining production limitations

- **No real session authentication or session binding yet**: `TrustedCaller`, `VerifiedArtifact`, and the host-supplied session provider are Python metadata and do not themselves prove authentication. A genuine MCP auth adapter must cryptographically or server-side bind sessions to logged-in users and tenant/account ACLs before activation. Plugin code can never construct valid Core identities.
- **No global lifecycle fencing yet**: in-memory Tool Catalog retirement and other event loops must be driven by the authoritative persisted install disable/upgrade operation first. A retirement that *only* mutates in-memory registry can still race with a Core transaction after the preflight callback. Integrate every lifecycle path with this ledger.
- **Scoped local SQL only**: The SQLite fence applies exclusively to on-disk, rollback-journal ledger and domain databases on the same filesystem and to changes to these exact ledger tables. Network requests, OAuth/WebSocket streams, distributed databases, filesystem effects and WAL-backed Core stores need independent revocable leases/fencing tokens and cancellable I/O.
- **No actual Postmaster contact tables or UI**: the sample CRM is synthetic; it does not change installed v9 Accounts, Contacts, Tracking, Files, Scheduler or WebGUI state. Existing app ACLs must be represented consistently in the ledger or consulted by a transactional system of record.
- **No durable cross-service audit/event consumer**: the Core contact+outbox write is atomic within this SQLite transaction, but actual outbox delivery, crash recovery, idempotency, job leases and actor/audit provenance need production implementation.
- **No dynamic signed plugin installer or production Runner lifecycle**: all Rust guest examples are explicitly gated development fixtures. Publisher verification, feature permissions, Sandbox quotas, WIT bindings, network mediation and plugins-to-Core granular services are future work.

No PR merge, release, migration or Portainer single-YAML modifications are performed.
