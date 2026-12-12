# Postmaster MCP v10 — Core contact service read → permission broker → real Rust/WIT

**Development-only stacked draft.** This change is stacked on PR #156 (actual import-free WIT extension execution), #155 (multi-tenant extension registry), #154 (single multi-tenant MCP catalog), #153 (exact tenant/install/digest/generation grants), #152/#151 (host-verified session and durable Core authority) and #150 (SQLite paired-domain effect fencing). No live v9 WebGUI/MCP/server integrations, no installed beta updates, and no Portainer YAML changes.

## Purpose

This PR connects **one real Core-owned SQLite service read** to an **actual typed Rust/Wasmtime WIT guest invocation** without allowing the guest to reach the Core's database, hold a Core session, access arbitrary services or mint a grant.

The Core service is the **isolated synthetic CRM domain** `ContactStore` from existing v10 development tests, **not** Postmaster production contacts and not a new mail/account data read API. The data flow is nevertheless real: the contact row is read from tenant-specific SQLite storage under a simultaneous Core actor/session/install and plugin permission fence, and a single whitelisted numeric value is passed to the actual compiled Wasmtime guest over the authenticated Unix Runner IPC.

## Capability and data contract

The only selected Core operation implemented is `contacts.list_full`, against one **explicitly selected** resource such as `contact_1`. Its complete authorization chain is:

1. Host supplies an authenticated `TrustedCaller`, a Core-verified installed `VerifiedArtifact`, and the selected contact ID. The guest cannot supply or override the tenant, artifact identity, session, capability or resource.
2. The current tenant's `SurfaceRegistry(multi_tenant=True)` must contain the exact Core-defined `contacts.service.lookup` **service** surface, export `on_service`, with required capability exactly `contacts.list_full`. Other plugin surfaces/exports cannot be used to read the contact.
3. Trusted host actor policy authorizes the read. The `CoreAuthorityLedger` issues a ticket bound to the host session, tenant/principal, current installation generation, resource and `contacts.list_full` ACL. The `ScopedPermissionBroker` independently supplies a **non-legacy, exact selected-resource grant with `visibility=full`** for that capability and installation.
4. `CoreContactReadGateway.read` opens the Core contact SQLite connection and `SqliteAtomicGrantFence.transaction`, which attaches the Core broker DB on the same filesystem in rollback-journal mode, reserves both databases via `BEGIN IMMEDIATE`, revalidates the *original* ticket and scoped grant, then selects the contact row using both `tenant_id` and `contact_id`. No Core record is updated.
5. The host checks a bounded `engagement_level` of 0–5 and returns an **internal, non-serializable-by-design (not exposed to guest)** `_AuthorizedContactSnapshot`. No contact ID, email, message, recipient, credentials, grant, session or SQLite handle crosses the WIT boundary.
6. `CoreContactWitServiceAdapter` passes the single approved scalar to the existing real `evaluate-extension(surface-kind:u32, scalar-input:u32)->u32` Rust Component Model export with `surface_kind=service`, i.e. numeric kind 3. It uses Wasmtime fresh Stores, bounded fuel/memory, empty WASI/host import linker and Linux peer-verified Unix IPC from #156.
7. `CoreWitExtensionDispatcher` independently checks the exact active surface, resource policy, session/ACL/install and scoped grant again before and after the `await`, under a broker SQLite reservation. `CoreContactReadGateway.revalidate` then **also** rechecks the ORIGINAL read ticket and grant under a paired Core/broker SQLite transaction, and re-reads `engagement_level` and `revision`. If the contact changed, any grant/session/ACL/install was revoked, or the actor/tenant policy changed, the result is denied.
8. The only returned object is a bounded **host-only** `CoreContactServiceProposal` containing tenant, contact ID, revision and an untrusted validated numeric scalar (fixed development WIT transformation: 48 + engagement). There is **no data update or outbox entry**. The Rust guest never receives a Core service import or direct access to Postmaster data.

Granting `contacts.edit` does **not** grant `contacts.list_full`. Selected-resource grants for contact A do not allow contact B; identical code/artifact SHA in another tenant does not inherit approvals. A grant with `visibility=none` or `scope=all_authorized` is explicitly **not sufficient to disclose any Core field**, even if it matches the service/operation. The user must approve the precise contact with full visibility. The same original grant ID must still be valid after the WIT guest returns; a revoke followed by a fresh approval cannot revive an earlier in-flight invocation.

**Privacy note:** The Core explicitly chooses to disclose only the approved engagement scalar (0–5) to the sandboxed guest **after the protected read commits**. If the user later revokes the grant, an already disclosed scalar cannot be retrieved from the guest. The post-WIT fence prevents serving a stale/unauthorized *result* but is not a retroactive information erasure mechanism. Production Core services need per-field data classification, visibility policies, retention rules and audited access.

## Tests and CI

`tests/test_v10_core_contact_read_wit.py` has independent **Core-only SQLite authorization tests** and **real Rust/WIT cross-process tests**:

- contact resource read denied with no approval, an edit-only approval, a different resource, or wrong tenant;
- a grant backed by the wrong broker or an explicitly unprotected Core contact store cannot be used;
- two tenants with different installed instances and distinct selected-resource grants read only their own rows;
- session revoke, actor ACL revoke, install disable, Runner generation replacement, grant revoke and revoke→new approval all invalidate older snapshots;
- Core contact revision and engagement changes during a WIT execution block its final proposal;
- actual imported-free WIT fixture reads real Core-approved scalar, returns expected typed value through Linux SO_PEERCRED IPC, does not mutate priority or create an outbox event;
- malicious forged surface, wrong plugin, wrong export, wrong capability and unexpected guest proposal fail before data access or return;
- previous real Rust/WIT extension, scoped grants, tenant-surface and Core authority tests remain green.

Dedicated `.github/workflows/v10-core-contact-read-wit-ci.yml` runs the gateway tests before and after building the actual Rust Runner, executes the end-to-end typed guest, and replays the prior security regressions. Real Rust/IPC tests are **explicitly skipped** on unsupported non-Linux/root hosts without a compiled Runner. The GitHub CI supplies a non-root Linux Runner and built binary, so these tests must run there.

## Security scope and remaining production blockers

- `ContactStore` here is a **v10 synthetic Core fixture**, not the production Postmaster contacts, email or file storage. Replacing it with live Core data requires a new trusted adapter with real account ACLs, schema migration safeguards and audit/privacy review. This PR only proves the architecture and complete typed real execution path.
- The guest does **not** yet call a dynamic WIT *import* to request a service. Core selects one operation in advance, performs the read itself and passes a bounded scalar to a pure WIT export. Future dynamic Core service imports will require mediation on every host callback, no ambient privileges, strict canonical WIT ABI contracts and per-operation quotas. No plugin-to-plugin service invocation or third-party HTTP is wired.
- Do not use a generic `list_full` grant as an implicit right to view all contact fields: this slice discloses **only the single approved numeric engagement field**. It does not expose a contact name, address or message body to the guest.
- `SqliteAtomicGrantFence` supports only **two local rollback-journal SQLite files on the same filesystem**. Remote DBs, WAL, distributed effects, networks, filesystem writes, delayed event delivery and streaming require independent fences/leases. The final **result delivery** cannot be made atomic with a subsequent revocation.
- The Rust Runner still uses fixed development WAT fixtures, **not a signed dynamic WASM installer**; a production trust store, artifact attestation, per-tenant worker isolation, hard wallclock process termination, cgroups, host-API mediator and rehydration from persisted metadata are required.
- Authentication objects are **host assertions** here: this code is not attached to live MCP OAuth, actual WebGUI endpoints or login middleware. The earlier opt-in Cloudflare Access JWT tests do not imply deployed authentication.
- Production extension surfaces for mail events/guards/filters, CRM editing, service providers and UI slots are still **not executed** with side effects by this slice. No v9 release, merge, or Portainer single Compose YAML modification is made.

This is a bounded first **Core-service vertical slice**, not a general-purpose plugin service bus or a production-ready Core privilege broker.
