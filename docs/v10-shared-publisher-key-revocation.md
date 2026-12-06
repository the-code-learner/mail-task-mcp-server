# Postmaster MCP v10 OSS — Cross-Core publisher signing-key block

**Opt-in development-only security change stacked after PR #191. No production WebGUI/MCP/mail/Portainer integration and no release/merge.**

## Scope

The host's publisher Ed25519 keyring in the earlier v10 prototype remains **process-local**. If an operator revoked a key in one Core worker, another already-running worker could keep its original trusted publisher key and independently accept an already-approved signed WIT contract.

This change introduces an **irreversible per-tenant, per-publisher, per-key shared signing-key tombstone** inside the same HMAC-authenticated SQLite reviewed-WIT ledger. It prevents approvals and *live* service callbacks using that key even if an old Core process still trusts the original Ed25519 public key. This is tenant-scoped: a project group administrator can block a signer for their own tenant but cannot silently revoke another tenant's signing authority.

This does **not** make the in-memory publisher keyring a distributed KMS or revoke a public key globally outside the reviewed WIT contracts in this SQLite ledger.

## Transactional retirement

1. A real Core admin session must be valid in `CoreSignedWitAdminReviewFlow` with a trusted host allowlist and explicit confirmation. The browser has an independent destructive `Block publisher key for this tenant` form, protected by HTTPS same-origin, session-bound CSRF and a confirmation checkbox.
2. The host resolves the **original previously verified package**, not untrusted publisher/key strings from HTTP. It verifies current Ed25519 publisher provenance and captures exact tenant, publisher ID and signing key ID.
3. `CoreSqliteReviewedWitPolicy.block_publisher_key_for_tenant_by_host` starts an authenticated `BEGIN IMMEDIATE` transaction across Core processes. It atomically CAS-tombstones **all** currently active WIT contract reviews using the signing key for the target tenant, inserts a new HMAC-protected signing-key tombstone and writes a keyed audit event linked into the original review audit chain.
4. Any attempt to re-review, resume after restart, or finish a WIT callback with that signing key now fails closed in every Core process. In-memory local review snapshots cannot override the persistent tombstone.
5. The tombstone remains active even if a separate Core process mistakenly re-trusts the same original Ed25519 key: it can no longer approve a signed WIT contract with that key for the blocked tenant. Only a **new signing key ID** can be reviewed, following the original trusted publisher and user-grant approvals.
6. Retiring one publisher in tenant A does not alter reviews or approvals in tenant B. This is intentional for the OSS tenant-as-project-group model, not a SaaS user-role feature.

The signing-key tombstone carries tenant, publisher, key ID, host actor and timestamp. Its HMAC binds all fields; the original HMAC audit chain records one `retire_publisher_key` event with the exact key scope. Opening a database checks that **every** such authenticated audit event corresponds one-to-one with the original authenticated tombstone, preventing an attacker from simply deleting a tombstone row to resurrect a key while leaving the audit log.

**Operational order:** write the shared key tombstone first, then independently revoke the same signing key in each local Core `CorePublisherTrustStore`. The latter remains a separate defense in depth. If a local trust store is already revoked but the shared tombstone was never committed, an operator needs a separately trusted offline recovery procedure; the current live endpoint intentionally rejects unsigned/unverifiable key IDs.

## Administrative browser UI

The opt-in `CoreWitAdminConsoleWSGI` from PR #191 now displays a destructive key-block action alongside each signed package. After a successful block it visibly marks the publisher as **Irreversibly blocked**, hides the ordinary contract-review button for that package, displays tenant-scoped tombstoned keys and prevents duplicate destructive requests.

Only a host inventory of **preverified signed packages** may be used. The user cannot supply arbitrary publisher key IDs, remote URLs, WIT capabilities, bearer credentials or raw WASM payloads via the browser.

## Tests

`tests/test_v10_shared_publisher_key_fence.py` exercises actual Ed25519 package and HMAC SQLite with:

- Original and second Core policies sharing the same review DB; blocking a key invalidates the first process's previously approved contract even though its Ed25519 keyring is still trusted.
- A real separate POSIX forked Core process atomically writing the tombstone while the original worker holds a review.
- Refusal of new approvals or resumption of any manifest for the blocked publisher/key/tenant, including after a repeated action.
- A separate tenant successfully reviewing the same signer, showing project group isolation.
- Negative cases for unconfirmed/plugin/cross-tenant administrative actions, no installation activation or selected user data permission changes.
- Detection of deleted tombstone rows, changed signing-key scope/MAC and missing authenticated audit link.
- Actual WSGI browser flow, wrong CSRF and confirmation denial, hidden review actions after blocking and no replay.

The dedicated CI also reruns the original in-memory reviewed policy, durable SQLite, signed WIT admin page and progressive tool permission regression suites.

## Remaining security work

- **Authenticated full database rollback** can still restore a complete old, valid, MAC-authenticated SQLite snapshot containing no tombstone. An **independent external monotonic witness**, outside this database and backed by trusted storage, is required to detect that; a local-only hash chain is not sufficient.
- A process may have sent a remote HTTPS request *before* a signing-key block is committed; effects already dispatched cannot be undone. Core revalidates the shared tombstone before accepting a final signed WIT proposal, and future requests fail.
- The WSGI console is an actual optional HTML application, but remains unmounted in production. Real authenticated middleware and external key provisioning must be reviewed before deployment.
- No arbitrary keyring API, provider POST, mailbox write, WhatsApp/LinkedIn credential or guest token is exposed by this extension.

All work remains in stacked draft PRs; production is unchanged.
