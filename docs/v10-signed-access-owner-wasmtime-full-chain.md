# Postmaster MCP v10 OSS — Real signed Access admin + owner consent through actual Rust Wasmtime Component Model

**Opt-in end-to-end Linux CI test stacked on PR #203. No v9 WebGUI/MCP/mail/Portainer activation.**

## The complete independently authenticated trust chain

This PR is a nonroot Linux integration test of the actual v10 Rust Wasmtime **four-import** Ed25519-signed WIT guest, not a mocked guest or a design document. It compiles the original `plugin-runner` Rust executable and starts it using the actual signed package installer, authenticated Unix IPC, typed Core service bridge and reviewed publisher package. The Core performs one pinned HTTPS provider GET through the existing **test-only TLS transport stub**; no external API or credential is needed.

Two completely different Cloudflare Access-style JWTs are independently signed by a fresh ephemeral 2048-bit RSA key during CI:

- `selected-admin`: locally verified RS256 issuer/audience/type/expiry, mapped to an original `cf_...` principal in `tenant-a`, bound to the original durable Core Authority Ledger session. This user is explicitly allowlisted to review signed WIT resource scope and grant original resource-management ACLs.
- `selected-owner`: independently signed and bound to a **different** `cf_...` principal and separate original Core session in the same project group. This owner is host-verified in the administrator's bounded original owner directory. The owner has **no Core admin approval authority** and cannot use admin WebUI routes.

There are **zero automatic grants** when the original publisher WIT has been reviewed and the Rust component is already installed. An independent runtime actor's existing original Core session and contact/provider ACL remain necessary.

The test drives actual HTTP-style WSGI traffic through `CoreSignedWitAccessGateway` to:

1. Admin `POST /admin/v10/wit/select-resources` presents the signed original WIT's exact selected contact + approved provider destination.
2. Admin **separate** `POST /admin/v10/wit/save-resources` confirms and persists the current host HMAC reviewed resource inventory (still no user grants).
3. Admin `POST /admin/v10/wit/owner-grant` **separately**, followed by second HMAC/CSRF `/owner-confirm`, assigns the verified owner the original Core management ACL for `contact_1`.
4. The owner can now see three selected contact WIT capabilities, but the Rust guest still has no grants.
5. The admin separately assigns `linkedin_api` to the same owner, after which five requirements appear on that owner's independently authenticated WSGI page.
6. The owner approves **five distinct** selected scoped grants through original signed review `/owner/v10/wit/stage` and `/approve`: contacts engagement, priority, masked read, provider scalar read and the separately required `network.http.request` to the approved HTTPS GET endpoint.
7. Only then does the real signed Rust Wasmtime guest execute all four original WIT imports, emit the expected bounded scalar proposal `2297`, perform one Core-only pinned HTTPS GET and finish with independently checked service receipts. No contact identifiers, JWT, destination URL, provider bearer secret, guest-grant minting tool or internal SQLite handle is exposed to the WASM guest.

## Critical original owner revocation while guest has already performed four imports

A second test wraps the original **actual Rust Runner** guest IPC invocation: once all four genuine WIT callbacks and the provider HTTPS GET have completed, but **before the Core accepts the guest's final signed proposal**, it performs a fully authenticated admin browser revocation:

- Browser `/admin/v10/wit/owner-revoke` requires the existing original Core owner ACL and revocable admin session.
- Browser `/admin/v10/wit/owner-confirm` requires the staged one-time HMAC digest, distinct same-session CSRF and explicit checkbox.
- Under a single original SQLite Permission Broker `BEGIN IMMEDIATE`, the Core invalidates the original owner ACL revision and **atomically retires the three scoped consent-backed contact grants**.
- The already-returned Rust scalar proposal is **rejected** by the Core's final original permission and resource-owner ACL fence, although the Core provider GET may already have occurred. Subsequent attempts do not perform another HTTPS call because the original contact grants have been revoked.
- The two independent provider/network grants remain valid; revoking one contact does not inadvertently revoke another resource.

A third test binds the original **three stable MCP tools** and proves a cached schema digest/descriptor cannot bypass the newly revoked original owner ACL after one successful full signed WASM invocation.

A fourth test proves shared publisher-key revocation stops the still-running Rust guest, and the admin WebUI can **still** revoke old contact owner ACLs despite the publisher block. The Core returns zero additional provider requests and clears its original service/transport leases.


## Real Core source-lifecycle security regressions

The stacked real Wasmtime scenario now additionally verifies that:

- Three signed contact WIT imports discover the **same existing tenant-a contact** that the actual Rust guest callbacks read; tenant-b has a different stored contact that cannot be selected in tenant-a. The source lookup rejects unsupported capabilities, raw URLs, wildcards, non-existent contacts and provider IDs with a mismatched tenant.
- Removing the contact from its genuine CRM SQLite database **before** the admin resource-selection POST rejects the browser's previously obtained CSRF-confirmed selection. No saved host resource plan or plugin grant appears.
- Deleting the same Core contact **after** an authenticated owner stages a specific grant but **before** their final confirmation rejects that exact staged browser POST. The original owner-consent SQLite ledger remains empty.
- After all five real owner grants and a successful actual Wasmtime invocation, deleting the shared Core contact makes the subsequent real guest execution fail closed. No further provider HTTPS GET is observed.
- Retiring the actual tenant's approved HTTPS provider destination after one legitimate real guest invocation prevents an additional provider GET, even though the previous owner consents are still stored.
- Two additional strict **mid-result** races delete the real CRM contact or retire the real HTTPS provider **after all four actual Rust/WIT callbacks (including GET) have executed, but before final Core receipt acceptance**. Both must reject the otherwise valid proposal, close all original service/quota leases, and prevent an additional outbound GET.
- Original resource-owner revocation and publisher-key emergency block tests continue to exercise the independently signed RSA admin/owner JWT browser paths, Rust callback end-result fence, and cached MCP descriptor.

The tested source state is therefore not a separate fake authorization callback: the actual host's mutable Core CRM/egress resources and actual running WASM service both resolve the **same original records**. This does **not** establish production readiness or independently durable anti-rollback of the whole Permission Broker SQLite database.

## Scope, test-only policy doubles and remaining integration

The full signed-JWT admin/owner → Rust Wasmtime scenario now uses **the actual `CoreWitHostResourceResolver`** from PR #201, bound to the **same existing tenant-scoped `ContactStore` SQLite instance** used by the Wasmtime Core service callbacks, the **same original Permission Broker**, and the **same original approved HTTPS destination registry** used for pinned Core-only network GET. There is no separate synthetic resource-existence allowlist or duplicate contact fixture. This is still a development Core CRM contact database, **not** the deployed v9 address book; a production contact/file catalog adapter remains a separate prerequisite.

Core publisher and WIT signatures are Ed25519 (already validated by production-independent v10 Rust/Crypto paths); admin and owner login JWT verification is RSA RS256 with pinned ephemeral test JWKS. Core session/ACL/selection/grant checks are the original SQLite broker, and the WASM guest only sees bounded scalar operations.

All tests are gated on real nonroot Linux with `SO_PEERCRED` and a compiled Rust Runner. CI builds the Component Model and runs the new real guest tests and older owner Wasmtime/durable review E2E regressions.

**Still explicitly unfinished for any production enablement:** the v10 gateway is unmounted; a real Postmaster contact/file catalog adapter, trusted live Cloudflare Access issuer/JWKS/HTTPS origin configuration, host-owned verified owner directory provisioning and broker database whole-snapshot anti-rollback witness are separate prerequisites. There is NO multiuser SaaS/closed-source implementation in this repository.

No merge, release or Portainer rollout occurs.
