# Postmaster MCP v10 OSS — Two-step Core admin review for signed WIT contracts

**Development-only host API, stacked on draft PR #188. No production WebGUI, REST/MCP endpoint, mailing service, installation, release or Portainer integration.**

## Why a two-step workflow

A publisher signature identifies the author of a WASM/WIT bundle, but does **not** make its requested capabilities safe or user-approved. A future plugin administration page needs to show exactly which Core service operations are requested, make the administrator explicitly confirm that exact metadata, and invalidate any old approval when the session, signer, target code or service implementation changes.

This PR adds an in-process **CoreSignedWitAdminReviewFlow** in front of the HMAC-authenticated persistent review policy. It is not a new account/role system and never grants runtime access to contacts, mail, files, providers or networks. The runtime Core Permission Broker continues to require independently approved selected-resource permissions on every guest WIT callback.

The host passes a fixed allowlist of administrative `(tenant_id, principal_id)` pairs from trusted configuration. A `TrustedCaller` and revocable Core `session_id` must originate from actual host authentication, not an MCP request, unsigned plugin manifest or browser form field.

## Administrative state machine

`stage_by_host(caller, session_id, verified)` first checks the trusted host allowlist and an active Core session row in `v10_core_sessions` under the Permission Broker's SQLite transaction. It then verifies the current Ed25519 publisher key, canonical WIT v2 manifest, service registry and host-attested exact service release fingerprints. It captures the actual local service implementation identities and creates a random, **one-use, 60–900-second** review request. A restart loses this in-memory draft; it is not replayed or auto-approved.

`preview_by_host(...,request_id)` rechecks the same live Core session, signing authority and exact Core registered implementations. It returns admin-facing metadata only: publisher, plugin, signed WIT digest, slot ranges and capability names, plus the independently required `network.http.request` permission when the manifest contains a typed provider read. It does NOT contain live user resource IDs, contact data, remote URLs, bearer tokens or Core session identifiers.

The `review_digest` is an HMAC-SHA256 over the **entire exact proposal**, including tenant, actor, the Core's real session ID (not returned), publisher/key ID, bundle SHA, WASM SHA, canonical WIT SHA, host implementation build fingerprints and a fresh random request ID. It serves only as a **UI comparison token**, not an execution credential.

`approve_by_host(...,displayed_review_digest,user_confirmed=True)` requires the same authenticated actor **and original Core session**, a still-valid request and matching digest, and explicit human confirmation. The stage is consumed **before** the durable review write, so even a failed attempt cannot be replayed. A trust revocation or service implementation replacement after preview prevents approval. The persistent policy then commits its unique immutable review witness and HMAC audit event. It does not activate a WASM installation or issue any user data permissions.

`retire_by_host(...,expected_review_id,user_confirmed=True)` requires the original durable review identifier from the admin's viewed state and a fresh Core session/allowlist check, then permanently tombstones that original witness using a cross-process SQLite transaction. A reapproval creates a distinct review ID and never revives older signed guest invocations or cached MCP descriptors.

`resume_by_host(...,verified,user_confirmed=True)` is an **explicit restart re-attestation**: after checking session and host administrator allowlist again, it invokes the durable policy's signer and implementation checks. It does not restore user grants, sessions, running plugins or WIT leases.

## Session race fencing and privilege separation

Every high-impact action acquires the trusted publisher keyring lock before the Core Permission Broker transaction, verifies its actual (non-revoked, non-expired) `v10_core_sessions` row, and keeps that fence until the durable review commit. A simultaneous logout or signing-key revocation cannot slip into the middle of a successful approval through those host objects.

Core permission UX is intentionally **split into two decisions**:

1. **Host administrator:** Is this exact signed publisher/WIT combination authorized to be installed at all, given the Core's registered service implementations?
2. **Resource owner / authorized user:** Should this particular plugin installation and generation be allowed to read specific contacts, use specific files, send email, or reach a particular provider destination?

The first decision cannot silently accomplish the second. The earlier `CoreSignedWitPermissionReviewer` renders separate user-grant requirements, and `ScopedPermissionBroker` requires explicit selected-resource approval at runtime. There is no implicit permission to access all Core or other plugin resources.

## Acceptance and limitations

The tests create actual Ed25519 signatures and real Core SQLite session and shared HMAC audit databases. They verify the four WIT capability requests plus fifth separate network permission; no disclosure of user resource identifiers; refusal of cross-tenant/non-admin/plugin principals; expiry and restart loss of the staged proposal; token/session substitution; rejected approval without confirmation; session revocation between preview and approval; service implementation replacement; one-shot replay denial; signed policy CAS retirement and reapproval; and zero implicit user grants or plugin activation.

**This is not yet a production WebUI dialog or authenticated HTTP route.** Actual middleware must derive trusted caller/session from verified login and configured administrator policy, and must not accept `user_confirmed` or `host_is_administrator` merely because an LLM or plugin supplies those words. The prototype uses an operator-maintained allowlist, not a SaaS user-role hierarchy.

Like PR #188, it cannot detect rollback of the entire authenticated historical database without an external monotonic witness, and the per-process publisher trust root remains a separate coordination responsibility. The two-phase proposal state is intentionally not durable and cannot be silently resumed after a crash.

No merge, release or deployment is performed.
