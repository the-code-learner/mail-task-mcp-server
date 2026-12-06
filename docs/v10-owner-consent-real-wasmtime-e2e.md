# Postmaster MCP v10 OSS — End-to-end signed Wasmtime WIT with real resource-owner browser consent

**Test-only development acceptance stacked after PR #196.** No production v9 MCP/mail/WebGUI/Portainer integration and no release/merge.

## The full tested authorization path

This PR proves the first genuine **resource-owner-consented** execution of a signed, isolated v10 plugin. It combines work from the previous draft PRs rather than substituting mock permissions for the runtime broker.

1. An Ed25519 publisher signs the exact four-slot Wasmtime Component Model and its canonical signed WIT import contract: contact engagement, priority, provider Boolean and masked contact status.
2. A Core administrator explicitly reviews and approves the original signed publisher contract using the active Core session and the HMAC-protected shared SQLite review store. This step **does not grant any user resource access**.
3. The trusted installer launches the real nonroot Linux Rust/Wasmtime worker. The original Core installation ledger activates the exact tenant/installation/generation, but initial scoped permission rows remain **empty**.
4. A separate Core runtime actor receives its own original contact/provider resource ACL, but that still does **not** create plugin grants. The resource owner (a different authenticated principal in the test) has its own original host-managed `resources.approve_plugin_access` ACL over the exact selected contact and provider destination.
5. The resource owner visits the actual opt-in WSGI `/owner/v10/wit` app and confirms EACH of five original grant requirements individually. Each submission is protected by HTTPS same-origin, session/tenant/owner HMAC CSRF and a one-time digest that binds the signed WIT plan, original owner ACL revision, installation generation, selected resource and Core session revision. Five independent committed receipts appear in **the existing Core scoped grant and owner-consent SQLite tables**, not a second permission registry.
6. Without any grants, the real Rust guest invocation fails. Even after engagement, priority, typed provider and masked contact have been approved, withholding the fifth independent `network.http.request` permission refuses the Core HTTPS provider dispatch **before any outbound request**.
7. Only after the fifth confirmation does the signed Rust guest execute **four genuine WIT callback imports** through the original credential-free Unix IPC. Contact and provider data remain in the Core, the typed synthetic HTTPS GET is Core-owned, and the bounded guest proposal is accepted only after the original authority/session/actor ACL, scoped grant, owner consent revision, publisher review, WIT contract and provider receipt fences pass.
8. The original resource owner then revokes just the HTTPS grant via the browser. The next signed guest invocation fails with no new outbound request, while the other four original grants remain independently recorded. Audit identifies the original owner principal and exact grant ID.

## Mid-invocation protection

A second test allows all four real signed WIT guest imports and the synthetic provider HTTPS request to finish, then simulates a **resource ownership transfer** before the Core accepts the final signed proposal. The original owner ACL revision changes; the Scope Broker's `verify_decision_under_broker_fence` rejects the old consent-backed contact grants during final receipt verification. No guest result is accepted, and Core service leases and egress permits are released.

This does **not** undo remote provider bytes sent before revocation; it guarantees no *subsequent* unauthorized Core acceptance or request.

## MCP catalog integration

The same signed guest is discoverable in the existing **three stable MCP tools** progressive catalog. Successful calls require all five actual owner-consented grants, even if the agent has a valid cached schema digest. Revoking the masked-contact owner's consent leaves the publisher tool metadata intact but causes **actual invocation** to fail closed. Search/describe never become permission to read contact IDs or bypass the Core.

A signing-key revocation in the shared HMAC publisher ledger also stops subsequent guest invocations while the owner can still revoke previously issued consent IDs without reapproving the blocked publisher.

## CI and limits

The dedicated workflow compiles the original Rust Wasmtime Runner, creates a genuinely signed four-slot guest and runs the above WSGI-driven selected-grant tests against the live Core contact SQLite and synthetic locally pinned TLS provider (no live LinkedIn/WhatsApp credentials). It then reruns the original owner WSGI, owner grant, durable signing audit, real four-slot and HTTPS TLS security regressions.

Everything remains in stacked draft PRs. This is a genuine standalone integration test, **not an automatically mounted production WebGUI/MCP feature**. A real login/session host middleware and HTTPS mount configuration still need deployment hardening; a real external independent monotonic KMS witness backend is also not yet supplied.

All user permissions and installation authority remain in the open-source Core; no SaaS/closed-source code enters this repository.
