# Postmaster MCP v10 OSS — Real 4-service signed Wasmtime guest with Core-reviewed WIT policy

**Stacked development-only draft after PR #185.** No production MCP/mail/WebGUI/Portainer integration and no live third-party API usage.

## Architecture slice

Prior work established (a) a Wasmtime signed guest and fixed WIT v2 3–8-slot integer import engine, (b) granular Core actor/resource/selected grant checks for each WIT import, (c) a Core-reviewed typed GET provider under independent HTTPS grants, and (d) a host-admin-reviewed signed WIT contract policy. This PR exercises **the first complete four-slot, host-reviewed but non-hardcoded contract** across all these boundaries with an actual compiled signed Component Model.

A trusted Core host composes exactly four services:

| Slot | Reviewed registered Core operation | User selected WIT permission | Result |
|---|---|---|---|
| 0 | `contacts.read_engagement` | `contacts.list_full` | 0–5 |
| 1 | `contacts.read_priority` | `contacts.priority_view` | 0–3 |
| 2 | `provider.read_scalar` | `provider.read_scalar` | 0–1 Boolean |
| 3 | `contacts.read_masked` | `contacts.list_masked` | 0–2 |

Slot 2 additionally requires an independent **fifth** user-approved `network.http.request` grant for the exact Core-selected provider destination with visibility `none`. Nothing in the WIT ABI can choose the network host, URL path, HTTP method, request body, credentials or identity. Only the Core receives the raw provider JSON.

The fourth service `contacts.read_masked` is registered by the trusted Core host using a real owner-controlled contacts SQLite read protected by the same authority/grant fence used for the other contact fields. It returns one masked scalar and a trusted original contact revision receipt, validated again after the guest completes. It does **not** create new Permission Broker service types, and the plugin cannot register the implementation itself.

## Installation and execution

1. A reviewed publisher signs a real four-slot Component Model, canonical WIT v2 manifest and WASM SHA256 using a temporary Ed25519 signing key. **The signature alone is not sufficient**: the trusted Core explicitly approves the exact tenant/publisher/manifest after checking all four registered service implementations.
2. The signed Core installer and launcher independently require the exact reviewed policy before loading the signed bytes. Rust receives the original reviewed WIT digest and per-slot maxima and validates the real four-slot `evaluate-bounded` export before the private Unix socket is exposed.
3. At invocation, Core checks the original policy and installed signed generation, authenticated actor/session and service contribution, then resolves **all four resource IDs itself**, requiring the two primary contact slots to match the selected contact.
4. Core preflights all four original selected WIT grants before starting a guest; it then handles each actual guest-chosen numeric WIT callback with exact slot, selected resource, ACL/session, signed generation, original grant and registered Core service receipt checks.
5. The provider Core service independently checks the original fifth selected network grant, pinned TLS/DNS, quotas/deadline and typed Boolean projection before returning a scalar over WIT. No provider URLs, response JSON, tokens or headers reach Rust.
6. The guest proposes `1000 + engagement×64 + priority×8 + provider + masked×512`. Core checks the complete formula using the *actual* bounded original reads; the guest cannot self-attest a larger score.
7. Core finishes all four original service receipts, requires matching Core contact revisions across fields and rechecks the original reviewed publisher/tenant/manifest service implementation identities. Revoking the host policy while a worker is alive prevents later WIT calls and final proposal acceptance.

The general-purpose `CoreReviewedSignedWitServiceAdapter` works with a reviewed signed 3–8-slot table and a **host-defined resource selector / proposal validator**. This branch's actual signed acceptance uses only the one approved four-service composition. It does not import unrecognized Core capabilities or arbitrary WIT APIs, and it does not let guest modules supply a resource selector or business validator.

## Tests

`tests/test_v10_core_reviewed_wit_dispatch.py` uses real Core SQLite permission/authority and domain contact data with a synthetic Core HTTPS provider. It verifies all five independent selected grants, denial before guest start if a contact/masked service grant is absent, denial with no TCP if the network grant is missing, original HTTPS grant revocation after remote read, host contract retirement after all reads but before final proposal, and refusal when a service is replaced with the exact same name and numeric signature.

With the compiled Rust Runner available, the same suite generates a real signed four-slot artifact, verifies Ed25519 provenance and host policy, launches the signed Rust Worker with seccomp and its existing isolated IPC, executes the actual four guest WIT scalar callbacks, checks the expected proposal for seeded contacts, and revokes the host review while the worker is still running. A second invocation must be denied without performing an extra provider request. CI also reruns three-slot signed WIT, two-slot signed provider, TLS and earlier permission-policy regressions.

## Still out of scope

- Production host identity management and a real administrative WebUI review/approval endpoint.
- Durable multi-process review storage and policy audit events (the signed policy remains in-memory, fail-closed after Core restart).
- Arbitrary plugin-provided service implementations or unrestricted WIT imports. Core must explicitly review each new service implementation against the static Permission Broker capability catalog; plugin-provided WASM may request only signed bounded numeric callbacks.
- Dynamic MCP tool schemas / large result payloads / provider POST and remote side-effect idempotency.
- Sending real mail/WhatsApp/LinkedIn messages, OAuth credentials, public DNS and third-party APIs.

The active Postmaster MCP mail/MCP/WebGUI and Portainer deployment remain unchanged.
