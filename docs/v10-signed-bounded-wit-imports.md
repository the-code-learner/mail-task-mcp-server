# Postmaster MCP v10 OSS — Signed bounded WIT contract v2 (3–8 imports)

**Stacked development-only work on PR #182.** No production Core/MCP/mail/WebGUI/Portainer activation, no generic network client for a WASM plugin, and no SaaS-specific features.

## Architectural goal

The first Component Model fixtures supported only two hard-coded scalar slots. A real CRM extension must be able to combine **several independently authorized Core service interfaces** in one signed invocation without requiring a new raw HTTP client or putting secrets in the Runner.

This change adds a separate reviewed **WIT contract v2** while keeping the legacy two-slot WIT v1 IPC unchanged. The *imported WIT function signature* remains `postmaster:core-services/scalar-services@0.1.0#read-scalar(slot:u32)->u32`; only the Core-pinned signed manifest, Runner invocation protocol and exact number of approved service slots change.

## Trust boundaries

- **Signed package:** Ed25519 publisher signature, canonical plugin/WIT manifest, signed exact WASM digest and explicitly reviewed Core capability list. The installer and the launcher retain an **exact contract whitelist**, now with a third approved fixture. Neither guest code nor a signed package can add arbitrary permissions.
- **Core-pinned manifest v2:** 3–8 consecutive numeric slots starting at 0, each declared exactly once with exactly one call, static service/operation/capability, and integer min/max within 0..7. The Core WIT catalog checks installation generation, publisher trust, canonical digest and exact registered service definition on every callback.
- **Runner startup:** A new development-only `--external-flex-component-ipc-smoke` mode receives the verified plugin SHA, generation, signed WIT manifest SHA and a small numeric slot maxima string from the **trusted installer before reading/compiling WASM**. Rust pins them to the lifetime of the isolated process. The same RLIMIT/seccomp, optional Landlock and optional namespace policies still execute before receiving guest bytes.
- **Runner ABI:** `flex_wit.rs` has an explicit max of 8 numeric slots, rejects undeclared/duplicate slots and out-of-bounds values, requires every declared slot to be imported once, enforces Wasmtime memory/fuel/epoch budgets and refuses unapproved imports on instantiation. It does not import WASI, TCP, filesystem, clocks, credentials, grant controls or arbitrary Core host APIs.
- **Authenticated IPC:** `multi_service_flex` is separate from previous `multi_service_versioned`. Linux Unix `SO_PEERCRED` must match the host; all request/callback/result frames are bounded and strictly typed and echo the exact signed WIT manifest hash and invocation ID. Mismatched manifest, generation, extra frame keys, replay, unknown slot or overflow always denies. Nothing in the Core/Runner protocol allows guest URLs, tokens, resource IDs, email text or custom privilege names.
- **Core broker:** Host owns the numeric slot->service mapping; for the first concrete reviewed v2 contract it maps two independently grantable selected contact reads and one **typed provider.read_scalar** boolean read. The provider service additionally requires an independent Core `network.http.request` destination grant. Both original WIT grants and the provider's original HTTP grant are revalidated before the proposal is accepted; contact revision consistency is checked across the two reads. No guest has raw HTTP access.

## First signed reviewed contract

| Slot | Trusted service | Selected grant | Result |
|---|---|---|---|
| 0 | `contacts.read_engagement` | `contacts.list_full`, full | integer 0..5 |
| 1 | `contacts.read_priority` | `contacts.priority_view`, full | integer 0..3 |
| 2 | `provider.read_scalar` | `provider.read_scalar`, full; PLUS `network.http.request`, none | boolean 0..1 |

A real trusted test WASM Component Model calls these **three distinct imports** and returns `1000 + engagement×64 + priority×8 + provider`. Core verifies the full formula using its original service reads; the guest result is a mere proposal, not authority to change contacts or send emails/messages.

This v2 engine can bound up to eight slots, but **only this three-slot manifest and component are approved by this branch**. Future manifests require code review, a separately signed publisher artifact and explicit Core service registration; WIT v2 does not automatically grant any new APIs or let extensions expand the capability namespace.

## Test coverage

- Real Rust Wasmtime Component Model fixture imports three distinct numeric slots, checks no extra calls, rejects absent/duplicate/overflowing slots, and denies a revoked host callback.
- Python Core test sets up an actual SQLite permission broker + Core domain contacts with 4 distinct original approvals: engagement read, priority read, provider scalar WIT read and selected external HTTPS request. Missing any WIT grant denies before Runner IPC; missing the network grant fails without opening TCP.
- Provider JSON is synthetic and contains a secret-like field; the WIT guest and returned proposal receive only the boolean scalar.
- Revoking the original external grant or original provider WIT grant **after a successful remote read** rejects finalization. Changing the Core contact revision between reads also rejects a proposal. All Core invocation leases and quota permits are released.
- In real Linux CI, an ephemeral Ed25519 publisher key signs a newly compiled three-slot WASM artifact and its canonical WIT v2 contract. The verified installer starts a fresh nonroot Rust Runner, negotiates signed manifest SHA and bounds, and the real guest makes three authenticated UDS WIT callbacks. After revocation, the same signed generation cannot reuse the previous network grant.
- CI reruns prior signed v1 contact-only and two-slot provider, real TLS, seccomp/IPC and signed package tests.

## Deliberate limitations

This is *not* full dynamic WebAssembly WIT interface generation or an internet API scripting runtime. A single fixed scalar import ABI is extended through an installation-pinned bounded numeric dispatch table, initially with one reviewed three-service contract. Provider business payloads still need separately reviewed typed domain schemas; OAuth/KMS and token refresh are distinct future features. Production hardening will additionally require a full supervisor kill budget, cross-service snapshot transaction semantics where needed, and a user-facing permission review/approval UI.

No merge, release or Portainer rollout is included.
