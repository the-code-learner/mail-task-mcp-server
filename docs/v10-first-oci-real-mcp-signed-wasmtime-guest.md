# v10 — actual MCP SDK JWT → signed four-slot Rust/Wasmtime guest (CI only)

**Stacked OSS-only draft:** #338 follows #337 (12 real MCP SDK JWT tests green), #336 (16 real TLS HTTP requests green), #335 (original v9 persisted rollback in 5 Docker containers green), and #334 (125 original Rust/Wasmtime signed WIT guest tests green). These were previously **independent** source-proof verticals. This PR joins authenticated MCP requests and actual verified signed Rust Wasmtime execution **inside one original Core, one SQLite authority ledger and one isolated container**.

## The previous gap

- In #337 an authenticated SDK `postmaster_tool_invoke` was verified with the *real* MCP v2 SDK, genuine original signed JWT, original Core authority/session and dynamic metadata. It had zero loaded plugin exports.
- In #334 the original Ed25519-signed 4-slot Component Model was actually run by original nonroot Rust Wasmtime with original broker/selected-resource policy, explicit owner consent, genuine socket peer credentials and real SQLite Core domain checks. It did **not** enter through the new external MCP SDK.
- Green results of two separate cases cannot establish **the composed, exactly same actor/tenant/session security path**.

## Implemented original-source acceptance

New `tests/test_v10_core_actual_mcp_signed_wasmtime_e2e.py` creates the **actual original** `SignedJwtOwnerRealWasmtimeFullChainTests` fixture under 65532 nonroot Linux, with signed short-lived JWT subjects for **different administrator and owner**, original SQLite authority and contact data, genuine reviewed signed external four-slot WASM artifact and nonroot original Rust Runner. Crucially, the original contact masked/priority/engagement WIT service callback fixture now takes the authenticated JWT administrator's *original* Core principal and exact bound SQLite Core session after authenticating the JWT; it is NOT allowed to inherit fixture actor `alice`. The same original authority and source registry are asserted across bridge, Core service, WIT verifier and signed guest.

A real `CoreSignedWitAccessGateway` is mounted with original admin two-stage resource selection and owner assignment, original owner five independent explicit browser consent workflows, original FileStore and original Core System Settings. It shares the **same first-party CoreAuthorityLedger and signed package review** with `CoreReviewedWitProgressiveTools`, which is explicitly bound by the trusted Core host and mounted as exactly three dynamic SDK tools in `create_v10_core_files_app` (plus original first-party FileStore tool).

### Real SDK output contract hardened

The first actual signed Wasmtime guest completed and returned a source-verified
score of 2297 through real MCP HTTP, but official SDK v2.3.0 serialized
`postmaster_tool_invoke` as a text `content` block because its original
Python return annotation was generic `Any`. Unlike `search` and
`describe`, this did not expose machine-readable `structuredContent`.
This PR corrects that source bridge to `dict[str,Any]`, with a fail-closed
exact six-field host receipt (contact, score, revision, signed contract
SHA-256, plugin generation and fixed audit note), tight scalar types/bounds
and revalidation of the JWT/session after guest completion. A malicious
or accidentally malformed guest output can no longer be surfaced as an
arbitrary SDK response. The original verified signed guest output remains
identical; only its SDK serialization and result schema hardening change.

### MCP SDK lifespan correctness

A second real integration iteration established another important SDK
contract: `StreamableHTTPSessionManager.run()` is **single-use per instance**.
The first signed guest completed successfully, but repeatedly restarting
the same MCP server's lifespan between sequential client requests raised
`RuntimeError` before testing revocation. The integrated acceptance now
launches the original Starlette + MCP session manager **once in a dedicated,
persistent asyncio server task** during asyncSetUp. It uses that same live
server for discovery → invocation → authorization changes → revocation,
then signals shutdown and awaits the same server task to exit before
stopping the original nonroot Rust Runner. This follows the real
`anyio.CancelScope` rule: enter and exit must occur in the **same task**.
Python's `unittest.IsolatedAsyncioTestCase` runs async setup, test methods
and async cleanup in distinct tasks, even on one event loop, so directly
entering the MCP lifecycle in setup and exiting it in a cleanup would
otherwise raise a test-only cross-task cancellation-scope error. This matches
the long-lived Core lifecycle instead of resetting MCP session state.

Six original `unittest.IsolatedAsyncioTestCase` cases require:

1. Genuine signed SDK `tools/call postmaster_tool_search` and `postmaster_tool_describe` discover exact current signed package digest, 5 required capabilities, never the selected confidential resource values.
2. Genuine signed SDK `postmaster_tool_invoke` **denied before five independent browser owner consents**, then after real owner confirmations successfully invokes the original signed four-service Rust/Wasmtime component over SO_PEERCRED authenticated UDS. The same Core verifies both actor/tenant resource ACL and 5 original scoped grants; the SDK returns **signed verified numeric score 2297**, contact revision, signed WIT manifest digest and installed generation. No raw bearer tokens, mail credentials or hidden provider response.
3. Wrong schema hash and a different contact ID fail closed **before guest/provider**.
4. Actual browser owner ACL revocation invalidates existing discovered/cached tool and preapproved five grants; subsequent MCP call fails without another provider request.
5. A second genuine signed JWT (owner, different principal) and forged `principal_id`/`tenant_id` tool JSON fail independently. Foreign valid JWT cannot use original Core actor ACL; untrusted actor fields return HTTP403 **before** SDK decoding.
6. Original Core JWT session revocation blocks the previously authorized SDK tool and preserves zero new guest requests.

**Important boundary:** The typed HTTPS provider is an **in-process synthetic HTTP response fixture** and `--network=none` forbids real external network access; the signed Ed25519 WASM, actual Rust/Wasmtime binary, real Core session and SQLite authorization/owner flows, actual original Core domain contact and SDK HTTP request are genuine. The test does not send SMTP, touch Portainer, import real user data, open public TLS, approve a real publisher, or authorize a deployment.

## Security / CI

A new exact-source OCI mode `--ci-actual-mcp-signed-wasmtime` demands Python3.12.16, UID65532, no real /data, only `lo`, offline 66 SHA-locked wheels, signed original Rust binary, no user mount or docker socket and explicit `POSTMASTER_V10_DEV_ONLY=1`. Its source-pinned test runner rejects any missing/skipped/failing case, prints one non-sensitive JSON receipt and always `full_v10_daemon_operational=false`, `production_ready=false`, `live_cutover_authorized=false`. The GitHub Actions Docker job uses --init, --read-only, --cap-drop=ALL, --network=none, no-new-privileges, no external mounts and bounded memory/PIDs. It retains all previous first-party controls: 120 static admission tests, 125 real signed Wasmtime WIT, 12 real SDK JWT, 70 original v9 compatibility, 5 persisted CI-only v9 upgrade/restore container phases, original eight-service kernel and real TLS loopback.

## Still required before user's machine

One composed test path makes the plugin interface more credible, but it does not certify full production infrastructure. Still necessary: source-signed host ingress/proxy separated from kernel-isolated Core and plugin processes; actual production-grade long-lived Core and Runner supervision/restart/health; all mail/SMTP/IMAP/scheduler/analytics/tracking active service reconciliation; secure signed OCI provenance, app deployment packaging, all legacy state and unknown plugin adapters, off-host Portainer and secret-mount parity, and a complete automated no-loss production upgrade/rollback with a reversible freeze of in-doubt SMTP operations. Real user v9 remains untouched. CI evidence cannot itself authorize a cutover.
