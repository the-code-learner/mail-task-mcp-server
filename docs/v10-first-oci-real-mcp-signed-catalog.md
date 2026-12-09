# v10 — original signed WIT progressive catalog through the real MCP v2 SDK

**OSS developer-only, stacked on #336 (real HTTPS Core green) → #335 (persistent v9 clone migration green) → #334 (125 real signed Wasmtime guest cases green) → #333 (Core kernel fence green).**

## Purpose

The original v10 modular plugin framework already supports an authenticated
`ToolCatalog` with `search`, `describe` and `invoke` operations. The
original signed four-slot WIT grant, revocation, publisher and Wasmtime tests
run on original source-built Rust and original Python broker. However, the
existing generic `attach_to_mcp(...trusted_caller_provider=...)` takes an
unqualified callback: an external SDK tool handler MAY execute on an
independent task/thread where the outer ASGI ContextVar is not guaranteed.
An agent must never select caller, tenant, Core session or plugin rights
through an MCP argument, stale callback or guessed header.

## Implemented

`src/postmaster/core_mcp_signed_catalog_sdk_v10.py` introduces a narrow
explicit opt-in adapter for the **REAL `MCPServer` 2.3.0**. It accepts
only an actual `CoreReviewedWitProgressiveTools`, backed by the **exact
same `CoreAuthorityLedger` object and trusted Core WIT service registry**
as the original `CoreAccessSessionBridge` and freshly constructed
first-party `v10_core_files` server. Cross-installation/cross-tenant
brokers cannot be paired.

It registers **exactly three stable SDK tools**, in addition to the one
existing Core FileStore tool:

| SDK host tool | Authority and public purpose |
| --- | --- |
| `postmaster_tool_search` | Read-only discovery of ONLY approved Core-reviewed signed WIT metadata and current caller/tenant visibility, limited and paginated. |
| `postmaster_tool_describe` | Describe the exact Core-verified schema/digest, risk and dependencies of one currently authorized plugin export. |
| `postmaster_tool_invoke` | Dispatch through the original review- and permission-aware WIT `ToolCatalog`; **never** grant capabilities, auto-install packages or pass untrusted actor/resource-owner headers to a plugin. |

**Independent JSON hardening discovered in the real SDK:** the first full
source-built CI execution revealed that MCP SDK v2.3.0 can silently discard
unknown incoming arguments to a Python tool function. Although the JWT
identity was never derived from those arguments, an attacker-supplied
`principal_id`, `tenant_id` or `host_session_id` was accepted with
HTTP 200 when it should have been rejected. The opt-in signed catalog is
therefore additionally wrapped by `CoreSignedCatalogSDKArgsGuard`, which
runs **after the existing signed Core Host/JWT request gate and before MCP
SDK decoding**. It limits the POST body to 64 KiB / 64 ASGI frames, rejects
duplicate JSON keys, nonfinite JSON values and noncanonical Content-Length,
and strictly allowlists argument and required keys for these three catalog
functions. Unknown identity or plugin-context fields now return a sanitized
HTTP 403, not silently ignored success. New real MCP SDK tests exercise
forged identity, duplicate JSON keys and overlarge payloads, and keep the
strict, one-tool Core mode unmodified.

All three methods use the official SDK-injected per-invocation
`Context.headers` and re-verify the original Cloudflare RS256 JWT,
issuer/audience, principal-to-tenant mapping and Core SQLite revocable
session. `invoke` also rechecks the *same* identity after awaiting
the real catalog handler, so a revocation during a slow guest callback
cannot return its stale result. No JWT, key, credential or raw plugin
provider output is logged by the adapter.

The factory `create_v10_core_files_app` now accepts an **optional**
`reviewed_plugin_tools` host parameter, default `None`. Without it,
behavior and tool list remain exactly as before. With it, this is only an
explicit **developer-only integration assembly**: the existing verified
`CoreV10LiveFileMcpReadiness` is intentionally **incompatible**, since
that policy strictly pins ONE first-party read-only tool. No unreviewed
plugin can turn a signed SDK registration into production readiness by
merely adding three tools.

## CI — no mocks of the official MCP SDK

The original signed WIT source, original Access bridge and original
first-party MCP ASGI SDK test fixture instantiate the exact same
original SQLite authority ledger, original reviewer and JWT. New tests
validate signed JWT tools/list/search, absent JWT and malformed JWT denied,
bogus principal/tenant/tool JSON denied by original pre-SDK strict input guard, local
session revocation denied, foreign Core authority cannot attach, and
zero plugin entries before user-approved WIT installation.

The new isolated `--ci-signed-catalog-mcp-sdk` container runs
**12 original SDK test methods (zero skips)**, under source-locked
Python3.12.16/66 wheel dependency image, UID65532,
`--network=none --read-only --cap-drop=ALL
--security-opt=no-new-privileges:true`, no host mounts or actual mail.
There are **13 additional fail-closed static security checks** and
all earlier 94 static checks, 125 real signed Wasmtime/WIT cases,
70 original migration cases, 5 persistent-state container phases,
eight-service kernel tests, and 16 genuine HTTPS/TCP requests remain
obligatory before the new gate.

The **12 SDK tests do not themselves invoke a real signed Rust Wasmtime
guest**: they prove that a new MCP transport can authenticate and expose
the stable host catalog without bypassing the original source signed
review. The separately mandatory 125-case real signed Rust guest suite
exercises actual WASM execution, owner grants and revocations. Future
work must join these two verticals on one production-approved, persistent
Core and Runner process, with external ingress, kernel delegation and
actual user installation approval.

## Strict release nonclaims

No v9 server, Portainer, actual user volume, real IMAP/SMTP, API provider,
unapproved plugin or signed guest is activated by this new registration.
`full_v10_daemon_operational=false`, `production_ready=false` and
`live_cutover_authorized=false`. All work remains on stacked DRAFT pull
requests and source-only GitHub Actions.
