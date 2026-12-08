# v10 Core System Settings and dynamic File Store capacity

**Status: v10 development candidate, NOT a v9.8.x hotfix or a deployable migration.** Nothing here authorizes changing a live Portainer stack.

## Typed configuration, not arbitrary environment editing

A running container cannot safely rewrite its parent Compose environment, and arbitrary environment mutation would expose credentials, let a plugin bypass the sandbox, or invalidate live mounts. Instead, the **Core owns a typed registry of application settings**. All variables in the original v9 public Compose file have an explicit classification:

- **Hot runtime:** applied when the consuming service reads the shared registry. The four File Store limits are implemented this way.
- **Restart-staged:** persist now, but apply only through a controlled consumer restart; no misleading claim of immediate application.
- **Bootstrap-only:** image/release selection, bind ports, storage paths, key paths, privileged send policy and model artifact pins are displayed with source but not mutable generically. A future purpose-built administrative workflow must validate/restart/rollback them.
- **Secrets:** never displayed or persisted in plaintext in this registry. Use the existing mail-account editor or the separately sealed Core credential vault. Unregistered environment variables are never writable, enumerated or echoed.
- **Plugin settings:** registered explicitly by the trusted host in its PLUGIN_ namespace; a guest/plugin cannot declare a mutable Core setting at runtime merely by naming it.

SQLite stores administrative overrides in /data/postmaster-system-settings-v10.db. Values are resolved as:

**Built-in default → Docker/Portainer environment → validated persisted administrator override.**

Restore removes an override so the inherited environment/default takes effect again. YAML, process environment, encryption keys, existing file rows and volumes are never rewritten.

All **71** environment keys in the preserved v9 Compose YAML are represented in the v10 catalog (verified against source). A static AST inventory also discovers literal os.getenv/os.environ keys referenced by additional v10 Core Python modules without importing or executing them. Newly discovered/unclassified names appear only as **read-only, redacted** records until the maintainer explicitly approves typed metadata; unregistered dynamically constructed variables remain inaccessible through the settings editor. This prevents configuration drift from silently exposing secrets or unsafe toggles.

Restart-staged settings are exported only as a **new process-environment dictionary** by the dedicated startup_environment method for the eventual trusted v10 Core supervisor. The registry does not mutate os.environ or change live v9 processes; no generic plugin-provided setting is allowed in this restart environment.

Admin updates are bounded and strictly typed; SQLite WAL + BEGIN IMMEDIATE and revision compare-and-swap prevent concurrent lost updates. Each change records an append-only audit row with authenticated actor, key, revision, action, previous/next configuration source and SHA-256 of the canonical nonsecret override. The offline cutover verifier checks revision continuity, last-value digests and current override state; an inconsistent or older candidate audit is rejected rather than silently repaired. SHA-256 detects accidental corruption, **not** deliberate anti-rollback tampering. Secrets and plaintext values are not included in the audit.

## Secured v10 browser endpoint

The optional **/admin/v10/settings** WebGUI is reachable exclusively through the existing opted-in CoreSignedWitAccessGateway, not through the v9 WebGUI or unauthenticated MCP. Its requirements are:

1. Exact HTTPS host and locally verified original Cloudflare Access JWT (issuer, AUD, signature and expiry), not a forwarded identity header.
2. Live Core session in the original authority ledger and membership in the exact host admin allowlist, checked every request.
3. Independent 32-byte CSRF host key, session-bound HMAC, exact same-origin POST and bounded/allowlisted form fields.
4. Core-injected settings instance and optional trusted File Store status callback, not request-driven or plugin-chosen dependencies.
5. Native B/KiB/MiB/GiB editing with exact integer conversion and capacity progress display.

The independent System Settings, signed-WIT administrator and owner CSRF keys must all differ. Resource owners are not administrators.

Illustrative host bootstrap (NOT a deployment command):

    settings = SystemSettingsV10()
    files = FileStore(settings=settings)
    # Pass settings and files.status into the verified v10 Core gateway,
    # together with an independent settings_csrf_host_key.
    # To opt in to secure browser uploads, also bind file_store_upload=files
    # and a DIFFERENT 32-byte file_upload_csrf_host_key.
    # Do not mount either WSGI endpoint directly.

## Opt-in v10 native binary HTTP and ChatGPT ingestion

A new Core-only browser route `GET /admin/v10/files` serves an upload page behind the **same original JWT-verified Core administrative gateway**, with its own separate CSRF key. The browser sends the File object as raw binary bytes to `POST /admin/v10/files/upload` with exact Content-Length, UTF-8 percent-encoded filename and session-bound CSRF. **No multipart parser or in-memory body concatenation** runs in this route; the WSGI input is a bounded exact-length stream. Owner and project are resolved solely from the signed Core actor and tenant, not browser-supplied values. The original Core revocable session is rechecked before a long transfer and again **after the full bytes are staged but before file metadata publication**.

This endpoint is **optional and unmounted** until the v10-native deployment explicitly integrates the verified gateway. It has no route in the v9 WebGUI or original v9 HTTP server. The Core's signed gateway buffers only the small upload acknowledgment, never the incoming bytes. Aborted streams, rejected CSRF, invalid length, changed credentials, revoked sessions and failed blob integrity checks cannot publish metadata. Orphaned canonical links from failed commits use the durable guarded GC tombstones.

Private originals can be retrieved through `GET /admin/v10/files/download/{file_id}` (or `HEAD`) within the same signed Core admin gateway. Before any bytes leave Core, it checks the exact authenticated owner/project scope, opens the canonical blob without following symlinks, verifies its inode size and SHA-256, then sends it using 1 MiB chunks and `Content-Disposition: attachment`, `nosniff` and `no-store`. The outer verified JWT/Core-session gateway revalidates the original identity **before every chunk** and stops the stream if the session is revoked. Neither HTML nor the file body is loaded into a giant in-memory buffer; other WIT and administrative page responses retain their 512 KiB ceiling. There is deliberately no public or client-selected owner/project identity override.

The separate `remote_file_stream_v10.import_openai_file_v10` accepts the ChatGPT native `file_id` and signed `download_url` **only from an authenticated host Core call**, requires the host's precommit authorization callback and streams raw response chunks into the same SQLite quota reservation and SHA-256 File Store pipeline. Production uses `native_file_https_pinned_v10.py`: a bounded isolated Linux DNS subprocess discovers **all A/AAAA records**, rejects any nonpublic or embedded IPv4 tunnel address, and connects to exactly one verified **numeric public IP** using the original hostname as TLS certificate identity, SNI and HTTP Host. Redirect hops each receive their own independent DNS validation and TLS pin. No hostname re-resolution occurs between DNS admission and the TCP dial; no proxy, cookie, automatic follow/retry, TLS verification bypass or model-provided endpoint override exists. It rejects HTTP compression, ambiguous/duplicate headers, partial HTTP 206 and mismatched Content-Length rather than silently importing altered or truncated originals. A separate bounded idle socket timeout and absolute per-hop watchdog (5–60-minute budget) prevent indefinite slow responses. The optional injected `httpx.Client` exists only for trusted isolated test fixtures, **not** as a public tool parameter.

For Core-authenticated browser uploads, the original Core authority context is held throughout the short FileStore metadata transaction, not just verified immediately before it. This serializes publication with concurrent session revocation across the signed original authority SQLite ledger; the authority lock is **never held across network transfer**.

### First-party Core v10 MCP file tool

The new **`core_mcp_file_dispatch_v10.CoreMcpFileStoreV10`** is an explicit opt-in authenticated first-party Core dispatcher with a **single stable MCP tool** `v10_core_files` for `list`, `inspect`, `import_attached` and `delete`. `attach_core_file_tool_to_mcp_v10` performs real `FastMCP.add_tool` registration on a **newly assembled v10 MCP server**. It is not imported, mounted or silently advertised by the v9 server, runtime, browser gateway or legacy email/file API.

Each call requires original **locally RS256-verified Cloudflare Access JWT** headers from the **current authenticated MCP request**. The trusted `CoreAccessSessionBridge` resolves the original Core principal, session ID and group, and the original SQLite ledger checks that session is still active. The agent's tool parameters cannot choose a principal, group, session, remote URL, cookie, secret or network transport. Listing and inspection only reveal files owned by that **exact principal AND exact group**, not other owners in the same group. The optional native `import_attached` accepts only a `native_file_id`; the original `download_url` and source `file_id` must come from a **host-provided, authenticated, request-bound ChatGPT attachment resolver**, never user-supplied JSON. A long transfer refreshes original Access JWT+session before file publication; the Core session writer fence is held across only the final FileStore commit.

`delete` requires all of (1) exact file ID and matching original SHA-256, (2) explicit `confirm: true`, (3) a separate **trusted host deletion approval callback**, and (4) original Access JWT, actor/group and active session revalidation during the exact SHA-conditional FileStore transaction. An agent's boolean confirmation is never considered a human approval. A concurrent file deletion and replacement using the same ID cannot cause the wrong new file to be deleted. Deletion of a shared digest does not remove other retained file records. Legacy v9 `FileStore.delete(file_id)` calls retain their behavior.

Integration tests include **real signed Access JWT** request binding and actual `add_tool` registration, principal change between concurrent request scopes, same-group/different-owner file access denial, a full original 32 MiB ZIP delivered through a simulated host-native ChatGPT transport, rejected URL/owner/group spoofing, revoked upload session and per-call independent deletion approval with revocation and replace-ID race simulations.

The new **`CoreNativeAttachmentScopeV10`** supplies a concrete **request-local** implementation of both the verified-JWT headers provider and the original native-attachment resolver. A trusted v10 MCP transport middleware enters `bind_verified_request_by_host(original_headers=..., original_native_files=...)` ONLY with source files already verified to belong to the incoming native MCP attachment channel, before calling `v10_core_files`. A `ContextVar` frame binds signed JWT headers, exact Core session and bounded original native files to this one execution context. It rejects duplicate file IDs, invalid/oversized source URLs, unsafe filenames, extra metadata and cross-request identity mismatches. The frame is restored in a `finally` block; nested calls and concurrent authenticated requests cannot access each other's attachments, URLs or verified caller context. The source URL is never accepted from the model's file tool JSON. Tests exercise two concurrently active JWT-authenticated principals within the same tenant, nested scopes and original native bytes reaching the FileStore through that binding.

### Native v10 ASGI/MCP application — standalone and not deployed

The new `core_v10_asgi_assembly.py` provides the explicitly opted-in `CoreV10SignedBrowserASGI` and `CoreV10ASGIAssembly`. Unlike generic Starlette `WSGIMiddleware`, this dedicated bridge NEVER calls `await request.body()` or concatenates a 36–50 MiB upload. It connects a bounded **two-element, ≤1 MiB per element** asynchronous queue to a synchronous original Core WSGI upload reader, with producer EOF, an exact Content-Length completion gate **before final FileStore commit**, a network idle timeout and total wall-clock budget. Small WIT form requests (≤256 KiB) may be buffered; original binary ZIP uploads and private file responses remain streaming. It never trusts a bare `X-Forwarded-Proto` header for HTTPS or a forwarded email for identity, and requires exact origin/host, one signed Access assertion and unambiguous length/header framing. Streamed responses preserve exact Content-Length and abort on a revoked mid-download session without emitting a fake complete response.

The new `core_v10_file_app_factory.create_v10_core_files_app()` builds a **new actual SDK v2 `MCPServer`** with precisely one first-party File Store tool, a new isolated `Starlette` router and a parent ASGI lifespan that starts **that instance's own** `mcp.session_manager.run()`. Its MCP transport uses `stateless_http=True`, `json_response=True`, the exact configured public Host/Origin allowlists and an independently locally verified Access session; no v9 global MCP singleton is imported. Crucially, the mounted tool now uses the **official SDK-injected per-invocation `ctx: Context` and `ctx.headers`** to obtain the HTTP request assertion. A ContextVar set in outer ASGI middleware is not assumed to survive the SDK's worker scheduling. The Core independently verifies the signature and original revocable session for every tool invocation. The new isolated JSON-RPC HTTP acceptance exercises real SDK `initialize`, `tools/list` and `tools/call`, including a second tenant, while raw ZIP streaming continues through the separately authenticated browser gateway.

The request-local `CoreNativeAttachmentScopeV10` is suitable for a **trusted original native attachment transport**, but the current SDK HTTP JSON-RPC body does NOT itself attest that a model-generated signed URL is a file genuinely attached to the request. Therefore the standalone ASGI factory deliberately binds **no client-supplied native attachment**: `import_attached` remains fail-closed until a trusted host-native provenance adapter is completed. This is NOT a silent downgrade of SSRF or signed URL checks.

**Still hard release gates:** add verified original-native attachment provenance at the actual transport-to-tool boundary; integrate this isolated app with all original v9 mail, scheduling, tracking and plugin Core capabilities in the final v10 OCI image; complete restart-staged settings consumption, reverse-proxy/Cloudflare TLS trust and 36–50 MiB nonroot acceptance; prove full offline v9→v10 data preservation and rollback. No existing v9 `save_uploaded_file`, `server.py` or `runtime.py` handler has changed.

CI includes 36 MiB ZIP archives via original JWT/CSRF WSGI uploads, a separate ChatGPT HTTPS streaming fixture, and **real encrypted ephemeral TLS sockets**, including a two-host pinned-IP redirect and a full 36 MiB ZIP imported over pinned TLS as original bytes. The browser test uploads and downloads the ZIP byte for byte with CRC32 and SHA-256 validation. Invalid cross-tenant access, bad origin, stale CSRF, tampered blobs and revoked sessions are denied. These prove the optional Core adapter and local TLS implementation, **not** the future production Cloudflare/Portainer/OCI proxy deployment.

## File Store limits, concurrency and integrity

The fixed 10 MiB HARD_MAX_BYTES clamp and fixed 1 GiB total-capacity clamp are removed. New v10 streaming writes read **at most 1 MiB per chunk**, increment the SQLite reservation atomically before accepting each chunk, hash incrementally and commit metadata only after the content-addressed blob is fsynced and verified. Failed, truncated, quota-exceeding or tampered streams remove their reservation and temporary blob. Direct Base64 replies **and MCP SDK inline binary resource reads** are separately capped at 16 MiB; larger files remain accessible through authorized streaming HTTPS endpoints without forcing a gigantic Base64/model-context payload. Text reads now validate UTF-8 and SHA-256 incrementally instead of materializing an arbitrarily large file in RAM.

The administrative view reports actual filesystem free bytes and configured logical quota; the displayed next-file maximum is capped by physical disk space and remaining file slots. This is diagnostic, not protection against external filesystem writers racing an upload. A new upload computes its logical maximum from:

    used = SUM(stored_files.size_bytes)
    reserved = SUM(file_store_reservations.size_bytes)
    available = max(0, configured_total - used - reserved)
    effective_max_file_bytes = min(configured_per_file_max, available)

The upload first checks the configured per-file maximum. With BEGIN IMMEDIATE it checks logical usage plus outstanding reservations, checks the file count including in-progress uploads, and atomically reserves incoming bytes before writing. A second worker cannot use the same remaining quota. After writing, the metadata insert and reservation release share a second SQLite transaction. Temporary files are cleaned up on error. Stale reservations can be reclaimed after a bounded one-hour lease, and late finalization is denied.

Deduplication remains physical, quota logical: two file records for one SHA-256 blob count twice toward storage. Lowering a quota below existing usage never deletes current files, but blocks further uploads.

Diagnostics preserve existing keys and add:

| Field | Description |
|---|---|
| max_bytes_per_file | Configured maximum file size |
| effective_max_file_bytes | Live maximum for next upload |
| max_total_bytes | Configured logical capacity |
| logical_bytes | Current logical usage |
| reserved_bytes / reserved_uploads | Uncommitted accepted uploads |
| available_bytes / dynamic_hard_max_bytes | Capacity left after reservations |
| configuration_source | default, environment, WebGUI |
| restart_required | False for live quota limits |

All native v10 File Store entry points are paired by the new isolated ASGI/MCP factory with the exact same FileStore when explicitly constructed by the trusted Core. The standalone app is not yet the complete merged native v10 OCI server and is not deployed. The legacy v9 MCP and WebGUI handlers are unchanged. HTTPS/proxy multipart, SMTP attachment and transfer tool limits are separate and must not be bypassed silently. File downloads and tracked links retain their individual access policies; **private artifacts must not be exposed through public tracking URLs**.

## Offline v10 configuration admission

The `scripts/v10_settings_preflight.py` verifier is **read-only**, requires an explicit frozen-stage path and never authorizes cutover by itself. It is also invoked by `v10_cutover_audit.py` for fresh and migrated staging. It confirms the settings database is a valid, checkpointed offline snapshot, checks typed immutable/secret boundaries, audit revision continuity and most recent value digests, and refuses unfinished File Store upload reservations, unresolved blob GC or residual temporary uploads. Original v9 File Store databases without v10 reservation tables remain accepted.

This admission intentionally fails closed on unknown plugin settings until the v10 Core can supply independently reviewed plugin manifests and settings schemas. It does not silently drop such settings. Independent configured-store and external Portainer environment checks remain mandatory, especially for custom data paths.

## Fresh install and v9-to-v10 migration

- Fresh v10 installations create the additive settings registry, with no overrides by default.
- Upgrades must preserve both original Docker volumes, legacy SQLite metadata, files, deduplicated blobs, accounts, scheduler state and encryption keys. No modification of a live v9 production volume is authorized by this branch.
- Backup/restore, idempotent migrations, SHA-256 verification, old v9 rollback and cross-process I/O remain release gates. Do not delete legacy file rows or blobs when lowering limits.
- The old deployment YAML must remain unchanged pending the separately gated v10 release.

## Implementation and remaining release gates

Implemented in this v10 candidate branch: typed durable settings with provenance/audit, admin-only CSRF-bound WSGI editor behind the original Core identity gateway, live File Store limit resolution, removed 10 MiB clamp, atomic cross-process reservations, dynamic capacity diagnostics, large-blob SHA-256 tests and concurrency regression tests.

The development tests include real ZIP_STORED archives with 36 MiB payloads, with byte-for-byte recovery, ZIP CRC validation and SHA-256 integrity. A separate POSIX **OS-process**, rather than only thread, concurrency regression now verifies atomic quota admission.

**Not yet proven:** production Cloudflare/proxy 50 MiB upload, a 36 MiB ZIP end-to-end through the actual upgraded OCI container and back, integration of the isolated ASGI/Core File Store into the final all-services v10 OCI release (not just the standalone v10 File Store factory), all original v9 MCP and WebGUI File Store workflows in the new native Core, every restart-staged settings consumer, end-to-end Cloudflare/mTLS proxy acceptance of the pinned source connector, full offline backup/restore and rollback rehearsal, power-loss durability under abrupt kernel termination, physical-disk race with external writers, plugin-provided settings schemas at cutover and full release-level CI. These remain hard gates before v10 is called finished. In particular, the v9 WebGUI multipart handler must **not** be mistaken for the verified, native v10 binary ingress.

Source: Postmaster 9.8.11-beta.2 File Store configuration feature request, adopted and broadened for v10.
