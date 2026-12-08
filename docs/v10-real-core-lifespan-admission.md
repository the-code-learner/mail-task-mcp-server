# Postmaster v10 — actual first-party Core lifespan admission (development only)

## Purpose and precise scope

The original v10 Core ASGI factory already creates an **actual Python MCP SDK (FastMCP v2)**, a signed Cloudflare Access JWT browser gateway, and a real FileStore. Previously no shared, independently pinned admission barrier required the genuine joined services to be ready **before** the app lifespan started. The synthetic Core candidate child READY signal and host ten-service fixtures are deliberately not proofs of this app.

PR #307 introduces a separate, optional, **host-only** `CoreV10LiveFileMcpReadiness` policy in `src/postmaster/core_v10_live_readiness.py`. The existing first-party `create_v10_core_files_app` accepts `verified_readiness_by_host` ONLY when the policy is bound to the exact original Core access bridge, signed browser gateway, file store, and public hostname. Without that optional policy, previous development ASGI behavior stays compatible but is explicitly **unverified**.

The policy checks these **real in-process** objects before opening the Starlette lifespan:

- The signed Cloudflare RS256 JWT passes the original locally provisioned JWKS verifier, principal-to-tenant mapper and Core authority session ledger, with no supplied assertion from an HTTP/MCP request.
- Exactly one original Starlette mount is present, with the original signed browser, native file scope and SDK MCP transport paired to one same Core access bridge and FileStore instance.
- The **real** SDK tool manager has exactly one named first-party `v10_core_files` tool; no unexpected plugin tools are exposed in this minimal candidate.
- Real FileStore SQLite (opened WAL-aware `mode=ro`, `PRAGMA query_only=ON`) passes full `integrity_check`, has the actual expected original index count and no pending upload reservations/GC. Its incoming directory is empty.
- For migrated sample-mode verification, the host pins one known original file ID, owner and SHA-256. Its original content-addressed blob inode must match byte-for-byte, with no symlink, incorrect size or moved original identity. For explicitly fresh-empty mode, the expected record count must be exactly zero. The test data root and DB must be canonical, contained in the disposable OS temporary tree and cannot be a production `/data` mount.

The local receipt records a count of **three** actually examined services (Access, MCP, FileStore), original indexed file count and digests, but it does not contain JWT, credentials, content or paths. It explicitly reports `production_ready=False`, `smtp_or_plugin_execution_verified=False` and `synthetic_disposable_only=True`.

## Enforced behavior, not just a reported status

A new `CoreV10ReadOnlyIngress` wraps the genuine ASGI application. It refuses **every** HTTP request before an admitted lifespan or after shutdown; it re-verifies the actual store, signed Access session and SDK tool catalog before every subsequent HTTP call. Corrupting the pinned file, deleting its identity, changing the expected record count, revoking the original session or altering the tool catalog revokes the whole gate; later requests get a private 503 and cannot be admitted without a newly approved lifespan.

After admission, only GET/HEAD to the File Store browser/list/download routes are exposed. MCP POST uses a length-bounded JSON-RPC whitelist for `initialize`, `tools/list`, `notifications/initialized`, `ping`, and `tools/call` with precisely the `list` action of the original Core File Store tool. Batch/duplicate-JSON/unknown methods, `import_attached`, `delete`, tool names supplied by a guest, arbitrary SDK methods, all signed admin/owner writes, browser uploads, POST forms and all other routes fail closed. The original signed JWT/ASGI scheme/host checks still execute **after** the strict read-only admission.

## Actual integration tests

`tests/test_v10_core_live_readiness.py` uses original Access signing keys and real Core authority ledger, actual Starlette lifespan, the installed FastMCP SDK Streamable HTTP JSON-RPC transport, real SQLite FileStore and original SHA-256 binary blobs. It tests positive startup/read-only requests plus absent lifespan, invalid host/JWT, altered blob and symlink, deleted file index, new unexpected files, session revocation, altered actual tool catalog, forged owner, cross-instance factory mismatch, duplicate JSON methods, forbidden imports/deletes/uploads/admin writes and a genuinely empty fresh fixture. CI also reruns the original WebGUI/SDK/natively-scoped file regressions.

## Hard release boundaries — never confuse with production health

- This **does not run inside or attest the separate synthetic supervisor child**. The parent test process holds the Core SDK and staging file store; there is no signed OCI process identity or hardware/TPM-backed attestation.
- Host-side signed JWT session binding can legitimately create a session record in the Core authority ledger. Calling this 'read-only' describes the **externally exposed application actions**, not zero writes by internal login/session subsystems.
- The original FileStore is actively writable by trusted Python code in the fixture; the ingress gate forbids **external** changes only. It is not a kernel sandbox. A concurrent trusted writer can race the check, so a production system must use transactionally fenced, full-source snapshot bindings and proper writable-vs-readonly isolation.
- Pinned *one-file* evidence and an exact file count are NOT full no-loss source→target parity. The separate v3 manifest-pinned four-store migration preflight must pass; neither proof can replace the other.
- Real outgoing SMTP/IMAP, scheduler, tracking HTTP callbacks, knowledge, all other Core services, guest Runner and egress remain unverified and strictly unavailable in this read-only candidate.
- The in-process HTTP admission gate is NOT a signed revocable production deployment controller, tenant-wide ACL or traffic cutover. No live v9/Portainer environment, released image, production volume or real credentials are touched or migrated. No PR is merged and no live migration is authorized.

## Future integration

The production Core initializer must connect the same policy to signed OCI image provenance, host-owned process identity, startup volume ownership/rollback floor and the separate nine-service real health evidence. The Runner must remain separately kernel-confined and brokered with capability permission rechecks. Never turn a three-service in-process receipt into a full ten-service supervisor receipt without independently verifying each omitted service and forbidding all unsafe side effects.
