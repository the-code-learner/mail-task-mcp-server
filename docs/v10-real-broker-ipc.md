# Real Permission Broker over isolated Unix socket — implementation trial

**Development-only; never deploy or attach production data.**

Parent: permission policy PR #135, security gate #136, container boundary PR #137, v10 architecture #130.

This branch starts from the draft Permission Broker branch and adds `plugin_ipc_gateway_v10.py` — a **trusted host-side** Unix socket gateway. It reads Linux `SO_PEERCRED` to map a dedicated plugin UID to supervisor-configured `PluginIdentity` (ID + exact artifact SHA-256). A plugin request contains only `service`, `operation` and an opaque resource selector. The gateway rejects extra fields such as caller-supplied plugin IDs, never allows grant/revoke over IPC, and only dispatches host-registered typed adapters after checking the actual SQLite-backed `PermissionBroker`.

CI creates a fresh synthetic SQLite permission ledger; its host fixture grants **only** `knowledge.memories.read` for `memory-allowed` (no user data). The host mock adapter **revokes the grant immediately after the first allowed response**, so the next request for the *same* resource is denied by the real ledger. Grants also remain pinned to the exact artifact hash by the underlying Permission Broker tests.

A fake plugin runs in a Docker container with `--network none`, read-only rootfs, dropped capabilities, no core `/data` or Docker socket. It verifies selected memory read succeeds, another memory is denied, editing and outbound networking are not exposed, raw SQLite operations are invalid, a forged identity is rejected, and an unregistered OS UID is denied. No real mail, phone, Modal API or production credentials are used.

## Security limitations blocking production

1. **Not a final supervisor.** The current CI maps one dedicated UID to an artifact. Production needs unique per-plugin identities, separate per-worker sockets/UIDs and verifiable artifact lifecycle. UID alone is inadequate when untrusted containers share a UID.
2. **No production data adapters.** Only a synthetic memory response is implemented. Adapters for FileStore, knowledge, tracking, structured SQLite, secrets, scheduler, OAuth, mail and WebGUI/MCP must enforce actual owner/account/project ACLs and field-level masking independently.
3. **Host privilege separation:** the test-only socket file is mode 0666 to prove SO_PEERCRED rejection from an unauthorized UID. Production must restrict socket filesystem permissions and namespaces; do not make a privileged broker world-accessible.
4. **No installable plugin ZIPs** or arbitrary code execution yet. No auth/approval UI; synthetic test grants are not valid user consent.
5. **No network proxy/WebSocket broker**; external network stays disabled. WhatsApp needs controlled WebSocket/media access before execution.
6. **No long-running protocol hardening yet.** Timeout, quotas, framing and error filtering exist in the proof, but production must add concurrency, cancellation, audit, replay/idempotency and robust process supervision.
7. Actual Portainer Compose v10 deployment and upgrade/migration remain separate release blockers.

Do not merge as a production v10 release. No changes were made to the user's installed Postmaster beta, Portainer YAML or data volumes.
