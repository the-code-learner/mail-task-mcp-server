# Original v9 → signed v10: outside-host HEAD custody during one Core/Rust lifetime

**Preproduction and offline only. Not a deployment or permission to replace Portainer.**

## The concrete missing system connection

The original source-migrated eight-SQLite/StoredFile signed Core generation,
its separately HMAC-signed host HEAD, and its four native WIT event WALs
previously lived under the same staging workspace. A trusted operator had to
pin the latest `host_witness_sha256` separately and re-supply it for each
new Core process. That is a valid fail-closed stage, but not a complete host
continuity mechanism across two separately started real Core/Rust lifetimes.

This change connects the **already existing** full original nine-service
DATA+CODE transaction and independently Ed25519-verified OCI/source admission
to a **separate host-owned append-only HEAD journal**, using the same design
as the existing fresh-install outside-host witness, but with a **separate
HMAC domain, root prefix, source binding and key** for original upgrades.

## Exact trusted-host ordering

1. Original source and immutable rollback are verified; no v9 writer,
   original service, SMTP, Portainer or original DATA/CODE is altered.
2. The signed install-mode router receives an **optional** host-provisioned
   `external_anchor_root` (0700, Linux-owned private directory outside the
   job workspace) plus independent `external_anchor_host_key` (32–128 bytes,
   never from plugin/MCP/request). It opens a directory FD and an exclusive
   **nonblocking `flock`** before first-party writable Core construction.
   The full host HMAC chain is read with `O_NOFOLLOW` file inode/mode/UID
   checks, canonical duplicate-key-rejecting JSON, and parent/source/archive
   identity bindings.
3. On second signed generation, the **prior outside-host HEAD must exactly
   match** the original independently HMAC-signed generation HEAD, the
   one-use clean SQL/blob recovery proof's generation and the exact trusted
   recovered Core guard. A caller cannot select a different `latest`
   after validating the external host chain.
4. The actual JWT/TLS/FastMCP/Core and exact nonroot kernel-child
   Rust/Wasmtime Runner remain live under the same outside lease. Only a
   host-initiated stop that has fully drained SDK/TLS and proved Runner
   integrity may seal the original first-party SQL/blob and optional native
   sidecar WAL, then append the existing separate signed host HEAD, and
   **while both original Core DB/blob kernel locks are still held** append
   and `fsync` the new outside journal entry.
5. The composite host returns success **only after** the outside HEAD has
   advanced exactly to the just-signed original generation HEAD; the outside
   lock is released after Core/Runner/SQL/blob leases are retired. Any
   aborted, torn, missing or mismatched journal fails closed. No auto-replay,
   auto-repair, auto-restart or SMTP attempt follows.

## Acceptance and limits

- Fast mandatory Linux source + **9 actual UID65532** tests: flock exclusivity,
  valid two-generation HMAC chain, stale predecessor, wrong signer/source/
  archive, extra files, file mode/hardlink/symlink, and missing private stage, including the actual two disjoint `/tmp` sibling roots used by the original installer (while nested anchor roots remain denied).
- Mandatory source-compiled OCI exercises **the real independently signed
  nine-service v9 → one source-migrated Core/Rust host** with two signed
  TLS/Runner generations and an outside host-owned journal. It denies a
  conflicting Linux lease, old HEAD, foreign signer, and early re-entry.
- Does not expose a route to plugins, a guest, WebGUI, MCP tool or scheduler.
  Fresh-install existing `FreshOutsideHostHead` is unchanged.

**This remains an on-host HMAC continuity witness, not a fully external
monotonic attestor.** A privileged host administrator or full-system snapshot
attacker able to rewind *both* the outside journal/key and private original
DATA/witness could still evade local monotonic history. The operator-approved
independently trusted off-host monotonic publisher, real Portainer controller,
host-global v9 writer fence, actual no-loss cutover, arbitrary untrusted
plugin isolation, and effectful generic WIT delivery remain blocked under
#130/#133/#136/#381/#394/#405. The legacy v9 YAML, main, user DATA+CODE,
Portainer and WhatsApp plugin repository are untouched.
