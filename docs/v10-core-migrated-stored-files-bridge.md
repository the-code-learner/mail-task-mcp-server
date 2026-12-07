# Postmaster v10 Core read-only bridge to original migrated Stored Files

This is a development integration of the **real original** FileStore
data already preserved by the v3 backup/staging Core admission, with
the signed-plugin Core's existing **same-database** authority and
ScopedPermissionBroker. It does NOT import the legacy FileStore
constructor or let a Rust/WASM Runner access the file path or DB.

The host first validates an upgraded original v9 state through
`CoreV10OriginGate`. It refuses first-time/empty stages, forged
equivalent dataclass receipts, unavailable rollback evidence and
re-admission failures. Then host code may resolve one v9 Stored File ID
from the *new* copied stage (not the installed v9 data volume).

The actual original file ID may begin with a digit. To fit the v10
Core resource ACL regex without changing any stored ID, the host derives
`file_` + SHA256(original file ID). This is an opaque lookup alias, NOT
an authorization token. Tenant in open-source v10 means a GROUP of
projects; only file rows with an exact original project_id equal to
the Core caller's group are currently supported. Global files remain
fail-closed until a separately reviewed sharing policy exists.

An approved host session, current original actor-file ACL
(`files.shared.read`), exact plugin installation/artifact digest/
generation-scoped original approval and SHA-256 checked Stored File
binary must ALL pass. A final grant/actor/session recheck happens
under an original Broker BEGIN IMMEDIATE lock immediately before
returning bytes to **trusted Core code only**.

The current cap is 1 MiB per file for one-shot reads: bigger records
fail explicitly rather than silently truncating. No plugin can call
this API over WIT, IPC, WebGUI or MCP yet; a future serialized
cross-process WIT service must carry a separate reviewed bytes/stream
contract and appropriately bounded resource-owner grants.

Tests use actual original v9 FileStore-created binary data and a new
separate v10 security ledger. They demonstrate default denial, owner
ACL-only denial, plugin-grant-only denial, true positive after both
approvals, cross-group denial, corrupt blob refusal, grant/session
revocation, forged Core evidence refusal and no filesystem traversal.

Actual deployed Linux kernel plugin isolation (#136), Portainer boot
and live release remain blockers. This work does not enable arbitrary
community ZIP/WASM execution or touch the old v9 stack.