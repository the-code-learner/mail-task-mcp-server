# v10 original owner/project adoption — signed, source-pinned, MCP-wide

**Preproduction, synthetic UID 65532, offline-only. No v9 machine cutover.**

## Completion problem addressed

The unified Core in #449 preserved original first-party `files.db`,
`knowledge.db` and `scheduler.db` owner/project identifiers exactly,
but its three signed MCP tools used the new JWT subject/tenant literally.
A legitimate v9 owner whose ID differs from the Access subject could not
use the restored historical projects without a manual authorization map.
Conversely, an accidental Access subject collision with a historical owner
could otherwise grant unintended access.

This increment makes the original scope explicit and source-bound:

- A **trusted host**, never MCP/HTTP/plugin, calls
  `approve_original_v10_owner_projects_by_host` before first Core boot.
  It creates exactly one private 0700 directory and 0600,
  `O_CREAT|O_EXCL|O_NOFOLLOW` file. The HMAC binds the exact eight
  original v9 SQLite physical SHA256 hashes, immutable staged source path,
  signed Access principal and project group, and existing **active**
  original `scheduler.db` owner/project pair.
- The Core host must load this with its independent HMAC key. A second
  signature cannot be silently appended; duplicate keys, duplicate source
  owner/project targets, invalid original relationships and reused
  files are rejected.
- The Core holds the file's exact original read-only FD. Every
  authenticated tool request verifies original FD, inode, mode, owner,
  content/size/timestamps and physical source fingerprint. After file
  replacement, deletion, tamper or Core shutdown all signed MCP traffic
  fails closed.
- The **same** host-owned mapping drives the native `v10_core_files`,
  `v10_core_knowledge` and `v10_core_projects_tasks` tools.
  The original JWT/session revocation lock is NOT remapped or forged:
  only the underlying first-party original SQL owner/project filters
  receive the explicitly authorized historical scope.
- Historical v9 owner IDs are reserved by default. Without the host
  signature, even a new JWT whose subject collides with an original
  owner cannot silently claim those records through these three tools.
  A second JWT/tenant cannot enumerate another approved pair.
- No changes are made to original v9 source DATA, independent rollback,
  v9 Portainer install, original knowledge IDs, file blob IDs or
  scheduled mail rows. Native mail sending, plugin execution and
  autonomous scheduler workers remain disabled.

## Acceptance

The original source-backed signed OCI suite now requires **8** genuine
one-app Core cases, not 7: the added case proves source-verified
approval of an existing original v9 scheduler project, signed JWT scope
resolution, actual native FileStore list/readback, genuine original
Knowledge memory write, original Scheduler project access, isolation of
a second Access JWT, then HTTP 503 across all three tools after approval
tampering. All existing 7 source-backed cases remain mandatory.

The full signed stage increases from 119 to **120** cases
(64 Core/Rust + 10 private SQLite + 7 blobs + 9 opaque v9
+ 4 original DATA coverage + 7 writable FileStore + 5 knowledge
+ 6 Scheduler + 8 integrated Core).

## Still release-blocking

This is **not** a production identity-migration flow. Approval is
host-side/preproduction only: no durable multi-version operator UI,
no credential adoption, no live Portainer/host-global v9 writer cutover,
no all-domain browser owner-map parity (the original WebUI is NOT
authorized to adopt historical identities), no reboot-safe writable
generation journal and no automated signed source-to-live rollback.
Never enable automatic SMTP/replay or merge this stack into the live
v9 branch without independent operator acceptance.

WhatsApp remains a separately maintained plugin; no provider-owned
module belongs in the OSS Core.
