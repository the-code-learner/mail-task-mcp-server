# First ACTUAL writable original v9→v10 Core FileStore over derived private DATA

**Preproduction first-party application integration, NOT deployment approval.**

Earlier signed original Core HTTPS/Runner stages read historical original
v9 DATA from immutable first-party FileStore. Separate initial working
copy PRs prove the original eight SQLite DB bytes and every content-
addressed StoredFile blob can be kept independently. However read-only
application demos were not an operational v10 FileStore.

`open_first_working_original_v10_file_service` is the first actual
first-party mutating service wired to both copies. It first verifies the
genuine complete original nine-service Ed25519 signed offline install,
independent v9 DATA+CODE backup/rollback, held SMTP Core WAL, eight
source-pinned original SQLite files, their private SHA/HMAC derivative,
and all original StoredFile blobs under a separate authenticated HMAC
copy. Nothing is imported directly from original live v9 storage.

One trusted Core nonroot networkless owner then acquires **both**
private derivative root exclusive Linux kernel flock leases in a
stable order. While held, it re-hashes the eight original source
descriptors, all eight initial private SQLite files and every
private StoredFile blob. It rejects a different signed original
source owner, a different v10 candidate, source/backup/working
path alias, a world-accessible private copy or settings DB placed
in original/migrated protected root.

It creates an **actual first-party** `FileStore` instance from
`postmaster.file_store.FileStore` with database path drawn ONLY
from the trusted eight-DB original 'files' mapping and private
original StoredFile blob-copy root. Normal first-party v10
constructor initializes WAL, GC, reservations and real CRUD
**on private v10 copies**, preserving all historical file IDs,
owner/project strings, original SHA/size, MIME and metadata.
No historical owner principal is automatically remapped.

A kernel lease-backed first-party subclass denies all SQL and
upload staging once the trusted owner releases the lease. A
paired existing `create_v10_core_files_app` assembly exposes
the real existing Access JWT-authenticated FileStore MCP SDK
and first-party WSGI WebUI; no unauthenticated route or
model-supplied path/owner/tenant can rebind the service.

Seven genuine, source-backed nine-service offline OCI cases test
actual first-party create/read/update/delete and preserved source,
all original file metadata+blob parity, first-write baseline
signature revocation on the new mutable copy, kernel concurrent
owner refusal, post-stop write denial and official RS256+MCP SDK
+ WebUI signed actor isolation, plus denial of wrong settings
or developer opt-in. The original source DATA+CODE, backup,
rollback and v9 SMTP remain byte-for-byte unchanged.

**Explicit remaining blockers:**

This is NOT an operator installable daemon or a crash-safe
restartable writable generation. The original INITIAL SHA/HMAC
derivative signature is intentionally invalidated by ordinary
SQLite writes; a separate monotonic generation adoption/redo
journal must be introduced before process death/restart.
Only first-party FileStore is wired into the writable candidate;
the other seven services (mailbox sync, knowledge, scheduler,
accounts, tracking, approvals, contacts) remain under their
independent protected source/holder policies, and key adoption
requires a dedicated permissioned vault.
No live SMTP/IMAP/network, no autonomously executing plugin,
no Portainer, no migration cutover and no external entrypoint
are enabled by this PR. All CI assertions still demand
`production_ready=false` and `live_cutover_authorized=false`.
