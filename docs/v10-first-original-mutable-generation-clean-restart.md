# v10: one genuine clean-shutdown writable-generation continuation

**Scope:** isolated original nine-service v9→v10 synthetic DATA+CODE staging,
exact eight private SQLite copies, original SHA256 StoredFile blobs, signed
Core JWT/MCP/HTTPS and physically independent v9 rollback. This is
**preproduction** and cannot touch installed v9, Portainer or provider email.

## Why this is a system milestone

The first truly writable Core in #446–#449 could correctly preserve and
mutate FileStore, Knowledge/Skills and Scheduler on PRIVATE v10 data,
but its original initial source parity HMAC was invalidated by the
FIRST legitimate write. A subsequent process would be unable to reattach
those writes, even after an orderly shutdown.

This increment implements one host-only *clean* restart protocol in the
actual unified signed Core lifecycle:

1. Build the actual original three-domain Core on source-pinned private
   databases/blob trees. Preserve original v9 DATA+CODE and its
   independent rollback without any write access.
2. Run signed file, memory and manual Scheduler mutations through the
   real localhost TLS/FastMCP/Core Access server.
3. Revoke ingress; wait for the **same Uvicorn/SDK instance** to drain
   all in-flight requests. Keep BOTH exclusive Linux private tree locks.
4. Force each private SQLite's WAL checkpoint; insist on no remaining
   WAL, SHM, journal or staging uploads. Reopen all eight databases in
   query-only/immutable mode with SQLite physical integrity checks and
   source schema table counts. Verify old scheduled job IDs still exist.
5. Inventory the EXACT eight private DB paths and EVERY eligible
   content-addressed SHA256 StoredFile blob (including safe orphans).
   Reject foreign files, symlinks, hardlinks, incorrect mode, missing
   blob references, corrupt bytes and extra directories. HMAC-bind
   physical SHA256 and stable inode/dev/owner/mode/ctime/mtime/size
   identities; ignore atime-only Linux relatime updates.
6. In a separate private host-owned 0700 directory create exactly ONE
   `generation-00000001.json` with 0600 + fsync and independent
   32+-byte HMAC domain/key. Bind source v9 physical SHA identities,
   candidate name, original immutable source, eight private SQLite
   inventories, blob bytes, first-party row counts, mail/no-send false
   and `production_ready=false`. Return an SHA256 hash of those
   externally pinned exact receipt bytes.
7. Only then release the kernel locks and close the old Core. A new
   trusted host may **load the receipt under a separate external
   expected SHA256 pin and HMAC key**; under both NEW exclusive kernel
   locks it rechecks the FULL physical private data and *spends* the
   signed receipt BEFORE allowing any real first-party constructor to
   mutate data. It constructs a NEW FileStore, Knowledge/Scopes,
   Scheduler and signed FastMCP/ASGI app against that exact generation.
8. The new authenticated SDK JWT session can read all three domains'
   genuine previously written SQL/blobs. No owner/project remap is
   authorized beyond #450's separately approved host mapping.

Two mandatory genuine source-backed original OCI tests:
- Real loopback HTTPS signed MCP writes to files, memory and manual
  task; real TLS drain, HMAC seal, new Core instance on the SAME
  physical worktree, signed MCP reads and original v9 rollback unchanged.
- Unsealed private write followed by close cannot masquerade as original
  HMAC baseline or be silently adopted; bytes remain intact for
  independent operator recovery.

The strict first-party offline acceptance grows from **122 to 124**
mandatory zero-skip source-staged cases; Rust/ELF, kernel and SMTP
no-replay acceptance stay independent.

## Explicitly still blocking production

This first stage is **NOT an automatic recovery of arbitrary SIGKILL**:
a crash between SQLite COMMIT and a successful signed clean checkpoint
leaves private bytes untouched but unsealed and **quarantined** for
operator review. It cannot safely restart by assuming those bytes are
the last authorized generation.

It is a ONE-generation proof; repeatable cross-reboot monotonic
sequence numbers and an independently persistent anti-rollback
witness are not complete. The external expected receipt SHA is
mandatory, not discoverable from guest-controlled mutable disk.
The receipt covers eight first-party SQLite data files and blobs,
NOT the remaining opaque sealed secrets, operator environment,
JWT authority database, plugin-private state and full owner/browser
adoption. Full multi-service credential activation, mail safety,
host-global Portainer stop/no-restart fence, rollback of live v10
writes, actual supervised Rust guest attached to this mutable Core
and signed production installer are all future acceptance gates.
Never claim safe machine deployment until these are closed.

All new status receipts retain `production_ready=false`,
`live_cutover_authorized=false`. No unattended mail workers,
SMTP/IMAP/network or third-party/WhatsApp Core provider code.
