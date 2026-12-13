# v10 original source-migrated trusted host HMAC generation HEAD

**Development-only; do not install on live v9/Portainer.**

## Why a second signing domain?

The genuine nine-service original v9 DATA+CODE staging path already
preserves the independent immutable v9 rollback and eight original
source-pinned SQLite files. Private first-party Core FileStore,
Knowledge/Scopes, Scheduler/Projects and optional host-approved cached
Mailbox (read-only) share one signed Access JWT/ASGI/FastMCP/Core
application and the exact same Linux kernel-exclusive directory locks.

PRs #452–#453 add clean-stop signed generations over all original eight
private SQLite databases and content-addressed StoredFile blob bytes.
They still require a separately retained **trusted HEAD** to decide
which signed generation to recover. Otherwise a stale but valid receipt
could be accepted after private data were legitimately modified.

This milestone adds an **INDEPENDENT host-head HMAC domain and physical
journal**, outside original source/backup, original v9 data, candidate
SQLite/blob directories and the Core-generation HMAC journal.

The host-head journal is restricted to an exact **0700** directory and
`host-head-00000001.json`, `host-head-00000002.json`, ... O_EXCL,
0600, fsynced, sequential records. Each record contains the original
source SHA fingerprint, original candidate, exact clean Core-generation
signed-receipt SHA256, current generation index, previous host-head
SHA256 and explicit refusal of automatic production cutover.
It is signed by a **different host HMAC key** from the clean Core
generation key. All unknown paths/aliases/extra files/missing entries,
wrong owner, symlink, hardlink and HMAC mutations fail closed.

### Lifecycle with two real HTTPS clean stops

1. Original source-migrated signed first-party Core starts, owns the
   two exclusive Linux directory locks and serves only true loopback
   TLS under the same signed MCP SDK. No SMTP, IMAP or plugin worker.
2. On trusted clean stop the host first drains *all* Uvicorn/SDK work,
   checkpoints all original private SQLite WALs, hashes every blob and
   fsyncs the signed Core `generation-00000001.json`.
3. **While the same two exclusive kernel locks are still held**, the
   host independently loads/verifies the complete original HMAC
   generation receipt and exact physical eight-SQLite/blob contents.
   It writes and fsyncs `host-head-00000001.json` with its distinct
   HMAC and physical source identity. Only then may Core release locks.
4. A new boot requires **explicit generation index AND externally
   retained exact SHA256 of the host HEAD**, separate host HMAC key,
   original Core HMAC key and both original v9 and candidate data
   SHA checks. It independently verifies all previous host HEADs
   and every generation receipt. The resulting trusted one-shot
   generation object can be consumed by the ordinary original
   first-party Core constructor.
5. The revived signed Core continually rechecks BOTH the original
   generation receipt chain AND the independent host HEAD chain on
   each HTTPS/MCP SDK call. An ancestor edit revokes all Core domains.
6. On the second real clean HTTPS stop the host appends
   `generation-00000002.json` then `host-head-00000002.json`,
   both linked to previous receipts; a third Core boot must be
   explicitly pinned to the second host HEAD, not scan for the
   highest filename or silently reuse the first external SHA.
7. A crash or SIGKILL **between** the private data seal and the
   independent host HEAD is not treated as an acknowledged restart.
   The original private writes are quarantined and **never erased,
   reset or silently re-sent**; manual revalidation is required.

### Source-backed CI

Two additional mandatory zero-skip nonroot, network-disabled
original nine-service tests: (1) **THREE actual Core constructors,
TWO real loopback TLS/MCP signed Knowledge writes and clean seals,
TWO host-head HMAC appends**, next generation FileStore readback,
stale/wrong external witness refusal, and ancestor tamper → live
HTTP 503; (2) signed private generation without a separately
acknowledged host HEAD is quarantined with the StoredFile bytes
preserved. Full staged original acceptance increases from **127 to 129**
cases. Existing Rust Runner/SMTP no-replay/legacy rollback/complete
source migration acceptance remains mandatory.

### Still NOT production recovery

This is an independently keyed, durably fsynced **host-local witness**,
not a hardware monotonic counter, external KMS, TPM NV-counter or remote
write-once attestation. If an attacker can roll back **the entire host
storage including both journals AND its separately retained expected
HEAD SHA**, this prototype cannot distinguish that rollback.
A production-proof externally persisted monotonic expected HEAD source,
real host-global v9 quiescence, true crash recovery for unsealed
in-flight writes, IMAP/SMTP account migration, cross-SQLite no-repeat
SMTP policy, complete plugin Runner and installer/rollback are still
release blockers. No external provider/network credentials, v9 source
or operator Portainer were touched.

`production_ready=false`, `live_cutover_authorized=false`.
