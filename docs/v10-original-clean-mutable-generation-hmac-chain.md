# v10 original source-migrated signed mutable-generation HMAC chain

This extends [first clean v10 generation restart](v10-first-original-mutable-generation-clean-restart.md). It is **development-only, nonroot, network-disabled, and not a production migration**.

## Multi-boot contract

The first verified live original nine-service v9→v10 private Core (#452)
still cleanly stops its genuine TLS/FastMCP server, holds both private Linux
directory kernel-exclusive locks, verifies/checkpoints all eight SQLite
clones, hashes every StoredFile digest-addressed blob, fsyncs durable data
and emits the external-host-pinned SHA256 + HMAC
`generation-00000001.json` receipt.

After the first recovery:
1. A NEW real first-party signed Core instance starts only when the trusted
   host supplies BOTH the HMAC secret and the external exact generation
   index + SHA256 witness. Original v9 DATA/backup are never writable.
2. Every original signed HTTPS/ASGI/MCP request and each SDK worker
   verifies the ENTIRE signed, append-only historical HMAC receipt chain.
   Old database hashes cannot be compared to later legitimately updated
   databases: historical receipts attest lineage, and the newest
   generation attests current physical data on **startup**.
3. On second **clean** stop, after Uvicorn/SDK drain and SQLite/WAL/fsync
   under the SAME two private directory flocks, the trusted host checks
   that the current Core was created from a *consumed* first receipt with
   matching kernel process, signed source, candidate, HMAC key and roots.
4. The journal must contain exactly the expected immutable predecessor
   receipts (no extra directories, missing entries, partial files, symlinks,
   modified HMAC, replaced inode or secret mismatch). Host writes
   `generation-00000002.json` with `O_EXCL`, mode 0600, fsync and
   explicit predecessor SHA; it must never overwrite
   `generation-00000001.json`.
5. On third actual Core boot, the trusted host supplies
   `expected_generation=2` and the externally retained SHA256 of the
   second entry. The full historical HMAC chain is independently read
   and verified, followed by a fresh SHA256 + inode/integrity readback of
   all EIGHT latest SQLite clones + **EVERY** retained content-addressed
   blob. Only then are first-party FileStore, Knowledge/Scopes, Scheduler
   and the signed MCP/ASGI instance allowed to mutate again.
6. A stale `expected_generation=1` witness, an incorrect SHA for 2,
   a skipped generation, an altered first HMAC receipt or unknown journal
   files deny start rather than rewinding acknowledged private writes.
   Tampering with ANY predecessor receipt during a live resumed Core
   causes the very next authenticated MCP request to return HTTP 503.

There is NO second SQL database for journal metadata; the signed chain is
physically independent of and **outside** the canonical original v9 DATA,
its rollback, and the candidate's eight writable clones and StoredFile
blob content namespace. It has only one host HMAC signing domain and
one explicit external SHA256 head witness.

The strict test count is now **125** zero-skip genuine original
nine-service staged cases. New third integration test uses THREE separate
first-party signed Core constructions, TWO real HTTPS/TLS lifecycle seals,
previous generation FileStore readback, later Knowledge and manual reminder
writes via JWT-MCP, stale-witness denial, ancestor HMAC corruption
→ live HTTP 503, and verified source-v9+rollback unchanged.

## Production blockers intentionally NOT claimed solved

- This is an append-only **clean-stop** chain, *not* recovery of arbitrary
  unsealed SIGKILL power failures or a durable multi-database atomic
  transaction protocol. Unsealed writes remain quarantined, never deleted.
- The external latest SHA256 and generation index MUST be retained in
  a separately managed trusted host witness. This repo does NOT yet
  provision, durably store, rotate or cross-process attest that witness.
  A malicious host with the HMAC secret and wrong external head remains
  outside the restricted isolated Core threat model.
- Opaque original v9 encrypted non-SQL files are preserved by the prior
  migration vault, but their v10 live rewrite/metadata transactions and
  credential adoption are NOT covered by this three-domain mutable journal.
- SMTP/IMAP secret adoption, original v9 host-global worker quiescence,
  permitted plugin Runtime/Runner co-supervision, all-first-party
  integration, service installer and production cutover/rollback are
  release blockers. No main/v9 Portainer modification, no auto mail.

All status contracts stay `production_ready=false` and
`live_cutover_authorized=false`. The open-source Core has no
WhatsApp-specific integrations; those belong in an independently
permissioned plugin/repository.
