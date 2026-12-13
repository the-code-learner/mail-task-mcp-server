# Original source-migrated writable Core + real Rust Runner: ONE lifetime

## Integration milestone

The production-installed v9 / Portainer volumes and `main` branch
are NOT modified. This is a genuine nine-service-v9 source-backed,
nonroot networkless **preproduction** runtime combining:

- the **same three first-party mutable Core domains** (FileStore,
  Knowledge/Scopes, Scheduler/owner/projects/manual reminders),
- the optionally authorized fourth first-party **read-only original
  MailboxCache** domain, not an IMAP daemon,
- the same JWT/ASGI/FastMCP original source-migrated signed TLS listener,
- the **original source-compiled SHA256-pinned Rust/Wasmtime Runner**
  `/opt/postmaster/bin/postmaster-plugin-runner`, a true child of
  the exact same original Python Core PID, bound by Linux `pidfd`,
  peer UID+parent PID `SO_PEERCRED`, a mode-0600 authenticated Unix
  socket in its own mode-0700 /tmp root, and one fixed trusted
  development-only Wasmtime smoke component identity.

This is NOT a second fake parallel Core service, MCP host, manually
mounted SQLite connection, or permissive ZIP/plugin loader. The Runner
starts **before** the Core's actual HTTPS service arms its
Python fork-denial audit hook. The Core starts TLS only after a
real signed WIT probe to the source-built Rust child succeeds.

### Critical failure ordering

Both the source-integrity TLS watcher and the host-only Runner watcher
continuously check the same actual runtime. Every signed MCP request
first verifies original source, JWT/owner permission, exact private
DB/blob Linux exclusive leases and **Runner pidfd+socket liveness**;
the Runner must be a live exact Core-child even though plugin calls
are not enabled. If Runner dies (real SIGKILL), its socket disappears,
the original source drifts, or the Uvicorn task dies:

1. All Core ingress is revoked *before* any original private
   SQLite/blob lease is released (HTTP 503 if a request is still in
   the bounded drain window).
2. Original Uvicorn/FastMCP SDK work must drain before closing
   private SQLite writer handles, then the OS directory flocks.
3. Runner PID is explicitly terminated/reaped if still alive.
4. Neither the clean Core-generation HMAC receipt nor the independent
   trusted host HEAD witness is created. Ambiguous committed data
   remain quarantined, not automatically erased or sent again.

On authorized healthy operator stop, the order is different:

1. Revocation of new TLS/MCP ingress, followed by full SDK drain,
   while Runner remains alive and healthy.
2. With the same two exclusive kernel locks **still held**, physical
   checkpoint/SHA/fsync of eight original private SQLite files and
   content-addressed blobs, append-only HMAC Core-generation seal,
   and independently HMAC-signed **host HEAD** journal receipt.
3. Close original first-party writers and both Linux locks.
4. Reap the Rust Runner, retain the exact signed generation for a
   later separately admitted new signed Core+Runner incarnation.

No plugin can start the Runner, change the WIT smoke artifact, request a
new HMAC seal, select a private source path, provide its own parent PID,
or bypass the account/tenant ACL. The signed agent continues to see
ONLY first-party Core tools. The fixed Wasmtime smoke component has no
provider logic, no network/SMTP/IMAP, no arbitrary ZIP installation.

### Mandatory acceptance

Three new source-backed original nine-service staging tests with an
actual compiled Rust Wasmtime binary and authentic TLS/RS256 JWT MCP:

- Signed writable FileStore, Knowledge and manual Scheduler calls with
  the parent-pinned compiled Runner alive, a *clean* TLS/SDK drain and
  signed Core+host HEAD generation 1; authenticated and HMAC-verified
  revival of a second signed Core/Runner child with persisted original
  writes, generation 2 then third verified Core readback. The original
  full v9 DATA+CODE and independent rollback stay unchanged.
- Actual Runner **SIGKILL** revokes live signed writable Core and
  prevents generation/host HEAD signing, with the original private
  SQL/blob locks released only after SDK drain and Runner reap.
- Forged WIT artifact SHA identity is refused before a listener or
  Runner process is started; the original live signed Core remains
  intact.

Original staged mandatory acceptance increases from **129 to 132**
zero-skip cases. All existing original nine-service v9→v10
migration, real Rust parent, OS SIGKILL, two-process SMTP no-replay,
encrypted state and rollback gates remain required independently.

### Still a release blocker, not deployment permission

This preproduction **Runner smoke** does not yet execute installed
plugins or dynamically dispatch WIT extension APIs; it cannot safely
run arbitrary community ZIPs, access external email providers, or
send/auto-retry scheduled mail. Actual production host-global v9
writer quiescence, external monotonic host HEAD, unsealed power-loss
recovery, original account secret policy, full plugin permission broker,
signed installer and operator rollback remain unverified.

`production_ready=false`, `live_cutover_authorized=false`. Do
not attempt installation on v9/Portainer or open public TLS ports.
