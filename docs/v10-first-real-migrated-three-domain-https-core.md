# Genuine loopback HTTPS over ONE source-migrated writable v10 Core

**Preproduction networkless OCI only. Not a deployment or production HTTP daemon.**

After [#449](https://github.com/the-code-learner/mail-task-mcp-server/pull/449)
assembled the three first-party mutable Core domains behind one signed
ASGI/FastMCP application, and [#450](https://github.com/the-code-learner/mail-task-mcp-server/pull/450)
added exact host-authorized v9 owner/project adoption, this increment
executes that **same** migrated instance through an actual OS TLS socket.

`OriginalV10MutableCoreLoopbackTLS` requires:
- Genuine `OriginalV10ThreeDomainCore` object over original eight SQLite
  SHA-pinned v9 DATA+CODE, private writable FileStore/Knowledge/Scheduler,
  valid signed Access/session/broker, same owner process and actual live
  kernel-held private generation locks.
- Real networkless Linux nonroot process, `POSTMASTER_V10_DEV_ONLY=1`
  and `POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1`, **only** loopback
  interface, no live `/data`, Docker control socket or provider secrets.
- Original private TLS certificate and key from independent verified
  files in a private 0700 /tmp directory, 0600 exact owner; a prebound
  AF_INET `127.0.0.1:0` socket, one bound Uvicorn listener only, no
  public port, proxies, reload, worker forks, or client-selected bind.
- Exact original first-party signed ASGI/FastMCP SDK is called through
  the HTTPS host. A host-only rejection gate remains **in addition to**
  (not instead of) original signed request authorization, strict MCP
  JSON-RPC parsing, browser/CSRF and private domain ownership checks.
- Physical original source + private lease checked before startup, per
  HTTP request and periodically while TLS is live. Source drift revokes
  admission immediately (HTTP 503) and terminates the real listener.
  Python audit-hook fork guard covers this live interval. Shutdown
  closes the working Core lease before TLS teardown. Neither monitor nor
  first-party Scheduler will deliver mail or restart automatically.

Two genuine isolated signed original v9 DATA+CODE tests run over real
trusted TLS certificates and httpx socket connections:
1. One original HTTPS host handles real three-domain signed MCP
   FileStore list, original Scheduler project + manual reminder
   creation, original Knowledge write, while rejecting unsigned and
   forged Host requests, preserving all original v9 DATA/rollback and
   keeping autonomous mail workers absent.
2. Modify *disposable* staged original scheduler bytes only after a
   successful real HTTPS MCP call; subsequent signed request returns
   503 and TLS listener is revoked/closed without any resend.

New offline OCI acceptance: **120 original staged source/domain cases
plus 2 real TLS application cases = 122**, all mandatory and zero-skip;
15 original full install/upgrade acceptance and all original Rust/native
and SMTP no-replay gates remain separately mandatory.

**Incomplete integration, deliberately fail closed:** the listener
does not supervise a genuine Rust Runner child or arbitrary third-party
plugins, restart writable generations after a crash, activate migrated
IMAP/SMTP/provider credentials, solve browser-side legacy owner adoption,
acquire a host-global v9 writer cutover lease, provide a verified signed
operator installer/Portainer migration or prove full independent rollback
of mutable generations. TLS is loopback-only for safe CI, not public
internet ingress. All `production_ready` and `live_cutover_authorized`
receipts remain **false**.

No production v9 DATA, Portainer, main branch, real emails or existing
published update channel modified. WhatsApp remains an external plugin.
