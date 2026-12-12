# v10 original cached mailbox as the fourth first-party Core domain

**Preproduction-only**: runs against the original nine-service v9→v10
source-signed DATA+CODE stage with independent immutable v9 rollback,
eight original read-only SQLite databases, and separate private writable
FileStore/Knowledge/Scheduler candidate. No installed v9/Portainer or SMTP
provider can be accessed by this branch.

## Why this belongs in the ONE Core

Previously the unified JWT/ASGI/FastMCP/Core app held three **writable**
first-party domains: FileStore, Knowledge/Scopes, Scheduler/Projects/Reminders.
The historical mailbox cache was already among the eight physically
source-migrated SQLite databases but was NOT directly accessible from
that unified signed Core. This change wires a **fourth first-party
SQL-backed, strictly READ-ONLY domain** into that same process, same
Linux-exclusive private DATA generation, same signed Access JWT
and same exact-source verified ASGI/FastMCP ingress.

We instantiate the canonical original
`postmaster.mailbox_cache_v963.MailboxCacheStore` methods against its
PRIVATE migrated `mailbox_cache.db`. Its standard constructor is fenced
to **never** initialize or write a schema, and all non-readonly
`_connect()` calls are denied. Mailboxes, cached UID summaries and
on-demand text bodies are read using the unchanged original first-party
SQL query methods, not a synthetic file reader or an IMAP client.

There are exactly three approved MCP actions in optional grouped
`v10_core_mailbox`: `folders`, `messages`, `message`. They return
only a bounded cached summary or a bounded plain-text body and never
create a provider connection, fetch remote tracking images, expose raw
MIME, return active HTML or automatically synchronize IMAP.

## Owner/account permission model

A signed JWT identity and project ownership NEVER imply authorization
to an original v9 mailbox account ID.

The trusted host must independently issue a source-SHA-bound
`approved-original-mailbox-accounts.json` in its own mode-0700
private workspace and sign exact
`(Access principal, Access tenant) → original account_id` bindings
under a distinct 256-bit HMAC domain. The host checks EVERY proposed
account ID against the genuine immutable original v9 `mail_accounts`
SQLite `SELECT id` inventory before signing OR loading an approval;
an invented ID is denied without creating a manifest or leaking secrets.
File is 0600, O_EXCL, fsynced,
pinned by non-symlink inode FD, revalidated on every Core request.
Duplicate signed identity/account grants are denied. Core cannot
create this approval through MCP, browser, plugin or model arguments.
The MCP tool accepts **no** `account_id` field: supplying one
is rejected before official SDK argument normalization. Unapproved
JWTs cannot infer or read account contents. HMAC/inode tampering
revokes the entire four-domain Core with HTTP 503. First-party
Scheduler/Knowledge/FileStore authorization remains unchanged.

Without an explicit authorized mailbox-account approval, the Core
keeps the existing THREE-tool contract and exposes no mail tool.

## Genuine original source-backed acceptance

Two additional mandatory real nonroot networkless OCI tests construct
the same nine-service signed source/v9 rollback/eight-private-SQLite
setup as the other first-party Core tests. Test-only first-party
`MailboxCacheStore` seeds a disposable UID in the PRIVATE cache,
never in original v9; signed JWT MCP retrieves approved folders,
headers and plain-text body, but foreign JWT and attacker-controlled
`account_id` do not. A second **real original** account is also seeded
with a distinct private UID/title in the same canonical candidate cache;
the approved account can neither search nor guess/read its message. Existing three Core services remain functional.
A second case corrupts the host-HMAC account mapping and verifies
HTTP 503 from **all four** Core tools. The unapproved baseline
three-tool suite remains mandatory, as do the signed original
clean-generation chain and Rust/no-replay/rollback tests.

The strict v9-original signed offline stage increases from
**125 to 127 source-backed cases** and remains ZERO-SKIP.

## Still outside production

The mailbox cache is an inert snapshot, **not an IMAP sync daemon**.
Full original account/credential activation, per-account user policy,
mail state/seen/flag writes, sending, cross-SQLite SMTP outcome
reconciliation, real external provider connections, V10 Core plugin
Runner, host-global v9 quiescence, safe installer and signed cutover
are unfinished release gates. No WhatsApp provider implementation
is in this repository's Core.

`production_ready=false`, `live_cutover_authorized=false` remain
mandatory. Never deploy this branch onto installed v9 or invoke
real SMTP or account credentials.
