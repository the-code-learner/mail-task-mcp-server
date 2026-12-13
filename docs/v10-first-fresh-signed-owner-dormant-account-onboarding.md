# v10 fresh native Core — signed owner dormant email account onboarding

**Preproduction-only, first install with ZERO historical v9 DATA or credentials.
Not an SMTP, IMAP, automatic scheduled-mail, public tracker or plugin feature.**

## The actual end-to-end boundary

A completely new v10 source-free installation already initializes all eight
original first-party native SQLite schemas under ONE nonroot UID65532,
read-only-rootfs, network-disabled, kernel-flocked Core + Rust/Wasmtime
lifetime. Before this change the real original encrypted
`MailAccountStore` exists but refuses **all account creation**.

A signed Cloudflare Access RS256 JWT owner session can now enter
**`GET /owner/v10/accounts`** over the existing authenticated Core HTTPS.
The first-party page returns only that exact owner/tenant's dormant
accounts, an ephemeral **single-use, session-bound HMAC CSRF** challenge
and a minimal credential-enrollment form. It prohibits JavaScript,
external resources, frames, cross-origin posting, caching and referrer
leakage.

**`POST /owner/v10/accounts`** accepts only the 12 exact well-bounded
UTF-8 form fields and a valid signed-session-bound one-use CSRF challenge.
The intended owner must supply secure implicit TLS or STARTTLS for IMAP
and SMTP (never `plain`). It has no guest MCP tool, no plugin WIT
capability, no legacy environment credential import and no SMTP/IMAP
socket. Invalid/duplicate body fields, bad origin, forged JWT, stale
one-use challenge, cross-owner account ID and duplicate mailbox email
are refused.

The trusted Core creates a **genuine original MailAccountStore record**
with actual Fernet-encrypted IMAP and SMTP app credentials. It sets
`enabled=0`, `is_default=0`, `tracking_default=0` and all AMP
flags disabled. The original source save/update/delete/default/AMP
mutation entrypoints stay explicitly denied in the fresh Core.

Crucially, the original v9 mail database has historically been
instance-global: its rows have **no owner/tenant columns**. This
change does **NOT** pretend that unscoped original rows are safe.
Instead, under a single original SQLite `BEGIN IMMEDIATE` + FULL
synchronous WAL transaction, it commits all of:

1. One encrypted original `mail_accounts` row, disabled.
2. An exact first-party `v10_fresh_account_owners` record with
   signed `principal_id` and `tenant_id` from the HOST-verifiable
   RS256/JWT/session bridge, never an agent/model-provided field.
3. An independent domain-separated chained HMAC
   `v10_fresh_account_owner_events` row attesting the entire
   original DB record including encrypted credential ciphertext and
   the same owner/tenant binding.

A failure before any of the three inserts COMMIT rolls everything
back. Every authenticated Core access and every clean-generation
seal re-verifies SQL quick_check, *all* original rows, owner binding,
dense HMAC chain, ciphertext decryptability, disabled flags, source-v7
environment import absence, exact key continuity and all other seven
original native DBs. A manipulated `enabled=1`, reassigned owner,
modified ciphertext/event or missing binding **fails closed**.

The original v10 `FreshCleanHostHead` signs exact binary bytes of all
eight first-party DBs, WAL/SHM sidecars, encryption keys and StoredFile
blobs. On genuine restart, an independent-on-host HMAC HEAD SHA is
verified **before ANY SQLite constructor**. A clean signed head
retains these disabled credentials and their owner binding through
subsequent generations. A crash without a clean HEAD cannot silently
reinitialize from blank or replay a mail operation.

## Offline CI acceptance

Six new source-backed original native tests increase the mandatory
UID65532 `--network=none --read-only`, signed HTTPS/JWT/MCP,
real original source-compiled Rust/Wasmtime first-install suite
**17 → 23 zero-skips**:

- Actual signed owner HTTPS GET and POST, original encrypted mail
  SQLite row, single-transaction scope/HMAC, no password in response
  or raw SQLite, disabled SMTP and tracking;
- Forged owner, tenant-B isolation, bad origin, duplicate/unexpected
  fields, bad CSRF and same-challenge replay refused;
- Clean two-generation physical HMAC HEAD retains the exact Fernet
  encryption key and dormant owner account;
- Tampering with the chained owner HMAC event refuses the entire
  signed Core before provider access;
- Injected failure between the original encrypted row and the chained\n  owner HMAC verifies all three same-WAL writes roll back, then a\n  fresh owner CSRF can submit exactly once without an SMTP call;\n- Legacy original `save_account` and encrypted secret resolution
  cannot promote an unapproved account; external alteration of
  `enabled` is caught by actual Core readiness.

All existing signed **complete v9 DATA+CODE upgrade and rollback**
tests remain mandatory and untouched. No original user source,
Portainer, real credentials, production SMTP, WhatsApp plugin or
`main` changes.

## Necessary following work

This is **safe credential custody, not connection activation**. The next
host capability must implement separately owner-consented activation,
strict account/project scope and credential access lease, distinct
IMAP/SMTP provider egress budgets, transport/TLS policy, DSN and
at-most-once SMTP WAL, revocation and key rotation. Do not equate
`enabled=0` with being ready for mail.

The production installer, externally independent monotonic HEAD,
host-global v9 writer-stop/restart fence, owner provisioned
KMS/secrets, generic plugin sandbox and real provider adapter remain
incomplete. `production_ready=false`, `live_cutover_authorized=false`.


## Signed owner-only dormant credential rotation (preproduction)

The same first-party HTTPS owner page offers a **separate** `POST /owner/v10/accounts/rotate` form for each account already bound to the exact authenticated RS256 principal and tenant. An owner supplies both replacement passwords; the operation requires an independently checked strict Origin and Host, HTTPS, one-use signed-session CSRF and a bounded exact four-field URL-encoded body. The endpoint never returns credentials, cannot modify mailbox identity, SMTP/IMAP hosts, account ownership, enabled/default/tracking/AMP flags, or start a provider. Unknown account IDs and foreign-tenant IDs fail closed.

The **original** `mail_accounts` row, owner/tenant mapping and immutable HMAC creation event remain in one original SQLite FULL-WAL database. Every password change atomically updates only encrypted `imap_password_enc`, `smtp_password_enc` and `updated_at`, and appends a domain-separated `v10_fresh_account_credential_rotations` revision HMAC bound to the creation event or preceding revision, both prior and resulting entire original row hashes, signed owner and tenant, and a dense monotonic sequence. Any fault before commit rolls back both original ciphertext and revision. The host checks complete dense chains, unchanged provider-disabled flags and Fernet decryptability on every signed Core recheck, prior to any SDK action. Bounds: at most 128 enrolled accounts, 512 global rotation records and eight revisions per account; exhaustion fails closed, not a deletion or reset. Clean signed external generation HEAD witnesses also include the original accounts database, WAL and SHM after rotation; unsealed crashes do not authorize a retry.

This is deliberately **offline credential management only**. There is no password read API for plugins, agent tools, IMAP sync, SMTP, public tracking, credential lease, account activation, scheduler dispatch or network call. No production rollout or v9 migration privilege is implied. Mandatory original nonroot networkless signed Core+Rust OCI tests now include 29 source-backed fresh acceptance cases, including real HTTPS cross-tenant/CSRF/replay, same-WAL rollback and HMAC tampering after a clean signed restart. The operator's existing v9 and its global account schema/data are never mutated by these tests.


## Signed fresh account metadata through the original MCP SDK

The genuine first-party **fresh** installation now registers one additional `v10_core_mail_accounts` tool in its existing signed FastMCP session. Only `action=list` (without account ID) and `action=inspect` (with the exact fresh account ID) are supported. JWT principal and tenant are read from the original authenticated request-local `Context.headers` and independently reauthenticated in the original Core's scoped account ledger; the model cannot supply or override principal, tenant, JWT, account secrets, provider host, connection status, or owner mapping. The same original host session guard and whole-Core physical/HMAC recheck run before and after each read.

Responses contain only first-party `id`, `label`, `email_address`, disabled/dormant state, count and explicit no-transport flags. Foreign accounts are absent from list; guessed foreign IDs are refused with a fixed message; forged JWT and extra JSON arguments are rejected **before** the MCP SDK can drop them. Password plaintext, Fernet ciphertext, account key, full SQLite row, SOAP/provider metadata and network transport are never returned or activated.

This exact narrow tool is admitted to the original pre-SDK parser **only** by the source-free fresh Core's signed host assembler. Existing original v9 upgrade Core has no enrollment object and leaves `fresh_mail_account_enabled=False`, preserving historical mailbox owner permissions and preventing v9 user data from appearing through this interface. Mandatory nonroot offline signed Core+Rust first-install acceptance increases **29 to 31** with real signed HTTP/MCP list/inspect, cross-tenant/JWT/unknown-argument rejection, no secret retrieval and no provider activity. This is NOT a generic plugin capability, SMTP lease, IMAP sync, account activation, production cutover or migration permission.
