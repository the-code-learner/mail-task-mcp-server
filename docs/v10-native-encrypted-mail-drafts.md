# Postmaster OSS v10 encrypted draft-only native email Core

The genuinely independent v10 Core adds five local MCP tools only
when trusted local operator explicitly enables instance-global mail
metadata with `--operator-mail-metadata`:
`postmaster_mail_draft_create`, `_list`, `_get`, `_revise`, `_discard`.
These tools create, list, inspect, edit with exact optimistic revision,
and discard an original-project/actor-owned **local Core draft**.

**No SMTP, IMAP, queued send, hosted Drafts mailbox, schedule/approval
or external plugin execution is implemented by any draft tool**.
The original v9 mail sender, SMTP credentials and historical queued
emails remain intact, still snapshot-verified and read-only.

All To/Cc/Bcc, subject, plain+HTML bodies and sender account references
are JSON inside **Fernet ciphertext**, in a separate original
Core-owned private 0600 SQLite Broker database. The separate 44-byte
private 0600 key is saved under the same 0700 private directory.
Neither plaintext payloads nor passwords appear in SQLite tables,
MCP status/list responses for unrelated actors, logs or tracking links.
Key loss/corruption on a nonempty draft store fails CLOSED; the Core
never silently creates a new key and discards existing messages.

Idempotent create requires a stable client idempotency key bound to
the exact original actor+project and a canonical SHA-256 of payload.
A same-key exact retry returns the original draft; a same-key changed
message is rejected. This is independent of historical v9 queued-job
idempotency and cannot accidentally duplicate a previous scheduled
SMTP send. The one-off mutable revision is advanced only using
SQLite BEGIN IMMEDIATE and exact expected_revision compare-and-swap.
Discard replaces the encrypted full body with a ciphertext tombstone,
permanently blocks that idempotency key and does not authorize delivery.

Every mutating call checks the trusted local Core owner/project group;
there are NO owner_id/tenant_id/plugin_id arguments on any MCP draft
tool. An existing original enabled mail account is required, verified
only from the read-only original source snapshot's account index.
Host settings never permit a draft to change global mail accounts.
Recipient+header validation denies injection, duplicate To/Cc/Bcc
overlap, oversized bodies, invalid recipient lists and unknown
senders. No attachments are yet accepted because unverified file IDs
would not be immutable attachment snapshots.

Actual earlier v9 encrypted MailAccountStore fixtures are read via
the pinned fully staged v10 data root, while the actual original v9
snapshot and independent rollback remain untouched. CI exercises
encrypted content/0600 key, restart, exact idempotency, actor/project
isolation, invalid input and failed decryption, key loss, disabled
operator mode and full official MCP SDK stdio roundtrip. Development
OCI smoke also exercises idempotent native draft creation under
the baked image UID10001 with the entire old backup mounted readonly.

**Remaining mandatory before production:** a verified independent
native SMTP/IMAP transport with explicit current recipient policy and
fresh authorization, durable once-only claim/uncertain-delivery
reconciliation, full signed plugin kernel sandbox #136, remotely
verified per-request Access JWT/role, encrypted state backup+key
rotation and a real Portainer live cutover/rollback demonstration.
These current native drafts are not ready for deployment or sending.