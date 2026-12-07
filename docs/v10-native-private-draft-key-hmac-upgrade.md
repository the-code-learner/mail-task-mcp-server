# Native v10 draft idempotency key confidentiality + lossless old-prototype conversion

Previous v10 DEVELOPMENT draft prototype stored the caller's
client-provided idempotency string as plaintext inside an otherwise
Fernet-encrypted draft table. Client keys must never be treated
as harmless public data: agents may embed identifying context.

This patch stores only `h1:<64-lowercase-hex>` in the existing
compatible SQLite `idempotency_key` column. The HMAC SHA256 uses a
dedicated domain from the separate 0600 Fernet key; raw idempotency
values are not persisted for any newly created draft. All original
owner/project/duplicate constraints and the exact same-key retry
semantics remain unchanged.

To avoid abandoning prototype files already created, Core implements
one transactionally atomic, single-run, **versioned** conversion
of existing plaintext idempotency keys. A separate singleton schema
marker is committed in the SAME `BEGIN IMMEDIATE` transaction as
all HMAC row updates. No draft ID, full encrypted MIME message,
actor/project, revision, created/updated timestamp, original
Fernet key or earlier SMTP quarantine record is rewritten.
Marked files reject un-HMACed rows. If someone deletes the marker
from an already upgraded database, the Core refuses to double-HMAC
and break old retry semantics; repair requires explicit operator
recovery from the independently pinned private snapshot.

SQLite `PRAGMA secure_delete=ON` is enabled for best-effort erased
row content on UPDATE, but a prior file or backup may retain
forensic plaintext fragments and must remain owner-private.
This upgrade does not promise secure erasure of old filesystem
or database backup pages; that requires an independently reviewed
offline sanitization/retention policy. Original v9 SQLite/Portainer
volumes remain unchanged.

Real previous-v9 encrypted account fixture + native v10 encrypted
draft and non-sendable review request tests prove new keys are
HMAC-only, old plaintext development rows migrate exactly once
without changing ciphertext/revision/terminal state, old client
retries recover the same draft ID, and wrong/missing marker or
unrecognized key format fails closed. All new Core-private data
is still covered by the separate pinned v10 private backup PR #255.

Development only; no SMTP, Portainer cutover or community plugins.