# Native OSS v10 — owner-pinned Ed25519 signed adapter suppression feed

**Draft only. No live SaaS API authentication, webhook validation, SMTP,
plugin execution, remote listener or production rollout.** Stacked on
PR #272 (trusted original host import of owner-attested provider
negative evidence), #271 (all ORIGINAL account coverage), #270
(7-bit RFC 2047/2231 SMTP compatibility), and the underlying original
v9→v10 lossless migration security chain.

## Precisely what the signature proves

An owner-approved **independent Ed25519 public key file** pins
the signing identity of ONE offline external *adapter/exporter*.
A matching signature authenticates the exact batch bytes signed by
the holder of that private key. The public key is NOT taken from
the untrusted batch itself. On the first import it is sealed to the
Core actor/project/original sender/provider/feed. On every subsequent
import the Core refuses a different key or feed identity.

This is NOT a verified connection to Mailchimp, Brevo, Hostinger,
SES, SendGrid or any other provider. It does NOT prove that the real
provider authorized the exporter, that no provider events were missed,
or that a returned cursor represents complete SaaS history.
The operator must separately verify and protect the exporter key,
provider credentials and exporting process. A secure live API/webhook
connector requires separate provider-specific permission Broker grants,
actual remote identity verification, strict pagination, cursor integrity
and signed/verified completion witness.

## Input and ownership

Two **independent** source files must be placed in a private 0700
nonroot owner directory **outside** original v9/rollback/backup and
new Core-private full snapshot:

- `public.key`: base64 of the Ed25519 raw 32-byte public key, saved
  in an owner-only 0600 regular file. A private signing key must NEVER
  be passed to Core, committed to this repository, put in mail or
  stored with the original v9 data. The signed exporter signs
  `b"postmaster-v10-owner-pinned-provider-feed-v1\x00" + canonical_json(payload)`.
- `signed-batch.json`: owner-only 0600, single link, no symbolic-link
  path, at most 256 KiB. No provider API token, SMTP password, live
  tracking URL, old private key or other secret in command-line flags.

Synthetic format (all strings are test examples, NEVER real accounts):

```json
{
  "payload": {
    "format": 1,
    "actor_id": "original-owner",
    "project_id": "original-project",
    "account_id": "migration-mail-account",
    "provider_id": "synthetic-provider",
    "feed_id": "synthetic-immutable-feed-01",
    "sequence": 1,
    "previous_source_sha256": "",
    "cursor_before": "",
    "cursor_after": "cursor-000001",
    "events": [
      {
        "event_id": "signed-unsubscribe-0001",
        "recipient": "to@safe.example",
        "kind": "unsubscribe",
        "event_at": "2026-09-01T10:00:00Z"
      }
    ]
  },
  "signature_hex": "<128 lowercase hex digits of Ed25519 signature>"
}
```

The example intentionally uses a placeholder signature; a runnable
fixture creates its own ephemeral private Ed25519 key in process and
never checks it into the repository. The exact payload signing bytes
are JSON sorted by keys, UTF-8 encoded without ASCII coercion,
`ensure_ascii=False` and separators `(',', ':')`.

Only `unsubscribe`, `spam_complaint` and `hard_bounce`
event kinds are allowed. There is NO `resubscribe`, open/click,
recipient consent, delivery success or SMTP approval event. Every
event ID must be unique across the full signed feed. Each batch
must be nonempty and contain at most 2,000 events, with exact
original actor/project/sender and valid timezone-aware timestamps.

## Real operator command

Pass ALL mandatory original native nonroot host launch settings:
`--upgrade`, staged pinned v9 full DATA+CODE backup SHA-256,
old private environment, candidate private environment, separate
verified v9 rollback, and the original actor, project/tenant and
separate Core-private Broker path. Add:

```text
--operator-mail-metadata
--host-import-signed-provider-batch
--operator-confirmed
--private-signed-provider-batch-file /private/export/signed-batch.json
--private-provider-signer-key-file /private/keys/public.key
--expected-signed-feed-sequence 0
--expected-suppression-generation 0
```

The strict trusted-host argument/owner/path checks and independent
Ed25519 verification complete BEFORE creating the Core security DB.
For a signed source with syntactically valid but nonexistent original
account ID, exact existence is checked against the pinned original
read-only MailAccountStore **after the new private Core opens**;
the account is refused with ZERO signed batch and ZERO opt-out proof
rows, even if an empty Core database was initialized. No MCP agent,
plugin or WIT guest can supply these host flags or self-authorize
a source signing key. `--stdio` and all other native host import
modes are mutually exclusive.

On the first imported batch, sequence MUST equal 1 and both previous
SHA and cursor_before MUST be empty. A new accepted batch MUST:
- increment `sequence` exactly by one (no skipped pages);
- bind the exact SHA-256 of the previous canonical payload and
  `cursor_before == previous.cursor_after`;
- use the exact same pinned Ed25519 public key and immutable feed_id;
- have a fresh source SHA and unique source event IDs;
- match the original nonroot Core actor/project and existing enabled
  original sender account;
- match the current signed-feed sequence and existing native local
  opt-out registry CAS generation.

The Core refuses an unexpected provider feed ID, key substitution,
source fork/reset, stale cursor, replayed event ID, forged signature,
wrong scope, missing original evidence or an attempted partial import.

Every accepted batch and *all of its recipient-deny proofs* are
committed atomically in ONE `BEGIN IMMEDIATE` transaction into
`v10_core_signed_provider_batches` plus the original native
per-sender `v10_core_local_optouts`. Encrypted Fernet source
ciphertext retains the full original signed payload, including
timestamps and event IDs. Two separate keyed HMACs protect the
exact actor/project/account/provider/feed/sequence/source SHA,
cursor, key, original source bytes and previous signed receipt,
creating an append-only authenticated cursor chain.

New independent events retain the original local v10 evidence
protocol `provider_unsubscribe`, `provider_spam_complaint`,
`provider_hard_bounce`, with SHA-256 commitments starting
`provider-signed-v1-` (distinguishing these verified adapter
signatures from earlier unverified `provider-v1-` operator claims).
Every previous original-v9/manual/provider event remains present.
No table or ciphertext from an older v10 state is rewritten on
a mere read/upgrade.

The current 2,000-proofs-per-account limit still applies to
the UNION of old and new proofs. If the combined set would
exceed it, the ENTIRE new signed batch is refused, with
no partial signed receipt and no loss of any earlier evidence.
A byte-identical replay with the exact current CAS is an
idempotent no-write; an older-generation request fails closed.

## Preflight, review and independent recovery

The native Core's ordinary recipient preflight and immutable
no-send human-review evaluation verify EVERY signed batch,
Ed25519 signature, HMAC cursor/receipt chain and exact equivalence
of its signed event proofs with the current encrypted local
deny registry, using the same read-only SQLite snapshot as the
original draft/revision. If any signed batch or local proof is
missing, an account has a signer mismatch, or any chain link
is corrupted, preflight is refused; **To, Cc and Bcc** remain
denied. Adding a signed source creates a new composite private
suppression HMAC; previous human-review receipts become stale,
never implicitly approved.

`scripts/v10_native_core_private_recovery.py` independently
reimplements the same cryptographic and event semantics
without importing the running Core, and checks every
signed source ciphertext, source SHA, Ed25519 signature,
actor/project/sender, cursor/sequence, HMAC and exact signed
proof set on a stopped native private backup and restored copy.
Older v10 snapshots without signed sources remain compatible.
If the original private Fernet key is absent but signed records
survive, the Core refuses to create a replacement key.

The operator receives only redacted result counts, source digest
and revision. No signer public key, provider ID, feed ID, cursor
string, event ID, recipient address or message content appears in
MCP output or host receipts.

## Release blockers remain explicit

```text
signed_export_does_not_verify_live_provider_api = true
external_provider_optouts_reconciled = false
authoritative_optout_ingestion_complete = false
suppression_policy_verified = false
approved_to_send = false
smtp_send_possible = false
mail_send_enabled = false
live_cutover_authorized = false
```

A provider exporter signing an incomplete API response remains
incomplete. No old scheduled SMTP job is replayed, no old v9
volumes/Portainer configuration/keys/credentials are altered.
There is no installer, release tag, or SMTP capability activation.
Original #272 unverified owner file import remains available
independently, and older unsignable historical evidence is never
dropped.

Tests use original real v9 encrypted mail account and full pinned
v9 DATA+CODE snapshot/rollback; fake no-network signed exporter;
an actual Ed25519 signature, To/Cc/Bcc deny proof, old review
invalidated, repeated contiguous batches and replay/fork/gap/key
denial, attempts to exceed 2,000 local evidence proofs,
new private stopped backup/restore and offline independent
missing-signed-source rejection. Require both exact-head GitHub
Actions original source migration and native OCI no-network
UID10001 MCP SDK success before considering merge.
