# Native OSS v10: strictly private host import of external provider DENY evidence

**Development DRAFT only. No live provider authentication, no SMTP, no
mass retry, no production release.** Builds on the full all-original-v9
sender coverage audit in PR #271. It is intentionally an
*operator-attested offline export* path, not a third-party connector,
webhook signature verifier, discovery or reconciliation claim.

## Why this exists

The original v9 `ReliabilityStore` and its v10 sealed historical pages
cover only evidence already present in the original instance-global
database. Real external sender providers may separately hold:

- explicit unsubscribe requests;
- spam/abuse complaints;
- hard bounce decisions.

It is unsafe to call original-v9 source mapping an authoritative opt-out
reconciliation unless these independent providers are also audited.
A host operator may want to preserve the **known** separate negative
evidence immediately, without giving a plugin permission to read
email or invent a "recipient consent" grant.

## Trusted operator input

A local private JSON file must be held OUTSIDE the original v9
installation, original v9 verified DATA+CODE backup/rollback and
the v10 Core-private directory, in an owner-only 0700 directory
with a 0600 regular file, single link, no symbolic-link path. The file
is read with O_NOFOLLOW by the exact original Core nonroot UID,
limited to 256 KiB and 2,000 individually identified events.

Example *synthetic fixture only*:

```json
{
  "format": 1,
  "actor_id": "original-owner",
  "project_id": "original-project",
  "account_id": "migration-mail-account",
  "provider_id": "example-provider",
  "export_id": "test-export-20261207",
  "events": [
    {
      "event_id": "source-event-00001",
      "recipient": "example1@example.test",
      "kind": "unsubscribe",
      "event_at": "2026-12-07T10:00:00Z"
    },
    {
      "event_id": "source-event-00002",
      "recipient": "example2@example.test",
      "kind": "spam_complaint",
      "event_at": "2026-12-07T11:00:00+00:00"
    },
    {
      "event_id": "source-event-00003",
      "recipient": "example3@example.test",
      "kind": "hard_bounce",
      "event_at": "2026-12-07T12:00:00Z"
    }
  ]
}
```

The importer demands exact fixed schema with no duplicate JSON keys,
matched trusted original actor/project, original existing enabled sender
account, normalized recipient, valid event and timezone-aware timestamp.
Only **deny-only** event kinds are accepted. It explicitly rejects
`resubscribe`, `delivered`, `open`, `click`, `consent`, `approved`
and untrusted additional flags. It will refuse 2,001+ events,
evidence format ambiguity, stale versions, account mismatch, untrusted
file owners and symlinks, never silently truncating the source.

No provider access token, API key, personal SMTP password or account
connection setting belongs in this export.

## Host CLI invocation

Use ALL normal original pinned v9→v10 startup arguments (verified old
DATA+CODE backup manifest, separate restored v9 rollback, stage,
original private env, candidate private env, dedicated new Core Broker
database, exact nonroot UID, actor and project). Append:

```text
--operator-mail-metadata
--host-import-provider-optouts
--operator-confirmed
--private-provider-export-file /path/outside/core-and-v9/provider-export.json
--expected-suppression-generation 0
```

The private source document is loaded and completely validated
BEFORE constructing any Core Broker. It is not stored in the
v10 private backup (which itself backs up every file in the
Core-private directory), and never copied to the v9 stage.
The old v9 source DB/code and provider itself are read-only.

After preflight, every event becomes a distinct
`provider_unsubscribe`, `provider_spam_complaint` or
`provider_hard_bounce` proof in the existing append-only v10
per-sender encrypted suppression registry. Evidence refs are SHA-256
commitments to exact original actor/project/sender/provider/export,
export FILE SHA, original event ID, event instant, kind and address.
All entries are stored in ONE `BEGIN IMMEDIATE` transaction after
an exact old-registry-generation CAS. The existing per-sender
2,000-proof bound applies to the **union of all previous manual/v9
historical/provider entries**. No partial import if the total would
overflow. Exact source replay is idempotent and preserves the
existing ciphertext/HMAC unchanged. New independent provider
events increment the generation and make older immutable no-send
review receipts stale; the previously stored independent proofs
are NEVER removed, even for the same recipient.

The resulting host receipt prints only counts, source SHA,
CAS generation and explicit negative authorization flags. No private
event IDs, recipients, provider names, reasons, timestamps or
message/tracking URLs are printed. No new MCP/WIT plugin mutator
is registered. The encrypted private backup verifier recognizes
these three *deny-only* source kinds and independently verifies
every document's original Fernet and actor/project/account/revision
HMAC, including a full native v10→v10 stopped private recovery.

## Limits: NOT an authenticated live provider sync

The operator may have supplied an incomplete or forged export.
No cryptographic signature from Mailchimp, Brevo, SendGrid, SES,
Hostinger or another provider is claimed. This tool cannot
know whether every provider optout/complaint has been exported,
whether a remote source has since changed, or whether the account
is safe to send from. A future trustworthy provider adapter must
verify source API/webhook identity, cursor bounds, pagination,
monotonic recency, idempotency, operator permission and complete
coverage BEFORE any provider-specific reconciliation flag can turn
true.

Even after a successful offline import:

```text
provider_export_is_operator_claim_not_verified_live_sync = true
external_provider_optouts_reconciled = false
authoritative_optout_ingestion_complete = false
suppression_policy_verified = false
recipient_authorization_complete = false
approved_to_send = false
smtp_send_possible = false
live_cutover_authorized = false
```

No historical failed delivery is retried and no scheduled email
quarantine is released. Original v9, Portainer, existing volumes,
email accounts, credentials and stored files remain untouched.

## Real integration acceptance

The nonroot no-network migration fixture builds actual original-v9
`MailAccountStore` state with private Fernet credentials. Native
Core creates a To/Cc/Bcc draft and immutable non-delivery review.
An exact owner-private test export adds three independent source
events in one native CLI subprocess, checking Bcc, all roles and
stale review HMAC; the Core Broker bytes contain no plaintext
provider events. A separate local manual proof survives a
subsequent export and native stopped private snapshot/restore
with its original key. Exact replay, stale CAS, wrong operator,
wrong actor/project, extra unknown fields, bad timezone, duplicate
event IDs, resubscribe/engagement kinds, world-readable file and
symlink are refused with no partial Core database creation.
The full original-v9 backup and rollback remain verified unchanged.
Two complete GitHub Actions suites must pass at the exact PR head:
native Core full original-v9 fresh/upgrade rollback and UID10001
no-network OCI MCP SDK/backup E2E.
