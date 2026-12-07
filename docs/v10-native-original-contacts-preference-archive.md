# Native OSS v10: original global ContactBook saved/ignored preservation

**DRAFT only. No live v9 upgrade, no SMTP, no plugin access, no remote access.**
Stacked on original-v9 suppression import PR #266. The original source is
`POSTMASTER_CONTACTS_DB` (normally `/data/contacts-v984.db`), whose
original v9 schema is `contacts_v984`.

## Important semantics: ignored is not opt-out

The real v9 ContactBook and MCP runtime declare the store **instance-global**.
Its `owner_id` and `project_id` fields are organizational labels,
**not read-access controls**. A `saved` contact is NOT opt-in; an `ignored`
INBOX sender candidate is a UI/discovery preference, NOT a recorded
unsubscribe or do-not-contact decision. It would be a migration bug to
invent a consent grant or opt-out solely from either state.

The new native Core therefore creates a **separate encrypted historical
contact preference archive** (not `v10_core_local_optouts`). It never
automatically inserts ignored contacts into the recipient exclusion ledger
and never authorizes or attempts mail sending. Future contact-management
and opt-out classification requires an independent explicit reviewed action.

## Original-state preservation, scope and security

The original v9 `ContactBook` data, code and environment are first saved
through the existing complete SHA-pinned v9-to-v10 staging/rollback gate.
The separate native Reader uses fixed, allowlisted configured `/data/`
paths, original UID/symlink checks and immutable, query-only SQLite.
It does NOT import the legacy v9 ContactBook class when reading the stage.

The importer strictly inventories all existing `contacts_v984` records:
email, name, note, original source account, original owner/project labels,
status and original created/updated timestamps. It rejects missing original
schema, invalid values, duplicate addresses or an unexpected/incomplete
source, rather than silently pretending the original history was empty.
Very large original ContactBooks (more than 2,000 source records) remain
a separately blocked import until verified pagination is implemented.

Only an explicit original local instance-mail operator process may audit
or archive this entire instance-global data. No MCP guest, project member,
WIT plugin or network client can call an archive/write operation. The
original user/project of the launch remains immutable and is HMAC-bound
to the archived encrypted state, but original contact labels are NOT
promoted to ACL grants.

Each complete verified source file SHA-256 gets an immutable snapshot in
the separate private nonroot Core SQLite. Original names, email addresses,
notes and labels are inside Fernet ciphertext, never exposed in ordinary
CLI receipts or SQLite plaintext columns. An HMAC with a distinct domain
binds original Core owner/project, source SHA, snapshot revision and all
ciphertext plaintext bytes. Repeating an identical source snapshot is
idempotent; another source version becomes a NEW record, not a destructive
replacement of the earlier archived history.

The existing private Core key loader refuses new key generation if
historical encrypted snapshots survive (even with zero drafts or opt-outs).
The independent offline v10 Core backup/recovery tool decrypts and
authenticates every original ContactBook record and its scope/counters,
without altering the v10 manifest version or earlier sealed records.

## Host CLI only

Use exactly the existing verified original v9 upgrade arguments for the
native nonroot Core: `--upgrade`, staged data path, old and new private
environment, source backup, complete SHA-256 pin, rollback rehearsal,
private v10 Broker, original UID, original principal and project.

**Counts-only audit:**

```text
--operator-mail-metadata
--host-audit-legacy-contacts
```

**Immutable encrypted archive:**

```text
--operator-mail-metadata
--host-archive-legacy-contacts
--operator-confirmed
--expected-contact-generation 0
```

The two modes are mutually exclusive with `--stdio`, real IMAP header
lookup, host opt-out importing and recipient policy importing. They
return original global Saved/Ignored counts, staged source SHA,
generation and explicitly FALSE send/completeness flags. They NEVER
return contact addresses or original notes.

Test proof constructs a real v9 `ContactBook` with Saved, Ignored and
formerly-saved/now-Ignored records across organizational project labels,
takes a separately verified entire v9 backup, replays v9 rollback,
audits and archives with real host subprocesses, verifies original source
SHA unchanged and ciphertext secrecy, tests old snapshot recovery
including original private key, and intentionally corrupts source/cipher
to require fail-closed admission.

`authoritative_optout_ingestion_complete=false`,
`suppression_policy_verified=false`, `approved_to_send=false`,
`smtp_send_possible=false` and `live_cutover_authorized=false`
remain immutable barriers.

**Remaining release blockers:** very large source pagination, external
provider unsubscribe/complaints and historical old-v9 source coverage,
trusted WIT plugin kernel #136, remote identity and actual tested
fresh-or-existing production installer/updater. This branch is NOT
installation-ready.
