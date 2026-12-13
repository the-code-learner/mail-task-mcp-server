# v10 true first install: all EIGHT original service SQLite stores

**Preproduction, nondeployed, source-free, UID65532 / networkless original Core.
NO user v9 data, mail credentials, SMTP, IMAP, tracking or provider calls.**

## The complete native persistence topology

The one original signed Core+source-built Rust Runner/Wasmtime has all
EIGHT original first-party SQLite persistence schemas created directly
under ONE kernel-flocked 0700 private directory:

| Native first-party source | New private SQLite DB | Initial state |
|---|---|---|
| `FileStore` | `files.db` and 0700 original blob root | empty file metadata and uploads |
| `KnowledgeStore` | `knowledge.db` | empty memory/scope/revision/FTS, native HMAC events |
| `SchedulerEngine` | `scheduler.db` | empty project/owner/task, manual-only native HMAC events |
| `MailAccountStore` | `mail_accounts.db` and separate original Fernet key | 0 accounts, NO v7/v9 environment credential import |
| `EmailAnalyticsStore` | `email_analytics.db` and separate 256-bit fingerprint key | 0 campaigns, deliveries, open events, AMP or public tracking |
| `MailboxCacheStore` | `mailbox_cache.db` | 0 cached mailboxes, original UID headers/raw bodies, cached remote resources |
| `ContactBook` | `contacts.db` | 0 saved/ignored contacts; no legacy owner/contact material |
| `TrackingApprovalStore` | `tracking_approvals.db` | 0 one-use tracking-disabled consent tickets; never create or consume |

Original v9 `ReliabilityStore` is the NINTH service group, but shares
the analytics/tracking SQLite file; it does not become a ninth independent
database. No SMTP reliability/suppression legacy rows are imported in a
genuinely empty new installation.

### No accidental provider or data authority

The original 3 additional store constructors initialize their **actual
original schema** with SQLite WAL and `PRAGMA synchronous=FULL`, under
the Core's existing private 0077 mask and exclusive Linux kernel flock.
They are rechecked with original SQLite `mode=ro,query_only=ON` readers,
and independently audited by the already source-free Core's service
lifetime. No original IMAP `MailboxCacheSynchronizer` or scheduled mail
worker is instantiated. Mutations of mailbox/cache state, saving
contacts, issuing/consuming tracking approval tokens, email campaign
creation, account credential import and any network send are explicitly
forbidden pending a separately approved signed owner onboarding flow.

This feature does **not** make an account provisioned, start IMAP, expose
public email tracking or mail access, infer cross-user privacy grants,
or authorize an old v9 SMTP attempt to be replayed.

### Full physical HMAC generation boundary

All eight native DBs, their `-wal` / `-shm` sidecars, both 0600
encryption/fingerprint keys and all 0600 FileStore blobs are now
permitted, *required* and included in the independent
`FreshCleanHostHead` tree before the signed Core begins a new
generation. Exact original Ed25519 developer archive + fresh offline
install receipt is still verified BEFORE any private database creation.
On restart, the host reads an external-on-host append-only HMAC journal
to obtain the independently pinned prior SHA before opening SQLite.
Wrong head, missing extra store, modified tracking approval DB bytes,
symlinked files, dirty WAL, unsealed crash or unknown files refuse
automatic recovery. No fallback to a phantom v9 source.

### Actual nonroot acceptance

Four additional real original source-free, signed Core+Rust test cases
raise the first-install OCI acceptance from 13 to **17 zero-skips**:

- Original first-party eight-store schema and private 0600 DB metadata,
  query-only DB quick checks, zero mailbox/contacts/approval data;
- All cache, body, contacts and one-use consent effectful calls refuse,
  while original source v9 DATA and CODE remain untouched;
- After clean first-gen HEAD, altered actual `tracking_approvals.db`
  binary fails BEFORE a second-generation SQLite constructor;
- Injected legacy mailbox cache or pending-approval DB environment
  path refuses signed fresh install before Core root creation.

The same complete **original v9 nine-service upgrade/rollback**,
source-pinned DATA+CODE, original Rust/Wasmtime Runner and signed
owner JWT/TLS, actual two-generation fresh keys, native
Knowledge/Scheduler same-WAL events, and original SMTP no-replay
remain mandatory and unchanged.

## Remain open for release

First-party **DATA persistence parity ≠ operational feature parity**.
Original mail-account owner onboarding (separate encrypted credential
access grants and KMS), production provider adapters, live mailbox sync,
authorized contacts, privacy/tracking approvals, broad plugin WIT effect
isolation, all-authorities signed operator installer, true independent
monotonic generation attestations and global v9 writer-stop/restart
fence are still not completed as one production deployment.

No user machine, `main`, Portainer, actual v9 DATA/CODE/secrets,
WhatsApp plugin repo or live email sender is touched.
`production_ready=false`, `live_cutover_authorized=false`.
