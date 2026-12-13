# v10 source-free first-party encrypted mail+analytics persistence

**PREPRODUCTION / deliberately nondeployable. No installed v9, real SMTP,
IMAP, tracking, credentials, operator DATA, Portainer or release promotion.**

## Completed source-free baseline

The same genuine signed first-install Core+compiled Rust child now carries
**five original first-party native SQLite domains**, not just FileStore,
KnowledgeStore and SchedulerEngine:

- The unchanged v9-derived `MailAccountStore` schema
  (`mail_accounts.db`) and a true independently generated encrypted
  Fernet key (`mail_accounts.key`). It has **zero accounts** on first
  installation and zero imported v7/v9 environment credentials.
- The unchanged `EmailAnalyticsStore` schema
  (`email_analytics.db`) and independently random 256-bit analytics
  fingerprint key (`email_analytics.key`). It has **zero campaigns,
  deliveries and opens** and no public tracker or AMP URL handler.
- Original FileStore, KnowledgeStore (native same-WAL HMAC events),
  SchedulerEngine (native same-WAL HMAC manual reminder events), all
  under the same signed Access JWT/HTTPS/MCP Core and original compiled
  Rust Wasmtime parent-child lifetime.

The trusted Core first validates the **original developer-signed offline
OCI archive and source-free fresh install**, then acquires one exclusive
Linux flock for the entire 0700 private directory and holds umask 0077
throughout all native SQLite, WAL, SHM and blob writes. Existing encrypted
keys are opened only via **O_NOFOLLOW, UID and one-link 0600 exact-inode
physical checks**. Initial files use O_CREAT|O_EXCL; the runtime opens no
v9 database, secret, cache, persistent legacy volume or release feed.

Original native account and analytics constructors run with
`PRAGMA synchronous=FULL`; the original account store's implicit v7
single-account environment migration is explicitly disabled. No public
MCP/ASGI tool exposes these additional stores yet. Account provisioning,
account mutations, campaign creation, delivery correlation and tracking
events **refuse**, rather than silently establishing mail/privacy
authority without a separate signed owner grant.

The independent fresh HMAC clean-generation HEAD now validates the
**exact physical bytes** of all five SQLite DBs, their -wal/-shm
sidecars, both 0600 keys, FileStore metadata and every private blob.
A separately keyed external-on-host append-only HEAD journal still
pins the generation SHA **before any SQLite constructor runs on restart**.
A changed, missing, symlinked, group-readable, hardlinked or unexpected
key/DB refuses the restart. A failed initialization is quarantined,
never removed, reinstalled or reported as a successful clean generation.

## Mandatory acceptance

The real nonroot UID65532 `--network=none --read-only` OCI original
first-install acceptance suite grows **8 → 13 zero-skip cases**. New
tests exercise original first-party native DB/key initialization, 0600
permissions, denied unapproved account/tracker writes, two independently
verified HMAC generations with the **same actual** encrypted keys,
tampered Fernet key refusal before SQLite opens, live Core refusal of valid same-size key substitution, and refusal to absorb
unapproved inherited legacy mail/analytics environment variables.
The same unmodified v9 nine-service upgrade/rollback and original
Core+compiled Rust TLS acceptance remain mandatory.

## Still incomplete

**These empty stores are native persistence, not a fully provisioned
mail system**. Signed owner-confirmed account creation, provider
authentication/SMTP/IMAP network, encrypted credential rotation, the
real analytics/tracking owner/privacy UI, generic plugin-approved mail
access, production keys/KMS and complete heterogeneous v9→v10
domain migration still need an explicit end-to-end implementation and
independent operator validation. Arbitrary plugin ZIPs remain forbidden;
SMTP ambiguity remains quarantined, never replayed.

Fresh and upgraded DATA modes must BOTH remain supported. There is NO
production release, deployed image, public tracking endpoint or v9
machine cutover in this change. `production_ready=false`,
`live_cutover_authorized=false`. The external host HEAD is not a
production-independent monotonic attestor when the host admin also
controls its key and journal.
