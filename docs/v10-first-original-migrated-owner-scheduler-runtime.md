# Original v10: working signed-owner migrated v9 mail runtime

**OSS PREPRODUCTION DRAFT. No actual user v9 data, external SMTP/IMAP/network,
Portainer, real daemon, release, migration cutover or automatic mail worker.**

## Actual functional integration

The new host-only module at
scripts/v10_original_migrated_mail_owner_runtime.py assembles the actual
first-party v9 SchedulerEngine and ScheduledEmailService over a PRIVATE
independent SQLite clone of the original frozen scheduler. The original
DATA+CODE v3 backup, canonical staged data, and separate v9 rollback stay
unchanged. The copy is produced with SQLite's real backup API from the
immutable original source, using O_EXCL|O_NOFOLLOW, 0600 permissions and
file/directory fsync. No direct writable access to the original source.

Before any cloned runtime exists, the host rechecks the full #377 original
offline upgrade transaction: complete DATA+CODE preservation, independent
v9 restore, private external provider configuration, nine first-party
service semantics and unknown original plugin secret/SQLite sentinels, the
#375 original HMAC no-send mail ledger, and the #376 REAL first-party Core
SMTP FULL-WAL adopted held rows. The exact original job, approved message,
original distinct runtime SMTP idempotency and composer keys, generation
and cross-ledger SMTP/recipient suppression evidence must match.

Only four separately owned, independent host HMAC secrets are accepted:
no-send migration, Core WAL adoption, complete offline admission and
the signed Core owner. The new stage itself is one-use via an atomic
private mkdir and cannot be overwritten, resumed or automatically retried
after failure or crash. A separately HMAC-sealed private source witness
binds the newly copied working scheduler to the original v9 manifest.

The assembly returns genuine first-party original runtime objects:

- An original DurableSMTPHandoffJournalV10 (FULL WAL, no retries).
- AuthenticatedOriginalMailOwnerConsentV10 with actual RS256-signed Access
  identity and SAME-WAL browser approval and revocation.
- SourcePinnedOriginalScheduledMailInventoryV10, with the original owner
  identity derived only from the signed Core session and the pinned source.
- OriginalScheduledV10GuardedMailClientFactory requiring exact prior
  consent and durable IN_DOUBT commit before any transport.
- SchedulerEngine and ScheduledEmailService over a private copy only,
  never auto-started by this module.

The existing CoreV10SignedBrowserASGI serves source-pinned owner review
and exact HMAC-CSRF/Origin-gated approval/revocation. No caller/guest
boolean, callback, foreign tenant, missing consent, changed provider
identity, failed SMTP outcome or later recipient suppression can
authorize an unsolicited replay.

## Real acceptance in original signed offline OCI

12 zero-skip actual original nine-service cases cover complete source
migration and full v9 rollback, verified original private working
scheduler, signed RS256 owner browser and forged JWT rejection,
real signed-owner POST approval followed by the genuine original v9
ScheduledEmailService.process_once invoking FAKE provider once ONLY
after a committed SAME-WAL IN_DOUBT transition, permanent no-replay
on the second attempt, exact browser owner revocation, unapproved
caller refusal, late recipient suppression, competing host threads
one-winner admission, wrong HMAC/generation/source denial, canonical
stage corruption, repeat creation refusal, and constructor failure
quarantine. Nine separate fast CI gates ensure source and schema reuse.

All tests run with Linux UID65532, readonly root, network=none,
no host mounts or published ports and a disposable /tmp. Original
signed/reimported source OCI, v9 stateful Compose upgrade/restore,
SMTP replay, authenticated Core, WIT Rust and 125 original Runner
cases remain mandatory.

## Safety boundary

Nothing here is a deployable production daemon. Worker auto-start,
real provider access, live scheduled mail delivery, public Cloudflare
Access ingress, production secrets, installed plugin permissions,
host-only release signing, rollback anti-replay and operator volume
cutover remain separate mandatory development work.

Receipts retain automatic_mail_delivery_allowed=false,
actual_worker_started=false, full_v10_daemon_operational=false,
production_ready=false and live_cutover_authorized=false.
