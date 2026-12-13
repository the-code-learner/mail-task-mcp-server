# v10 original scheduled SMTP: read-only cross-WAL startup triage

**PREPRODUCTION / DRAFT ONLY. Not a real sender, not a cutover control.**

## The operational problem

The real v9 ScheduledEmailService stores job status in the original
SchedulerEngine SQLite database. The v10 Core stores transport handoff
records in a SECOND, independently FULL-WAL durable SQLite journal.
No SQLite transaction spanning these two separate DBs is available.

A crash can leave:
- `scheduled + held`: operator-held; do not auto-dispatch, require separately verified fresh owner consent and an approved new operation.
- `sending + held`: scheduler claim persisted but second database has not recorded `in_doubt`. Treat as **ambiguous manual quarantine**. Do not retry.
- `sending + in_doubt`, `failed + in_doubt` or any other `in_doubt` combination: **ambiguous manual quarantine**. The host cannot know whether SMTP DATA reached the remote service.
- `completed + accepted`: only reports a locally durable provider-acceptance receipt; **read-only, no resend**. Does not assert ultimate delivery to recipient inbox.
- `operator_review`: retained as **manual quarantine**. Re-enable, restart, permission changes and any legacy v9 rollback do not automatically rearm the original operation.
- Any invalid HMAC/source binding, changed immutable payload/owner, unrecognized state or missing job must block the review rather than silently fabricate a successful send.

## New real source-backed host-only review

`scripts/v10_original_smtp_cross_wal_startup_review.py` introduces
`review_original_scheduled_mail_cross_wal_by_host`, deliberately
NO CLI, background task, MCP tool, WIT plugin or network access.

For each selected original job, the host rederives the exact immutable
`OriginalScheduledSMTPSourceGrantV10` from the byte-SHA-pinned original
nine-service V3 scheduler backup, checks it against the current private
`SchedulerEngine` job owner and canonical original payload, and verifies
the entire original durable SMTP HMAC journal and the **exact** original
composer idempotency hash, signed manifest SHA, replay evidence, native
payload SHA and generation. This check is applied also to `in_doubt`
and `accepted` records (not only `held`).

The review is bounded (150k jobs), only allows the rootless disposable
`uid=65532`, explicit networkless development flags, private one-link
original-mode-preserving, source-pinned SQLite under an owner-only
0700 V3 backup directory, and exact 0600 NEW working DB, and requires the original
host's separately enforced source quiescence. It rechecks original
physical SHA and the journal transition chain, validates native SQLite
query-only readback, and returns **only aggregate counts and an
independently HMACed private review digest**. No job ID, subject, body,
sender, account ID, recipient or authentication secret in the report.

All operations are read-only; the existing journal code's read
connections may open private SQLite sidecars under the isolated root.
No original sender, provider client or scheduler worker is started.

## Real nonroot CI cases

Six new cases are added directly to the **actual original nine-service
ScheduledEmailService + native SchedulerEngine + FULL-WAL** test fixture:

1. Original source-pinned `scheduled + held` yields held, no send.
2. SIGKILL-equivalent persisted `sending + held` yields quarantine.
3. Independently reopened journal `sending + in_doubt` yields quarantine
   and refuses another attempt on the same original operation.
4. Real original worker with a fake, fully local provider acceptance yields
   a durable `completed + accepted` receipt and NO second invocation.
5. Modified private original working payload versus pinned v9 source
   refuses review.
6. Replaced original source sender identity in a trust-grant refuses review.

The nonroot, `--network=none` original OCI scheduled SMTP runtime gate
must now run **30 zero-skip cases** (previously 24), in addition to
all existing release candidate, original migration, rollback and Core +
Rust tests. No user original v9 DATA or credentials are loaded.

## Release blockers not yet closed

This is **triage only**, not a complete cross-database recovery controller.
Cross-DB atomicity is impossible without a different unified transaction
design or an explicit source-aware preclaim protocol. Exact original
host-wide all-v9-writers shutdown/no-restart fence (issue #405) and
privileged host rollback prevention are not solved. Real provider 250
acceptance/SMTP DSN correction and fresh owner-verified consent for a
NEW operation remain unintegrated; no in-doubt original operation is
ever retried. No user data, main/v9 Portainer, release feed or SMTP/IMAP
provider is accessed.

Issue #381 remains OPEN. Both `production_ready` and
`live_cutover_authorized` are false.
