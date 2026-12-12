# v10 original migrated scheduler: zero-mutation owner-consent claim fence

**Scope:** OSS-only development candidate, stacked after PR #378. This is
**not** an installer, a production worker, a live-send authorization, a
migration approval or a change to the running v9 environment.

## Reviewed failure mode

The genuine original `ScheduledEmailService.process_once()` obtains the oldest
due email in `_claim()` and writes `status='sending'` before it calls the
guarded provider. In the first migrated v10 composition, an unapproved or
revoked original owner job would therefore be consumed and marked `failed`
even though the durable SMTP journal remained `held` and no SMTP provider was
called. This prevented a later valid owner approval from dispatching that
originally scheduled job in the private v10 working scheduler. The frozen v9
backup remained untouched, but that is not sufficient for a reliable cutover.

## Changed Core behavior

`OriginalMigratedOwnerConsentGatedScheduledEmailV10` is a narrow first-party
subclass of the **original** v9 service, using the existing untouched original
`process_once`, `_finish`, MIME/recipient policy, idempotency key and mail
client path. Only the due-job acquisition differs:

1. Select the bounded set of due, once-only, automatic, scheduled email rows
   from the **private** migrated scheduler, without changing any record.
2. Reject a modified candidate source job (owner, original scheduling shape,
   full approved payload SHA-256, sender account/composer idempotency key).
   Ignore non-source entries rather than dispatching arbitrary new work.
3. For each original entry require the signed Core owner grant in the existing
   authenticated, host-HMAC-sealed consent table and independent SMTP journal.
   Missing, revoked or already-claimed consent means **no scheduler mutation**.
4. Only after approval, take `BEGIN IMMEDIATE` on the working scheduler
   SQLite DB, reread and compare the selected row to reject mutations/races,
   then atomically claim the original job. The existing guarded provider makes
   the final owner-consent check and `in_doubt` transition under a **separate
   same-WAL** atomic transaction shared with revocation, before any provider.
5. The service refuses `start()` (no polling/background send), `schedule()`
   (no newly fabricated source mail) and `cancel()` (no bypass of signed
   Core owner revocation). Only explicit trusted Core calls to `process_once()`
   can advance an already-approved original scheduled message.

The unavoidable two-SQLite boundary is **not** represented as an atomic
cross-database transaction. A revocation racing between the scheduler claim
and the final mail WAL arm can leave the private scheduler job `failed`,
but cannot authorize a provider call: the durable mail arm is still an
independent mandatory fail-closed check. A crash after scheduler claim and
before the mail handoff can leave `sending` permanently quarantined. No
automatic replay or silent recovery is introduced; that restart path remains
a release blocker.

## Tests / nondeployment constraints

The actual original nine-service fixture + original v9 DATA/CODE and signed
owner browser integration now requires **14 nonroot offline OCI tests**, with
zero skips. Newly required properties:

- unapproved original due mail stays `scheduled` without `last_run_utc` or
  `last_error`, then one explicit RS256 owner approval can dispatch it once;
- revoked mail stays `scheduled` and HMAC SMTP WAL `held`;
- `start/schedule/cancel` are prohibited on this migrated Core-only worker;
- a tampered private working scheduler payload fails **before** claiming,
  with the original v9 backup, rollback and canonical stage untouched.

CI remains `--network=none`, nonroot UID/GID 65532, read-only OCI rootfs,
no operator volumes, host ports or SMTP provider. Fresh install, migration
readiness, host OS process isolation, real provider transport, owner access
ingress, signed release promotion, and full plugin permission grants are
separate release gates. Do not merge the stacked draft chain or modify the
operator's v9 Portainer deployment as a side effect of this test.
