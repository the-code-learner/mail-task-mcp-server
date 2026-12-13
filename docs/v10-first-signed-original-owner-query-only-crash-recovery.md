# v10 original signed owner crash recovery — first end-to-end read-only path

**Preproduction only; OSS Core, original v9 source fixtures. Not a production
recovery controller, sender or installer.**

## Why this changes a system boundary

The original v9 `ScheduledEmailService` commits its due-job claim to the
original `SchedulerEngine` working SQLite. The v10 Core stores an
irreversible SMTP attempt in its **distinct** native FULL-WAL database.
On SIGKILL, `sending + held`, `sending + in_doubt`, or
`sending + accepted` can appear. A user must be able to inspect the
authentic state **after a new process starts**, without causing
`SchedulerEngine.__init__` to rewrite an original job, starting a worker,
rearming an old claim or accidentally retrying a message.

Previous #476 had correct source HMAC and cross-WAL classification,
but consumed a live `SchedulerEngine` object; the after-crash
review-only signed HTTPS Core explicitly must **never instantiate** that
original writer. This integration closes that missing *read-only path*.

## Actual v10 Core flow

1. Original source-backed nine-service v9→v10 DATA+CODE, secrets, SMTP
   reliability/suppression, owner ID and rollback receipt are authenticated
   by the existing independent HMAC restart audit; original live v9 and
   the source-pinned snapshot are never opened for writing.
2. On restart, `reopen_original_migrated_mail_owner_review_only`
   constructs **only** original signed JWT owner consent, immutable
   source-v9 inventory and durable journal references. No SchedulerEngine,
   scheduled-mail service, provider factory or background sender exists.
3. `OriginalReadOnlyWorkingSchedulerV10` opens the EXACT previously
   created private original scheduler WAL via `mode=ro`,
   `PRAGMA query_only=ON`, original owner `0600` main DB, with no
   `_init_db`, default-owner seed, claims or writes. It refuses any
   write-mode connection. The host still needs its separate exclusive
   lifecycle/source writer admission; read-only SQLite alone is not a
   process lock.
4. The #476 source-backed cross-WAL HMAC reviewer verifies the original
   signed V3 scheduler backup, canonical job owner and payload, exact
   working scheduler inventory before/after, independent immutable
   composer/idempotency and generation in the original HMAC SMTP WAL
   and all irreversible event transitions.
5. The **existing** signed Core owner `GET /owner/v10/mail` page,
   over original loopback HTTPS and independently validated RS256 Access
   JWT, invokes the recovery check for *that exact owner’s* source-grants.
   Only aggregate numbers are displayed. Never expose a job ID,
   recipient, account, original email plaintext, source path or HMAC
   evidence; do not reveal another owner’s counts. No new MCP tool,
   public endpoint, guest dispatch or scheduler route.
6. The no-replay classification survives another signed owner page
   request after a permitted one-way `in_doubt → operator_review`
   transition. A committed `accepted` observation is not proof of
   inbox delivery. A `sending + accepted` scheduler discrepancy remains
   in **manual quarantine**, never silently marked delivered.
7. Invalid signed owner header, source SHA, original owner mapping,
   journal HMAC, source payload or working-WAL change denies the
   request; the HTTPS host returns 403 for invalid login and
   fails closed as unavailable on unverified data. No email is sent.

## Original acceptance (networkless nonroot CI)

The real original nine-service first-party migrated mail runtime suite
increases **31 → 37**, adding six actual independent source-backed
tests, including healthy held/no replay, forged JWT refusal,
real `os.kill(SIGKILL)` in both `sending+held` and
`sending+in_doubt`, signed HTTPS owner GET/one-way operator review,
`accepted` before local scheduler commit, and working original payload
tampering. The exact original v9 DATA+CODE/rollback physical SHA,
no mail/provider calls, and all existing Core+Rust migration/fresh
security gates are mandatory; skip count must remain zero.

## What this does **not** solve

- No cross-database atomic transaction is claimed. Recovery is
  **observation and quarantine**, never permission to replay or
  auto-migrate a historical v9 email.
- A real SMTP provider’s independent `250` / delivery-status observation,
  owner-approved *NEW* message operation and a definitive externally
  auditable reconciliation are not yet integrated.
- Global v9 writer/restart fencing and its original analytics SQLite
  physical drift investigation (#405), independent production monotonic
  HEAD, signed externally published runnable OCI, Portainer-approved
  controller, untrusted plugin isolation and generic WIT ack are still
  release blockers.
- No `main`, existing v9, Portainer, actual user DATA, provider egress,
  WhatsApp code, operational SMTP or production deployment is touched.
  `production_ready=false`, `live_cutover_authorized=false`.
