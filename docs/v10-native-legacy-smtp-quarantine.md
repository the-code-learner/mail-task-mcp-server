# Postmaster OSS v10 original SMTP scheduled-job quarantine

**No duplicate SMTP delivery** during the transition from any installed
v9 scheduler: the old `scheduled_email_send` jobs are NOT imported
into a new dispatch queue, regardless of earlier `explicit_schedule`
approval. The old v9 job table remains present, unchanged and fully
readable inside the SHA-pinned staged snapshot and independent v9 rollback.

Native Core now reads the original v9 SchedulerEngine tables ONLY from
the audited new frozen data copy using immutable read-only SQLite.
It inspects every original `scheduled_email_send` row, the original
once-only authorization and idempotency key and all historical
`email_send_claimed` events, then inserts only identity, exact status,
scope and SHA-256 fingerprints into a distinct Core-owned SQLite table.
**No message body, recipients, account credentials, idempotency key or
tracking token is copied into Core security storage.**

All imported rows have immutable dispatch state
`QUARANTINED_NEVER_EXECUTE`. New Core never registers a sender,
SMTP listener, scheduler background worker, claim or retry routine.
A v9 job already `sending`, ambiguously claimed before becoming
`scheduled` again, missing authorization, duplicate idempotency or
unrecognized schema fails CLOSED, with NO new send.

Import is transactionally idempotent under SQLite BEGIN IMMEDIATE:
restarting with identical snapshot retains the same single
quarantine row; changed original source digest, missing original
record or mismatched import state denies the new Core restart. This
fence cannot silently rewrite a historical original job into a
newly deliverable one. Externally SHA-pinned snapshot + independent
original writer quiescence through the actual cutover still required.

A single additional original v10 MCP tool,
`postmaster_legacy_mail_handoff`, displays only original job IDs,
original status and inert quarantine status in the verified local
owner + project group. No caller-supplied tenant ID, no old SMTP
payload, and all calls return `automatic_replay_allowed=false`.
This tool is NOT a grant to send, confirm or retry; current user
explicit authorization must be reconsidered under a later signed
native v10 send workflow, including suppressed recipients and
uncertain SMTP delivery reconciliation.

CI uses actual real original v9 scheduler fixture and validates
the entire original full backup, rollback and no-network Docker
MCP actor separation, first install empty state, repeated reboot
without duplicates, tampered original/Core ledger rejection and
never-dispatch invariant. The original old v9 data/code mounts
stay read-only and preserve their original ownership.

Still DEVELOPMENT only: #136 kernel isolation, authenticated remote
MCP, real SMTP accepted-send handoff, final Portainer v9 writer
freeze and full live rollback are mandatory before any release.