# V10 Original Mail: Crash-Safe Read-Only Restart Audit

**Status:** OSS-only, draft preproduction, independent original v9 DATA+CODE test candidate. This is **not** a production installer, an automatic restart worker, authorization to deploy, live SMTP egress, or a full recovery service.

## Origin and scope

Draft PR #378 assembles an actual migrated private v9 SchedulerEngine, original ScheduledEmailService, Core RS256 owner approval and the durable same-WAL owner-consent + SMTP handoff journal after a complete source-pinned, nine-service v9 migration. PR #379 blocks consuming unapproved or revoked original mail. PR #380 also protects the original approved UTC send time.

The scheduler and the SMTP handoff are **different SQLite databases**. Even when each transition uses BEGIN IMMEDIATE and the SMTP journal uses FULL WAL, an OS crash can happen between them. There is deliberately **no** false claim of cross-database atomicity.

The trusted host-only audit_original_migrated_mail_restart independently reopens the original immutable V3 backup and rollback, strict nine-service privacy/crypto preflight, one-use signed install receipt, HMAC no-send scheduler adoption and source-attested SMTP journal. It validates the separately sealed owner runtime witness without recreating that runtime or starting SMTP. It reads the **WAL-aware** working scheduler in SQLite mode=ro (not immutable=1, which would silently ignore committed WAL).

For every original scheduled mail job the audit checks:
- original SQL identity and historical rows, source SHA, manifest, owner, approved payload, idempotency key and generation;
- private 0700 runtime directory, 0600 regular SQLite/witness/sidecars, authenticated witness HMAC and no extra database/job IDs;
- exact allowable migrated job state transitions, using the original row as a baseline for all non-execution fields;
- entire source-pinned SMTP HMAC journal and event chain, plus real Core host-keyed signed-owner consent table in read-only verification mode;
- one and only one original journal entry per still-pending source job.

## Restart classification (never an instruction to send)

| Working scheduler | SMTP WAL | Result | Automatic retry |
|---|---|---|---|
| scheduled, no consent | held | scheduled_no_consent | No |
| scheduled, owner consent approved | held | scheduled_approved_unclaimed | No |
| scheduled, consent revoked | held | scheduled_owner_revoked | No |
| sending | held | quarantine_claimed_before_smtp_wal | No |
| failed | held | quarantine_pretransport_failure | No |
| sending/failed | in_doubt | quarantine_smtp_outcome_unknown | No |
| sending/failed | accepted | quarantine_server_accepted_before_local_finish | No |
| sending/failed | operator_review | quarantine_operator_review | No |
| completed | accepted | server_accepted_complete | No |

Other transitions, missing or tampered identities, unknown extra jobs and unrecognized journal states **fail closed**. No user/recipient/job identifier or credential is returned in the bounded host diagnostic receipt.

The result always asserts automatic_restart_or_smtp_replay_allowed=false, worker_or_smtp_transport_started=false and live_cutover_authorized=false. It is not a token an agent, plugin, WebGUI or scheduler can exchange for sending mail.

## Actual Linux process proof in isolated OCI

The source-backed **21-case** original nine-service suite now includes:
- pristine pending/unapproved/approved source and consent readback;
- SIGKILL **after** real SQLite scheduler scheduled-to-sending commit but **before** the Core SMTP WAL;
- SIGKILL **after** signed Core owner held-to-in_doubt durable WAL but **before** provider outcome;
- SIGKILL **after** fake SMTP acceptance and Core accepted journal commit but **before** original SchedulerEngine finish;
- independent readback after OS process death with **no silent replay**, source/rollback unchanged and zero live provider/network access;
- tampered host-only HMAC witness and altered owner key rejected;
- unauthorized additional original-mail row in the working scheduler rejected.

The Linux tests run as UID/GID 65532, with a source-pinned reimported read-only OCI, no container network, no host ports, no user volumes, no production secrets and no actual SMTP. They are mandatory (zero skips).

## Deliberate residual blockers

This work provides independently verifiable **classification and quarantine, not operator remediation**. Production still requires authenticated, host-owned restart admission, safe external-identity-based operator review, independently attested provider egress outcomes, intentional new-operation semantics, multi-process real host crash/restart replay policy and a signed installable v10 release controller. It does NOT turn sending+held back into scheduled; even that state cannot be requeued automatically from a WAL snapshot.

Do not remove the original v9 backup, start its mail worker or merge/publish the stacked draft branch until all source/rollback/plugin permission and release-feed blocking checks have passed. Related issue #381.
