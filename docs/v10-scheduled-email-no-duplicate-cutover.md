# v10 OSS — safe scheduled mail handoff across v9-to-v10 migration

The original v9 autonomous email task has action_type scheduled_email_send.
The worker first updates status to sending, then transmits to SMTP and
finally writes completed/failed. A crash may leave an SMTP handoff with
an uncertain outcome. At-most-once semantics require NEVER retrying any
sending or previously claimed job automatically during v10 activation.

This new read-only audit verifies that every pending scheduled email has
its original account identity, sender, one-time authorization, nonempty
recipient list, timezone-aware deadline and globally unique idempotency
key. A sending state, a scheduled job with email_send_claimed history,
missing history, or duplicate idempotency key blocks migration.

It counts intact pending and past-due jobs without exposing recipients,
message subjects, body or credentials, and never starts a scheduler,
initializes a database, sends an email or resets a job.

Older scheduler schema variants are retained unchanged in the snapshot
and explicitly flagged for a version-specific migration adapter rather
than being treated as an empty new v10 job queue. The audit is integrated
into the existing unified v10 prior-version upgrade preflight.

Even a passing offline audit is NOT approval to enable mail automation.
The later real OCI/Portainer rehearsal must disable all sending, compare
remote accepted SMTP outcomes and require explicit original owner
approval before live activation. No exactly-once delivery claim is made.
Old volumes, YAML and runtime remain unchanged.