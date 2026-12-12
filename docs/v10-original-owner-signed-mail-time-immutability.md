# Original signed v9 scheduled time is immutable on migrated v10 mail

**Status:** independent preproduction regression gate stacked after v10 original
owner-consent claim fence. No production SMTP, no Portainer, no operator data.

A signed Core owner reviews the **original v9 schedule** and content.
A working scheduler row is not authorized to change the send time just because
its payload and recipients still hash to the original manifest.

For each eligible due row, the first-party Core now checks the following three
aware, UTC-normalized timestamps for exact instant equality:

- `payload_json.send_at`, embedded in the immutable original approved
  payload hash and protected by original full DATA/CODE manifest evidence;
- `scheduled_for_utc`, the scheduler's claimed original target instant;
- `next_run_utc`, the scheduler's current due instant.

Missing values, naive datetimes and any changed instants fail **before** the
private scheduler's `BEGIN IMMEDIATE` claim, preserving the original row and
the host-keyed SMTP journal `held` state. This is intentionally stricter than
a generic new-schedule/reschedule API: to move an original planned send, the
trusted owner must explicitly authorize a **new** operation in a future
production-safe flow, never mutate an imported original grant.

The integration fixture exercises due mail by advancing **only the isolated
test clock**, not editing the already verified migrated scheduler. The new
mandatory 15th real nine-service original v9 DATA+CODE test attempts earlier
and later `next_run_utc` rewrites and an altered `scheduled_for_utc`; each
must refuse the send before a claim. Restoring the original timestamps under
test authority permits one and only one owner-consented fake provider send,
with matching accepted SMTP WAL.

This does not solve OS-crash reconciliation between scheduler claim and the
separate durable SMTP WAL, provider egress isolation or a deployable user
migration. Those remain explicit release blockers; do not activate or
automatically start the original v9 scheduled mail worker.
