# v10 OSS — source-bound v9 rollback SMTP quarantine (NEVER auto-resend)

This is the NEXT separate safety milestone after the green #342 durable original SMTP pretransport WAL, green #341 independent v9 ScheduledEmail × ReliabilityStore source/stage cross-ledger and green #340 original Core verified HTTPS process crash/restart. It is an authentic first-party v10 *read-only rollback audit*, not a released production rollback daemon. No actual user v9 state, SMTP, IMAP, Portainer, external secret, network or host bind is accessed.

## The rollback hazard

Original v9 \`ScheduledEmailService\` may retain a job in state \`scheduled\` in the protected pre-upgrade backup. A new v10 operation for that original job can already be \`in_doubt\` (SMTP may have accepted DATA but process crashed), \`accepted\` (SMTP server did confirm acceptance), or permanently held in \`operator_review\`. Simply restoring the old v9 database and automatically starting its scheduler can **send a second message**. This risk is distinct from preserving all original v9 bytes.

A second hazard is a **new v10-created mail operation that never existed in v9**. It may have a durable v10 journal entry; a rollback that knows only the old v9 scheduler must not silently erase the newer operation's history.

## Implementation: actual Core rollback safety building block

\`src/postmaster/core_v10_smtp_rollback_mail_fence.py\` adds \`audit_v10_legacy_mail_rollback_quarantine()\`. Inputs:

- An independently authenticated **original full V3 v9 backup manifest SHA**, bound to the exact original v9 scheduler source physical SHA.
- The **independently verified original #341 ScheduledEmail × ReliabilityStore cross-ledger evidence digest**.
- A separately opened, fully checked **#342 durable v10 SMTP handoff SQLite journal**.

This audit does **not** by itself verify the entire original v9 backup. The complete V3 backup and all original stores must be audited by the independent strict preflight first. The audit opens only a frozen original scheduler snapshot using SQLite \`mode=ro&immutable=1\`, checks \`PRAGMA integrity_check\`, foreign keys, no WAL/journal sidecars, source file SHA before/after, maximum SQLite size and 150k bounded original rows. It reopens the durable journal, validates every original source manifest, the full retained WAL audit chain and all recorded SMTP state transitions. No v9 writer constructor or mail worker is instantiated.

For every original \`scheduled_email_send\` job, it joins the source job identity against the opaque salted-hash journal through the new \`DurableSMTPHandoffJournalV10.lookup_original()\` **without preparing or claiming a new job**. It separately counts:

- Pending original v9 jobs without any durable v10 journal (cannot imply safe auto-send).
- Original v9 jobs in \`sending\` (already ambiguous).
- Exact matches in durable v10 \`held\`, \`in_doubt\`, \`accepted\` and \`operator_review\`.
- **New v10-only journal operations absent from the source v9 scheduler** (cannot be lost during rollback).
- Invalid source pins, original SMTP cross-ledger digests, unknown original schema or physically altered original scheduler, all denied.

The receipt contains ONLY integer counts and hashed journal chain identity — **no email addresses, recipients, subjects, message bodies, SMTP tokens or job IDs**. The report ALWAYS sets:

- \`v9_autonomous_scheduler_restart_authorized=false\`
- \`v10_automatic_smtp_retry_authorized=false\`
- \`restore_of_original_v9_code_and_files_authorized=false\` (this audit is not a full restore preflight)
- \`production_ready=false\`, \`live_cutover_authorized=false\`

Even an original job with state \`held\` cannot be automatically re-queued by this audit. **The future deployment/rollback supervisor MUST ENFORCE this no-send decision before starting v9's autonomous mail worker.** A passing report does not itself stop an existing running v9 worker or authorize web UI/service restoration.

The unified original \`scripts/v10_install_preflight.py\` also now explicitly reports \`v9_autonomous_scheduler_restart_authorized=false\` and \`requires_source_bound_durable_mail_rollback_quarantine=true\`, in addition to the earlier requirements for journal continuity and operator reconciliation. Old v9 data and deployment stay untouched.

## Real integration and isolated CI

Ten original nine-service fixture tests use the **real original** \`ScheduledEmailService\`, \`SchedulerEngine\`, \`ReliabilityStore\`, externally manifest-pinned full v9 backup, new durable SQLite and rollback audit. They verify pending \`held\` source, true WAL \`in_doubt\`, simulated final remote accepted receipt, irreversible manual review, original job without journal, new v10 job absent from the old v9 snapshot, source-manifest mismatch, SMTP evidence mismatch, original scheduler physical mutation, and unchanged snapshots after repeated scans. No SMTP/IMAP API is ever invoked.

Six static admission tests enforce that new v9 rollback audit code does not execute/send and does not accidentally bypass source pinning. They join the prior **167** source gates for **173** static checks total.

The offline candidate OCI tests now run **38 dynamically executed zero-skip** journal + nine-service integration cases and all the previous original signed Rust/Wasmtime/MCP/TLS/rollback regressions. The existing five-container durable SMTP lifecycle is strengthened: **third** OCI immediately after actual SIGKILL, **fourth** during test-only operator review and **fifth** on a fresh process restart must independently invoke the real rollback audit on the **original frozen v9 source backup and persisted journal**, and independently check that the original scheduled v9 email cannot be automatically sent. The trusted GitHub host verifies this exact zero-authorization result in the three JSON phase receipts. All five containers use the same isolated disposable new Docker named volume, only nonroot UID65532, no host v9 bind, network none, read-only image, cap-drop ALL and no external mail credentials.

## Remaining non-negotiable steps

Before real cutover, a separately signed production supervisor must stop all v9 writers and scheduled SMTP, construct and independently sign a complete backup of all v9 + plugin state, provision the persistent journal and owner authority, start the actual v10 sender only behind a securely signed/authorized Core+Runner and provider-policy fence, and reconcile in-doubt remote SMTP on forward upgrade **and on rollback**. Real Portainer/Cloudflare secrets, policy, volumes, compatible v9/unknown plugin adapters, SMTP/IMAP service behavior, local disaster recovery and authenticated operator approval are not established by this test.

This audit enforces **no automatic legacy SMTP restart by its return contract**; it is not itself a runtime process blocker. Its output cannot grant a production deployment, even when all tests pass. Never merge to main, publish a production image or test against the user's active v9.
