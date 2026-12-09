# v10 OSS — original scheduled SMTP × ReliabilityStore cross-ledger replay fence

**Developer-only source-pinned preflight, stacked on #340.** This is a new piece of actual v10 migration logic, not only a test harness. It runs **read-only**, first on the independently manifest-pinned original v9 backup, then on the independently verified staged v10 copy. Never on the live v9 machine. There is NO SMTP, IMAP, worker start, mail delivery, live Portainer, credential loading, deployment or authorization to switch versions.

## The safety gap

The original v9 \`ScheduledEmailService.process_once()\` first claims a scheduled job, then calls \`send_email(idempotency_key="scheduled-" + job_id)\`. The original \`ReliabilityStore\` records SMTP \`delivery_attempts\` in the same SQLite file as \`EmailAnalyticsStore\`. A process that is killed after the SMTP submission but before updating the job can leave its scheduled state inconsistent. Original v9 already guards \`sending\` and \`email_send_claimed\` history, while its reliability audit separately preserves attempts and recipient suppressions; but a cross-database inconsistency may still leave a \`scheduled\` job with a previously attempted SMTP send. Reenqueuing it risks a **duplicate real email**.

## New production-path audit: fail-closed, no mutations

\`scripts/v10_original_smtp_replay_fence.py\` opens only frozen immutable SQLite snapshots and joins the ACTUAL original scheduled-job rows with:

- \`job_history\`, including \`email_send_claimed\`; an already claimed job cannot reenter the pending queue.
- \`delivery_attempts\`, matching the original **runtime SMTP idempotency identity** \`scheduled-<job_id>\`, the original composer deduplication key, and the original operation ID where present. **Any** attempt state — \`submitted\`, \`retrying\`, \`sent\` or unknown — blocks automatically treating that pending job as safe. No exactly-once SMTP delivery is claimed.
- Active \`recipient_suppressions\`. If a recipient in \`to\`, \`cc\` or **hidden bcc** was suppressed **after** scheduling, the pending job is not considered safe for migration without an operator resolution. Recipient matching is case-insensitive.
- One-time explicit scheduling authorization, nonempty original sender/account, authenticated-type recipient lists, timezone-aware due timestamps and unique composer idempotency identity.

The audit never exposes recipient addresses, subjects, bodies, operation IDs, secrets, or file paths. Output consists of counts and a digest over non-sensitive **counts only**; original *complete typed row/byte parity* is separately required by the existing manifest-pinned eight/nine-store audit. SQLite missing schema or uncheckpointed WAL/journal, sidecars, symlinks, invalid types, row/size limits and unknown legacy versions are rejected for a version-specific migration adapter, never assumed to represent an empty new v10 ledger. For historical completed/cancelled/failed jobs, the audit preserves records without treating them as pending or sending.

## Mandatory in both strict migration modes

The existing \`audit_strict_nine_service_v10_backup()\` now calls the new cross-ledger verifier for **both** the pinned v9 source and the staged v10 copy, compares the full typed receipt, and binds its digest into the original nine-service evidence root. Therefore it is also mandatory whenever \`--strict-original-db-secret-inventory\` is requested, because that stronger inventory depends on the strict nine-service audit.

The unified \`preflight_upgrade()\` now reports:

- \`strict_original_smtp_replay_fence_source_pinned\`
- \`original_pending_smtp_replay_safe_jobs\` and \`original_pending_smtp_replay_safe_recipient_bindings\`
- \`requires_strict_smtp_replay_reconciliation_or_legacy_adapter\`

An older/unstrict upgrade remains explicitly **UNVERIFIED** for this replay fence rather than falsely claiming readiness. The preflight does not silently rewrite past SMTP states, auto-resume due mail or send anything.

## Real original source and offline acceptance

- **20** independent pure SQLite cases test safe original pending jobs; \`submitted\`, \`retrying\`, and \`sent\` attempt fencing; missing idempotency but recognizable operation ID; claimed/sending states; active unsubscribe in To, Cc, and Bcc; allowed inactive suppressions and independent campaign history; invalid authorization, schema, deadlines, sidecars, resource budget and no mutation.
- **6** selected source-pinned original nine-service integration cases use the actual \`ScheduledEmailService\`, \`ReliabilityStore\`, original sender/recipient/analytics/real source manifest and staged backup. Tests intentionally add an already \`sent\` scheduled attempt, uncertain \`submitted\` attempt, or late real \`ReliabilityStore.suppress()\` before regenerating a new **externally pinned** backup. The whole original v9 state is valid and source/target parity matches, yet the cross-ledger must refuse the migration.
- **10** static source admission tests ensure strict stage integration and the no-send/no-cutover contract.

The prior offline OCI workflow executes **all 26 dynamic cases** under exact nonroot UID 65532, Debian-trixie Python 3.12.16/66-hash-locked wheels, original Rust Wasmtime selftest, \`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true\`, no host mounts, no outgoing mail. Its exact CI-only flag is \`--ci-original-smtp-replay\`; a single redacted JSON receipt requires all 26 tests and **zero skips**.

The independently green #340 original four-PID verified HTTPS watchdog, genuine TLS→MCP→JWT→owner→signed Wasmtime guest, 125 real signed WIT cases, and five-container v9 synthetic migration and full rollback regression remain intact.

## Limits before the user's real-machine testing

This proves an additional **original scheduled-mail never-replay condition in offline source snapshots**. It does NOT prove what a remote SMTP server accepted after a lost response, nor IMAP state, externally reachable signed ingress, the full long-running Core+Runner deployment, secret mounts, unknown plugin migration adapters or a safe operator-controlled Portainer cutover. Uncertain SMTP operations must remain **fenced for explicit operator reconciliation**; they must never be auto-retried solely because their local SQLite job was \`scheduled\`.

A passing CI test must *never* activate autonomous mail or change v9. \`production_ready=false\`, \`live_cutover_authorized=false\`. Do not merge to main, publish an image or migrate a real installation.
