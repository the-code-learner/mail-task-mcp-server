# V10: review-only reopening after an original SMTP crash

**Preproduction draft; no production mail restart or automatic replay.** Postmaster v9 remains untouched. This entrypoint is for an already fully migrated, source-attested original v9 DATA+CODE candidate, not a way to schedule new mail.

Original ScheduledEmailService may have been killed after the private migrated scheduler recorded sending, while the separate durable SMTP WAL recorded held, in_doubt, accepted or operator_review. Automatically recreating the scheduler or starting a background mail thread could duplicate delivered mail.

The new trusted Core entrypoint reopen_original_migrated_mail_owner_review_only instead:

1. Independently re-verifies the immutable original v9 V3 backup, complete code/data rollback, nine-service private keys, signed installation genesis and append-only SMTP WAL events using the existing restart reconciliation audit.
2. Opens the frozen source and existing native SMTP journal without initializing new tables, grants or operations.
3. Rebuilds only the source-pinned original owner inventory and Access RS256/session consent authority, suitable for the already reviewed WebGUI gateway.
4. Exposes a host-only owner review bundle and a redacted diagnostic receipt. It never instantiates SchedulerEngine, ScheduledEmailService, SMTP client, provider, egress broker or worker.

**The review-only WebGUI is not a read-only database view.** The authenticated owner may intentionally commit just the existing irreversible in_doubt-to-operator_review quarantine transition, with host-keyed HMAC evidence and no resend. No other original mail actions or plugin/guest access are authorized.

The source-backed **27-case** isolated nine-service acceptance adds four Linux/process and signed browser integration tests: clean restart without sender; SIGKILL after in_doubt followed by independently reconstructed owner review and no replay; SIGKILL after provider accepted followed by a no-resend owner display; forged Access JWT and incorrect host HMAC are rejected. This evidence uses only disposable private data inside nonroot read-only, networkless OCI with no external provider or user volumes.

The operation is NOT a production installation or migration. Authentic provider outcome evidence, signed live-host ingress and owner identity, supervisor admission, Core-managed external mail egress, plugin isolation and deployable v10 release remain separate blockers. Existing v9 never automatically upgrades. Related #381, #130, #136 and #133.
