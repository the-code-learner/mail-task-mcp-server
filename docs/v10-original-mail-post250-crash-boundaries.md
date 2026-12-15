# Original scheduled mail: missing SIGKILL boundaries, no replay (#381)

The original source-backed scheduler, native Core SMTP WAL and kernel
broker are deliberately distinct lifetime/commit boundaries. A final SMTP
250 does not by itself prove a durable Core acknowledgement or recipient
delivery. There is no cross-database atomic transaction.

Mandatory original nonroot networkless OCI expands the migrated
nine-service owner suite 37 -> 38 (query-only cross-WAL cases 6 -> 7):
kill the original worker before scheduler claim, verify scheduled+held
and the real signed unclaimed consent via independently reopened source
audit and query-only owner review. No automatic reassembly/restart or
new send is authorized. Original v9 DATA and rollback stay unchanged.

The actual separate C seccomp/Landlock broker suite 6 -> 8 uses the
existing original source-pinned owner JWT and real synthetic STARTTLS
socketpair SMTP with exact DATA and final 250. Two CI-only crash points
in the fixed already kernel-attested child, not a production sender
path: before durable broker acceptance (both WALs in_doubt); and after
broker acceptance commit before affirmative IPC (broker accepted, Core
in_doubt). SIGKILL, independent journal re-audit, original worker cannot
retry and old signed owner grant cannot rearm. Existing six cases remain.
The dispatch handler still refuses nonallowlisted/live providers; only
the test child's explicit mode translation admits these crash injections.

Neither condition permits automated retry or claiming mail delivered.
No external SMTP, actual operator data, real provider credentials, new
operation authorization or production release. The wider #381 release
blocker stays open for independent provider outcome and signed NEW
operation policy and actual cutover/reconciliation deployment.

The actual signed HTTPS recovery view now binds each per-job status to the
same independently authenticated full source grant (host-only digest),
validates state totals, and labels previous consent as historical, not send
authority. An incomplete scheduler job with local SMTP accepted state is
still uncertain; the page must not label it confirmed or delivered. The
counts-only observer API remains unchanged. No raw job ID or internal digest
is rendered. Existing real TLS crash tests enforce these distinctions.
