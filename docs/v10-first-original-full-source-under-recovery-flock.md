# First complete original v9 DATA+CODE scheduled mail recovery under OS-exclusive Core reviewer

**OSS v10 development-only. No real operator volumes, live SMTP,
production scheduler, Portainer, release or arbitrary plugin callback.**

This milestone joins the previous independent source-backed modules
into one host-only review lifecycle:

1. The original source V3 v9 DATA+CODE backup, the independent rollback,
   nine original services, privacy/secret preflight, HMAC source witness,
   original ScheduledEmailService/SchedulerEngine private working SQLite
   and original Core owner-consent SMTP FULL-WAL all already exist from
   a one-use signed, isolated v10 offline install. They are never recreated.
2. A separate 0700 host-owned lock directory outside the v9 workspace
   holds one persistent 0600 regular original recovery lock file. An
   original nonroot Core process acquires a real kernel
   fcntl.flock(LOCK_EX|LOCK_NB), checks the PID, inode, hardlink and
   source/path invariants and retains that fd for the entire reviewer
   lifetime. Another Core process fails immediately.
3. While holding that lock, the new
   OriginalCoreMailRecoveryOwnerReviewOnlyV10 invokes the *actual* full
   original signed audit_original_migrated_mail_restart. Original
   signed owner consent, unapproved and revoked jobs and every
   possible source scheduler/SMTP pair are classified read-only, with
   no SEND/RETRY authority.
4. Only then does Core call the existing
   reopen_original_migrated_mail_owner_review_only, which itself
   independently verifies the same frozen original v9 source/rollback
   and signed SMTP WAL, and constructs the **original authenticated
   signed-owner WSGI review object only**. The first and second
   classifications and each security gate must match; a signer, source
   or journal race denies admission.
5. The supervisor may construct ONLY the original
   OriginalV10OwnerReviewOnlyASGI and
   OriginalV10OwnerReviewOnlyLoopbackHTTPSHost, not a scheduler, mail
   sender, external provider or worker. Before AND after each
   externally mounted signed JWT owner request, the existing owner
   TLS host can invoke supervisor.host_may_serve_review_only_now,
   which **re-audits the real original source and WAL under the
   still-owned OS lease**. It supports quarantining an uncertain
   source job through a signed original owner review POST but never
   sends it again. The operator Core must stop TLS before releasing
   the lease; release renders revalidation fail-closed.
6. If the owner process is killed by the kernel, the kernel releases
   its lock. Another original Core host process may take the same
   persistent inode and re-read the entire original source. It may
   serve only owner review, not reset, requeue or retransmit a
   scheduled+held, sending+held, in_doubt or accepted job.

### Actual nine-service acceptance

The new **10 full-original-source** tests each create the
unmodified genuine 9-service v9 SQL/crypto/secret fixture and
signed upgrade rollback, assemble the actual first-party
ScheduledEmailService, Core RS256 owner session and HMAC SMTP WAL
over a separate disposable working scheduler, and then hand it to
the new Linux recovery supervisor. The source fixture uses a
fake SMTP client ONLY in the deliberate pre-crash phase.
The recovery supervisor itself has no mail client or worker.

Cases include pristine pending/unapproved source, approved-but-not-
claimed source, real SIGKILL after the original SQLite scheduler
'sending' commit (SMTP WAL still held), real SIGKILL after durable
SMTP in_doubt commit, real SIGKILL after original SMTP accepted
before the scheduler finishes, legitimate original signed owner
quarantine of uncertain delivery, two independent Core processes
contending for one recovery lock, release invalidating TLS owner
revalidation, original source witness tamper, and constructing an
inert original TLS review host without opening a socket. The
original v9 source and independent rollback are hashed before and
after each test and must be unchanged. No external SMTP is ever
contacted.

The dedicated workflow also reruns the original 17 no-skip
actual Linux flock/fork/SIGKILL cases and previous original 31-case
nine-service source contracts. All tests are nonroot Linux and
do not modify user data. Core/source-only repositories are used;
provider-specific integrations remain independently versioned plugins.

### Precisely what remains

This is **review-only admission**, not an automatic supervisor
or a production restoration/migration decision. The lock is
cooperative and cannot manufacture cross-database atomicity
between scheduler SQLite and owner SMTP FULL-WAL. External
provider effect exactly-once and signed new-operation recovery
are separate, as are the final operator-grade TLS/proxy network
isolation, typed delegated project owners, v9 release feed,
signed v10 publisher/installer, full nine-service v9 data
rollback hardening and generic effectful WIT plugin dispatcher.

The existing v9 runtime and Portainer are completely untouched.
Review and tests remain on stacked draft PRs. Issue #381 remains
an explicit release blocker until all production acceptance
criteria are satisfied.
