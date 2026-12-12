# Original migrated v9 scheduled mail: exclusive OS-only safe recovery admission

**Postmaster OSS v10 preproduction draft.** No production scheduler,
no SMTP provider, no automatic retries, no live v9/Portainer, no daemon,
no GUI route and no guest authority.

## Problem and original invariants

The original v9 `ScheduledEmailService` works from a SQLite scheduler
database, while the v10 signed owner consent and SMTP handoff journal
uses a **separate SQLite FULL-WAL** database. This creates a real crash
window across `scheduled → sending` and `held → in_doubt`. Resetting
`sending` to `scheduled` or retrying `in_doubt` would risk
**sending the same email twice**.

The existing `audit_original_migrated_mail_restart` already verifies
the entire original, frozen V3 DATA+CODE, independent v9 rollback,
nine service/crypto/secret invariants, signed one-use migration
receipt, immutable source witness, source-pinned working SQLite
scheduler, and original Core signed owner/SMTP WAL. It classifies
source mail states without starting transport.

However, independently restarted host processes still need a genuine
kernel-enforced **single current recovery reviewer**: two Core host
processes must not believe they have exclusive authority over the
same working original scheduler merely because each has a valid
HMAC snapshot.

## New actual process boundary

`scripts/v10_original_migrated_mail_recovery_os_lease.py` introduces
`acquire_original_core_mail_recovery_readonly_lease_v10`.
The original Core host, never a guest, supplies two **already existing
host paths**:

- Original v9 migration workspace: source DATA+CODE,
  rollback, candidate-v10 and pending original mail state.
- A completely independent, pre-created, owner-0700 lock directory
  **outside** the original migration workspace and rollback source.

After explicit dev-only and nonroot Linux admission, this gate opens
only the independent `original-core-recovery-v1.lock` with
`O_CREAT | O_NOFOLLOW | O_CLOEXEC`, owner 0600, one hardlink, empty
file contents and exact inode matching, then acquires **real**
`fcntl.flock(LOCK_EX | LOCK_NB)`. It fsyncs both the lock inode and
directory to make a surviving stable lock path. Neither a timeout nor
a stale PID file can steal another process's lock. A busy lock fails
immediately.

The file is **never deleted or renamed** when a process exits. That
prevents two live processes from locking different inodes after an
unlink/recreate race. Every use verifies current process PID, private
directory, inode identity and file permissions. A fork child that
inherits the fd may only close it: it cannot explicitly unlock the
parent's shared open-file-description lock through the API. A real
SIGKILL closes the OS descriptor and releases the kernel lock. The
next process may take it **only to independently re-audit and
quarantine**; it never obtains a provider execution capability.

Within the held lease,
`verify_original_mail_restart_readonly_by_host` invokes the actual
`audit_original_migrated_mail_restart`, checks that all full original
source, owner, privacy and rollback attestations passed, that NONE of
the original SMTP/restart/worker/cutover privileges were enabled,
that the nine exclusive lifecycle counters are internally
consistent, and returns a small immutable redacted diagnostic
`OriginalCoreMailRecoveryReadOnlyV10` without job IDs, recipients,
account secrets, payloads, owner JWTs or sender objects.

**Safety**: a synthetic receipt is never a capability to send.
`in_doubt`, `sending+held`, `sending+accepted` and other
ambiguous transitions remain non-replayable. Even
`scheduled+approved+held` remains review-only after restart.
Recovering with a new SMTP attempt demands a separately signed,
source-verified *new* operation in a future, independently
reviewed implementation, not clearing a stale ledger.

## Linux CI

The independent workflow runs **17 non-skipped** tests against actual
Linux kernel processes, including two competing host processes,
kernel flock contention, SIGKILL of the lock owner and a second OS
process reacquiring the identical original inode, a fork child
unable to unlock the original parent, stale permissions, symlink,
hardlink, replaced inode, wrong lock-root location, disabled dev
gates, unchanged original workspace, and refusal to classify
unattested original source. It also reruns the existing source gates
for the original nine-service migrated owner runtime and its
unmodified 31 real source-backed integration tests.

The full original source-migration and crash-admission test suite
continues to require independently reimported, disposable
nonroot networkless OCI. This new lock test is only one part of that
broader acceptance.

## Remaining release blockers

The lock is **cooperative**: it excludes all Core recovery supervisors
using this lock, not arbitrary pre-existing processes that ignore it.
It cannot make scheduler and owner SMTP WAL commits atomic across
separate SQLite databases. A production supervisor still needs
one-leader lifecycle, parent/child Runner process isolation,
a bounded actual loopback owner page, operator review after restart,
signed delegated owner authority and real ingress audits. Original
system migration/rollback, signed OCI release publisher, dynamic
generic WIT plugin event delivery and independent v9 release feed
also remain blocking.

Nothing in this PR edits v9, main, operator volumes, Portainer,
live SMTP recipients, original source, rollback or any standalone
messaging plugin repository. The Core remains provider-neutral.
