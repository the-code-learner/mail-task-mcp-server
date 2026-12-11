# v10 Core approvals and one-use confirmations — owned SQLite WAL and protected nonce consumption

**OSS Core candidate, preproduction-only stacked draft.** No installed v9/Portainer, real user DATA+CODE, mail credentials, SMTP, release or third-party Core integrations.

## Security-sensitive original v9 data

Two independent durable SQLite stores protect preview→execute authorization:

1. `PendingApprovalStore` stores an opaque nonsecret preview ID, exact binding digest, scope, expiry and consumed state. An implicit preview may execute only when **exactly one** matching unexpired row exists. Even supplying a preview ID never authorizes a different binding; ambiguous requests fail without consuming or executing.
2. `PersistentConfirmationTokens` issues signed, scope- and state-bound tokens backed by a durable local HMAC key and an atomic one-use nonce table. Issuance is database-read-only, and nonce consumption happens before the equality comparison so mismatched attempts cannot replay the token later.

Both previously used ordinary `with sqlite3.Connection` blocks. Standard SQLite connection contexts do not close their handles; a deferred final WAL-owner close can checkpoint into original physical `mcp_pending_approvals_v969.db` or `mcp_confirmation_v967.db` after a v10 DATA source freeze. This is the same proven class of late-checkpoint risk tracked in #405/#414, but not proof that every historical drift has the identical cause.

## Code: preserve original transactional authority

- Both stores now use the shared `OwnedSQLiteConnection` factory, which guarantees FD retirement after normal commit, explicit rollback, all early returns and exceptions.
- Their connection setup **retains `isolation_level=None`**. The protected `BEGIN IMMEDIATE`, row mutation, `conn.commit()`, `conn.rollback()`, TTL and uniqueness rules remain original. There is no new approval bypass, no async callback and no automatic execution.
- Read-only `pending_count` and `consumed_count` audit queries now use actual SQLite URI `mode=ro` and `PRAGMA query_only=ON`, never executing `PRAGMA journal_mode=WAL` to read. A missing original database is never created by an audit; failed PRAGMA initialization closes the partially opened FD.
- `TrackingApprovalStore` already uses explicit `closing()` and is not changed. Its original approval/intent tests are retained as mandatory compatibility evidence.

## Mandatory independent evidence

Fifteen actual Linux SQLite tests prove both owner handles close; schema init does not leave original DB FDs; read-only writes fail; missing original source cannot be created by an audit; exact preview binding consumes only once; modified binding cannot consume; ambiguous implicit previews deny; expired rows deny; two independent store instances racing the same preview permit exactly one consume; signed HMAC token survives restart with the same persisted key; issuing tokens writes no SQLite row; mismatched binding consumes the nonce irreversibly; tampered signature and expired token deny; repeated count audits cannot modify original main DB SHA while distinct real SQLite writers hold committed uncheckpointed WAL pages; and `gc.collect()` after the apparent physical source freeze cannot trigger a late main-file checkpoint.

The same disposable networkless nonroot read-only OCI executes ten historical v9.6.9 preview ambiguity regressions, nine privacy/pending-preview regressions, eleven original v9.6.7 signed confirmation/lifecycle and source-level release-boundary regressions, and six original tracking approval-policy tests (52 mandatory total, zero skips). The single historical *full-runtime import* test in `test_v9_6_7_mcp_lifecycle.py` is intentionally **not included in this minimal networkless SQLite OCI** because it imports `email_search_v984` and depends on `numpy`, which is not installed in the minimal image; its status must not be conflated with approval correctness, and native signed wheel/runtime integration is a separate CI concern. All previous 343 kernel/pidfd/inotify/raw physical-original-source, SQLite/FileStore/mailbox/knowledge/SMTP owner and original independent nine-service/eight-SQLite-store cross-OCI RO V3 DATA+CODE migration checks remain mandatory, along with signed native Rust Wasmtime/ELF/OCI packaging.

## Limits

This is **not** an authoritative host-global stop/no-restart fence, signed operator installer, production-safe full DATA+CODE+secrets rollback, every plugin SQLite store or proof of the exact old TLS+asyncio+fork root cause. Real writers must be conclusively stopped before a physical original source freeze, and an operator must approve any cutover. Keep #405/#130/#381 open, never apply to the user's running v9.
