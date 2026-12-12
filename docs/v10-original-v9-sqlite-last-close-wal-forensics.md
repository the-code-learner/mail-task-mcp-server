# v10 original v9 `analytics.db`: SQLite WAL last-close physical drift evidence

**Preproduction, synthetic SQLite only. No live v9 DATA/CODE, mail credentials, SMTP, Portainer, release or change to `main`.**

## Why this test exists

Issue [#405](https://github.com/the-code-learner/mail-task-mcp-server/issues/405) describes an independent original v9 nine-service OCI test where the *main `analytics.db` raw SHA-256* unexpectedly changed after a TLS+SQLite+asyncio parent was forked. It was correctly refused even though the meaning of its data could have been unchanged. Separate multiwriter / native procfs / inotify CI tests subsequently showed that a synthetic SQLite reader changes `analytics.db-shm`, **not** necessarily the main database.

A distinct minimal mechanism is now exercised: with `journal_mode=WAL` and `wal_autocheckpoint=0`, a synthetic writer commits rows whose pages remain in the `-wal` sidecar. A detached private snapshot confirms that the logical rows are present **while the main `analytics.db` bytes have not yet been checkpointed**. On closing the last original SQLite connection, the real SQLite library performs its normal final WAL checkpoint and may delete `-wal` and `-shm`. As a result the **main DB SHA changes** even though the independently copied, WAL-aware SQL logical digest and row contents remain unchanged.

Six mandatory actual SQLite Linux CI tests check: existence of a genuine uncheckpointed WAL and logical rows in a detached snapshot; raw DB SHA drift on last clean connection close; unchanged detached logical SQL fingerprint despite main-file change; inotify fails closed on that checkpoint during a frozen-source window; a fresh child Python interpreter launched by `subprocess.run(..., close_fds=True)` with no original source access does not mutate the still-open original; and all synthetic rows remain available after the final checkpoint.

The test uses the same bounded original `analytics.db`/WAL/SHM forensic witness from [PR #410](https://github.com/the-code-learner/mail-task-mcp-server/pull/410) and the continuously watched kernel source gate from [PR #413](https://github.com/the-code-learner/mail-task-mcp-server/pull/413). Any logical hash is calculated from a **private copied snapshot**, not by querying a supposed frozen source. Nothing disables, masks, rewrites or removes a source WAL to make an immutable source pass.

## Acceptance and limits

This establishes a **reproducible SQLite/WAL physical-drift mechanism** that can explain why a final connection close or last-owner lifecycle is relevant to host source quiescence. It does **NOT** prove that the earlier TLS/fork case in #405 had exactly this cause: the specific inherited handle checkpoint timing and original concurrent process topology have not yet been independently traced. Do not mark the original issue resolved on the basis of logical equivalence or checkpoint plausibility.

Source freezing must begin only after every original v9 SQLite owner is definitively stopped and any appropriate checkpoint has already happened, with a WAL-aware, read-only snapshot and full physical inventory pinned. A late source connection close **after** the pin must fail even if all SQL rows match. Do not use `immutable=1` on a live, uncheckpointed WAL source. The real production installer remains blocked until exclusive stop/no-restart enforcement, original DATA+CODE preservation, signed operator approval and independent rollback are complete.
