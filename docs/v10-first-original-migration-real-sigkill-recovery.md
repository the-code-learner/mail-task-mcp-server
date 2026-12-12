# v10 — REAL independent Linux SIGKILL migration interruption and two-writer race

OSS DRAFT CI-only, stacked on #365's verified actual OCI source and image transport.
These tests operate ONLY on source-backed synthetic original v9 fixtures and a
disposable nonroot Docker container. The operator's v9 instance, live data,
SMTP, IMAP, Portainer and actual deployment remain unreachable.

## Original migration code paths deliberately interrupted

Eight mandatory tests in `test_v10_actual_migration_crash_no_loss.py`:

1. Child is actually **SIGKILL**ed after creating partially copied original
   data. Parent refuses incomplete staged v10 and reused destination, verifies
   original v9 and backup unchanged, then builds a clean new stage.
2. Child is killed after copying original data and archived code but before
   the final v10 intent marker. A full-looking directory without verified
   intent cannot pass independent stage verification.
3. Child is killed while writing a deliberately truncated fresh-install
   intent marker. The partial fresh target cannot pass and cannot be reused.
4. Child is killed after copying original v9 restore data and before copying
   code; incomplete rollback is refused, while a second clean recovery from
   untouched original backup succeeds.
5. Two actual independent Linux processes start staging the **same new**
   destination simultaneously; exactly one succeeds, the other refuses.
   Parent rechecks actual stage bytes and both original v9 source trees.
6–8. Force deterministic destination-claim races after the advisory path
   preflight but before the atomic directory creation, separately for fresh,
   upgrade and rollback. Every loser returns a controlled denial and preserves
   the existing occupant's bytes; no partial re-use or overwrite.

The original `v10_state_transition.py` now explicitly refuses missing
marker files instead of leaking an unhandled FileNotFoundError during a
partial process crash. No automatic cleanup can accidentally remove
recoverable backups or advance a stage into a live service.

## Required CI execution

The tests run through an explicit new `--ci-migration-os-kill-fence`
entrypoint on the exact source-revision-pinned, SHA-audited,
`docker save` → `docker load` independently reimported original OCI image.
It enforces nonroot UID/GID 65532, readonly rootfs, private `/tmp` tmpfs,
`network=none`, zero mounts, no credentials and explicit CI opt-in.

**No positive permission to deploy follows**. Full live migration remains
blocked on complete signed publisher provenance, production v10 runtime,
real user data compatibility, operator backup reconciliation and separate
rollback/cutover authorization. `production_ready=false` and
`live_cutover_authorized=false`.
