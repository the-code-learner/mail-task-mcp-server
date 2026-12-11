# Original v9 SQLite physical source: actual signed owner TLS tamper rejection

**Postmaster OSS v10 preproduction, Core-only.** No v9 operator
machine, no external SMTP/IMAP/network, no Portainer, no public
Ingress, no standalone messaging plugin and no deploy.

The source-frozen guard [draft #406](https://github.com/the-code-learner/mail-task-mcp-server/pull/406) uses only read-only Linux file descriptors; it seals the original v9 DATA filesystem's exact physical SQLite/WAL/inode set using a host HMAC. The parent original signed mail reviewer holds a single kernel `flock`, and verifies that original DATA+CODE, independent v9 rollback and native SMTP HMAC journal still match the original nine-service upgrade. This milestone verifies *actual effectful negative cases* at the last authenticated owner HTTPS boundary, not just unit tests of a file-hash function.

## Four genuine end-to-end negative paths

Every case independently assembles the fully pinned V3 original
nine-service DATA+CODE v9 backup, preserved separate v9 rollback,
source-pinned private scheduler and SMTP FULL WAL, real signed RS256
Core owner and local TLS host inside disposable Linux OCI
UID/GID 65532, read-only root filesystem and `--network=none`.
All alterations are deliberate attacks on the **synthetic source**,
never on real operator data.

1. **Late valid source SQL modification**: after the original owner
   successfully receives an HTTPS 200 page, an independently opened
   SQLite connection changes the original fixture analytics
   `PRAGMA user_version` (SQL database remains structurally valid).
   The next signed HTTPS request must return 503 with **zero body**.
   The owner recovery supervisor cannot continue source reads.
2. **Identical bytes, replaced inode**: a second synthetic file
   containing identical SQLite contents is moved over the original
   analytics DB. Merely checking a SHA-256 of SQL content would
   wrongly accept this; the trusted Core's physical pin must
   reject even though database bytes appear unchanged.
3. **Unexpected original WAL sidecar**: after signed owner
   TLS starts, an original SQLite `-wal` is introduced.
   The source inventory must notice it and deny signed HTTPS
   owner review; no stale hidden WAL state may be silently ignored.
4. **Racing mutation after valid signed WSGI render**: the
   original authenticated owner WSGI genuinely produces a
   successful HTML response. Before the ASGI's required second
   source readback, the synthetic source's physical mtime
   is changed. The Core MUST discard the already-rendered
   response, return HTTPS 503 with an empty body, and deny
   subsequent owner requests.

For each attack, the separately frozen original v9 V3
backup, manifest and independent rollback SQLite copies
must retain byte-identical hashes. None is ever "fixed"
in place. In-doubt SMTP states are not requeued.

The existing positive original nine-service 10-case
migration+SIGKILL and five real TLS/OS lock lifetime tests,
16 raw Linux freeze tests and 17 kernel lock tests remain
part of the required chained GitHub Actions CI.

## Release limit

Detection is not the same as the **installer proving all
v9 writers stopped**, mounting the original DATA filesystem
read-only and preventing unexpected inherited SQLite file
descriptors. The issue #405 investigation remains open
even if all negative tests pass. Kernel-source quiescence,
atomic install/rollback promotion, external provider
exactly-once and full signed distribution remain explicit
release blockers; no local-user migration is authorized.
