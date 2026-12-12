# v10 original migrated SMTP restart — physically pinned HMAC witness on Linux

**OSS Core candidate, preproduction-only.** No installed v9/Portainer, real user DATA+CODE, credentials, SMTP/IMAP/network, production mail daemon, real migration or `main` changes.

## #381/#405: independent signatures do not pin original file identity

The original source-backed migrated owner restart audit already verifies complete V3 original v9 DATA+CODE and its separate rollback, original nine services, signed owner consent, private working scheduler, original source/payload/timing, native FULL-WAL SMTP journal and a one-time owner host HMAC witness. Its fail-closed classification distinguishes `scheduled+held` (never auto-send), `sending+held` (ambiguous claim before WAL), `sending+in_doubt` (provider outcome unknown), `sending+accepted` (server accepted but original scheduler incomplete) and reviewed/complete states. Every outcome still prohibits automatic SMTP retry.

The original `_read_original_witness` opened a verified `0600` path using `O_NOFOLLOW` and checked HMAC. However a pre-open `lstat` followed by an independent `open`, `read` and `close` did **not** bind the complete read to the same physical inode and timestamps. A process could replace a valid signed witness with another valid signed historical copy or a same-content distinct inode after the initial metadata check, while the HMAC would still verify. We must not treat a cryptographic signature as an authoritative host-global no-new-writer guarantee.

## Actual corrective code

New stdlib-only `scripts/v10_original_mail_restart_witness_pin.py` is used directly by the existing **genuine** `audit_original_migrated_mail_restart` before it opens working mail SQLite:

- Accepts only an absolute original path below a private `0700` directory owned by the current Linux UID, a precisely `0600` single-link regular file, a 32-byte host-held integrity key and the original signed runtime version and complete required field list.
- Compares `lstat` vs `fstat` **dev/inode/UID/GID/mode/nlink/size/mtime_ns/ctime_ns**, then compares `fstat` after read and the final path `lstat` against the same pinned identity. Exact byte count is required, at most 4096 bytes; `O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK` refuses symlink swap and prevents FIFO from blocking startup.
- Rejects duplicate JSON keys, malformed/truncated JSON, missing/extra witness fields, noncanonical HMAC encodings, wrong host key/version, zero length, public or hardlinked files and unauthorized directory ownership. HMAC verification remains `HMAC-SHA256(version + '\\0' + canonical JSON)`, exactly the historical original owner signature contract, not a new token or privilege.
- Every refusal is redacted and leaves the existing restart audit **fail-closed**. No scheduler state, original source file, owner consent, SMTP WAL, provider account or plugin is mutated. Unlike merely comparing logical SQLite row hashes, the file identity and raw source witness evidence remain mandatory.

## 26 real Linux negative/positive tests, plus full original mail E2E

The isolated GitHub Actions runner builds the exact existing disposable original nine-service image and runs `ci/test_v10_original_mail_restart_witness_inode.py` inside a **networkless, nonroot UID/GID65532, read-only rootfs and read-only checkout OCI**, with only a private `/tmp` tmpfs. The suite covers valid HMAC, zero writes and leaked FDs, wrong key/version, unsupported key/fields, relative/missing paths, symlink/parent-symlink/hardlink, FIFO/directory/public mode, incomplete or oversized files, malformed/duplicate/unexpected JSON fields, stale signatures, same-byte **inode substitution between `lstat` and `open`, after `open` and after `read`**, plus exact generation binding. All **26 tests, zero skips or expected failures** are mandatory, followed by the unchanged nine-service/eight-original-SQLite-store cross-OCI V3 immutable source+rollback migration evidence, pidfd/procfs/Docker create-start/inotify observations and source-wide owner/SQLite scan.

The **real** source-backed 31-case `tests/test_v10_actual_original_migrated_mail_owner_runtime.py` and existing signed Core/Runner offline OCI workflow remain separately mandatory to prove the new witness implementation still handles genuine original RS256 owner approval, scheduler→SMTP WAL SIGKILL windows, no-replay and HTTPS-only review safely.

## Limits

This is an integrity/TOCTOU **detection** improvement, not a host-global no-restart/no-new-writer exclusion, proof of no privileged writer between all observations, complete production operator installer or true multi-tenant SaaS work. On a real migration, Portainer/Docker/native supervisors and all writers must still be authoritatively stopped and fenced; original DATA+CODE+secrets/SMTP rollback must be independently verified and operator-approved. Keep #381/#405/#130 open. No deployment, email send or operator migration authorized by this CI.
