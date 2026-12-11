# v10 original v9 DATA+CODE — Docker ephemeral RW mount lifecycle evidence in continuous source window

**Preproduction synthetic CI-only. No installed v9/Portainer, real user DATA/CODE, personal credentials, SMTP, release or change to `main`.**

## The TOCTOU gap this closes in the isolated CI experiment

Previous kernel-level synthetic source migration proof inspects **all Docker containers** (running and stopped, bind mounts, restart policy) and native Linux `/proc` writable FDs/MAP_SHARED before and after the freeze. It also continuously watches source DATA+CODE with Linux inotify, and checks raw SQLite bytes, inode/mode/mtime and file contents before/after independent read-only OCI B migration.

An attacker container could theoretically:
1. Be created and started **after** the last Docker inventory.
2. Mount synthetic original DATA with `RW=true`, but perform no write, no SQLite open and no inode mutation. Inotify would see no source write.
3. Stop and be removed **before** the next inventory.

Both point-in-time Docker scans would see zero writable original mounts, even though a source-bound container had briefly possessed write authority. This is a different failure from #405 physical source drift and must fail closed even if file hashes remained identical.

## New real Docker lifecycle proof

- The isolated Actions host now runs a **real** ephemeral UID65532, networkless, `--read-only`, `--restart=no` Docker container with a *writable bind mount* of only the disposable original nine-service synthetic DATA. It prints a synthetic test marker and **does not open/write original SQLite or start SMTP**. Host Docker inventory returns zero before its creation and after its explicit removal.
- A Docker daemon event window, bounded by host `time.time_ns()`, fetches only container `create`, `start` and `restart` actions for that interval. Its strict parser first requires exact create→start of the synthetic ephemeral container. It then verifies that the **same recorded events are refused** when the allowed identity is the intended independent read-only OCI B verifier.
- During the *actual* nine-service independent read-only V3 migration, OCI B now has one exact run-scoped container name `postmaster-v10-original-nine-ro-oci-$GITHUB_RUN_ID`. Host code starts its Docker event window immediately before OCI B, then requires exactly one `create` and one `start` event from the expected CID, name and image. No extra create/start, restart event, unrecognized image, second CID, missing event history, malformed timestamp or event record can be admitted. Existing continuous inotify, writer inventory and raw physical source witnesses remain mandatory and fail closed.
- The monitor **never inspects container environment or secrets**; its input is bounded Docker daemon event metadata only. Real source DATA+CODE always remains mounted kernel read-only in the independent OCI B.

Fifteen pure negative/positive tests verify exact create→start admission, trusted run-name format, missing/reordered/duplicate events, untrusted short-lived RW container alias, forged trusted name/wrong image, distinct CIDs with the same name, restarts, invalid event timestamps, tampered actor IDs, missing metadata and overlong event streams. A separate **real live Docker** ephemeral mount proof runs as part of the continuous source watcher, so merely passing mocked records cannot satisfy CI.

## Critical limits

Docker's retrospective daemon event history has a finite buffer and is neither a cryptographic transparency log nor an authoritative no-restart/no-new-writer lock. A privileged host process, different runtime (Podman/Kubernetes), Portainer or Docker daemon restart may bypass or erase this evidence. We **do not claim a production host-global writer fence** on the basis of event observations. If event history is missing/ambiguous, this experiment denies admission, but a real v10 installer must actively stop/disable external restart supervisors and preserve an independently testable signed rollback of complete DATA+CODE+secrets/SQLite sidecars.

The original TLS/asyncio/fork `analytics.db` drift #405 also remains causally open. No real v9 migration, SMTP send or operator cutover is authorized. Keep #405/#130/#381 open, and never apply to installed v9.
