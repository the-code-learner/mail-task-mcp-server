# Genuine original nine-service v9 DATA+CODE on immutable RO mounts across two OCIs

**OSS Core v10 draft. No production installer, no operator user volumes,
no Portainer, no external SMTP/IMAP/network, no original mail worker,
no live migration/cutover, no vendor-specific plugin source.**

The source-mount gate from draft #408 previously proved the kernel can
protect two synthetic SQLite databases with a real VFS read-only mount.
This milestone tests something materially closer to a safe v9→v10
upgrade: **the complete original nine-service fixture**, including
eight separate original SQLite databases, original data files, original
code tree, saved/ignored contacts, message cache, original delivery
tracking, recipient suppressions, encrypted account configuration,
release selector and empty folders.

## Two process and kernel mount boundaries

The new GitHub Actions workflow uses two *different* disposable Docker
containers, both UID/GID 65532, with read-only root filesystem,
`--network=none`, cap-drop ALL, no-new-privileges and no privileged
host ports/volumes. The image may download pinned test dependencies
during **build only**; neither container has network access at runtime.

**Container A — build source then exit.** Reuses the existing
first-party `FullyPinnedOriginalNineServiceMailPreflightTests`
v9 fixture and its exact original V3 DATA+CODE test setup. Closes
unreachable SQLite resources, copies only the synthetic original
`data` and `code` trees (including internal symlinks, original
secrets, SQLite and empty folders) to a uniquely named private
disposable GitHub Actions runner root, then the container **exits**.
There is no original writer remaining in the reader process.

**Container B — new Core host, independent source mounts.** Starts
with the first process absent. The host bind-mounts the original
eight-database `data` tree at `/original-v9-data:ro`, and the
separate original `code` tree at `/original-v9-code:ro`. Both
mounts must report the Linux VFS `ST_RDONLY` flag. There are no
writable aliases in the test namespace.

The verifier also parses the actual Linux `/proc/self/mountinfo`, requires
three exact read-only mountpoints for DATA, CODE and private env, and
refuses any visible writable bind alias of the same device/source subtree,
nested writable overlay, duplicate mount target or malformed inventory.
It SHA-256-pins the complete mount namespace inventory before backup,
after application-stage verification, and after the final original SQLite
HMAC audit. Any mount topology drift fails closed, even when original
file bytes have not changed. The 15 synthetic mountinfo regression
scenarios cover valid disjoint mounts, writable aliases, mount remaps and
late unrelated namespace changes.

**Boundary:** this proves properties of the disposable verifier's
mount namespace only. It does not show that the host's v9 processes
have stopped, prevent a privileged host writer from accessing a
different namespace, or authorize read-only migration of live data.
Production admission still requires verified host writer quiescence,
exclusive kernel lifecycle ownership and independent rollback checks.

The second Core host independently:
- HMAC-pins all eight original SQLite database bytes and
  inode/WAL/SHM identities with
  `require_kernel_readonly_mount=True`, and hashes the entire
  original DATA **and** CODE trees, including directory permissions
  and internal symlink identities.
- Proves the kernel refuses writes to original SQLite, creation
  of new original WAL and modification of the original CODE tree.
- Calls the **actual unchanged original** `create_offline_backup`
  to create a fresh V3 DATA+CODE backup from the read-only source
  into a separate private writable tmpfs.
- Calls `verify_backup` for full V3 source+backup parity.
- Calls `stage_verified_upgrade` and `verify_upgrade_stage`
  to restore the complete original CODE into a separate candidate
  and preserve all eight original SQLite stores and release
  preferences. Both explicitly retain
  `activation_allowed=False`.
- Mounts the original synthetic **old and candidate** private
  environment files via a *third independent VFS-read-only mount*,
  outside the DATA and CODE trees; checks 0600 ownership and
  reads only the strict literal environment mapping (no shell/eval).
- Runs the REAL `audit_strict_nine_service_v10_backup` against
  the newly pinned V3 backup and staged candidate. It must attest
  all original four-, five-, eight- and nine-service source
  identities, original encrypted mail/account and tracking keys,
  original recipient suppression and unsubscribe history, and
  the original queued SMTP replay fence across scheduler and
  reliability SQLite. Original active suppressions, sent-attempt
  history and pending replay-safe source job counts are verified
  without sending, retrying or disclosing a recipient.
- Rechecks the original SQLite HMAC and original full DATA/CODE
  tree digests after the entire backup and stage. **Any** original
  data/code/permission change fails the workflow.

Only the temporary test directory created under
`RUNNER_TEMP/postmaster-v10-original-nine-ro-*` is cleaned after
the CI run. The real installed v9 environment is never accessed.

## Acceptance and nonclaims

This is real independently initiated migration process separation,
not just a mocked `os.fork()`. The original v9 DATA and CODE are
genuinely VFS read-only throughout the **backup and staging** phase.
The original nine-service fixture includes real first-party
SQLite and code representations, not provider-specific messaging
plugin content.

The test does **not** yet instantiate a fully installable
production supervisor from these read-only volumes, sign/publish
the OCI candidate, validate a user's external Portainer secret
mounts, perform a local cutover or start scheduled SMTP. The
full source-backed signed owner recovery #381 and original
writer-stop/quiescence #405 remain release blockers. A real
installer must prove **all original v9 writers stopped**, apply
this namespace protection to the actual encrypted DATA+CODE
and validate independent rollback with operator permission
before any machine migration is even offered.
