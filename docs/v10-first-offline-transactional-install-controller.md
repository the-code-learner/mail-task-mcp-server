# Original v10: one-use OFFLINE transactional first install and v9 upgrade/rollback

**OSS PREPRODUCTION DRAFT; NEVER run against actual operator v9 data.**
Stacked on #372 real Core SIGKILL→Rust PDEATHSIG, #371 unified HTTPS
Core+Runner, #370 parent-pinned Wasmtime, #369 real signed Core HTTPS,
#368 five-stage stateful Compose, and #365–#367 original signed OCI,
kernel crash/recovery and FULL-WAL monotonic CI proof.

## What this actually implements

Existing first-party scripts already perform **correct and lossless original
v9 backup** creation, original DATA and CODE staging, original SQLite content
and file/xattr checks, and separate v9 restoration. But they are individual
commands; after a crash, a controller could wrongly assume partially
populated stage directories or an incomplete rollback clone were usable.

`scripts/v10_offline_transactional_candidate_controller.py` now
**orchestrates those exact source-backed functions**, rather than copying
data through a second potentially lossy transformation.

- Only explicit fresh or externally pinned backup-based upgrade is
  accepted; never silently infer or switch the install origin.
- CI-only nonroot Linux, `POSTMASTER_V10_DEV_ONLY=1` plus separate
  `POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1`; exactly loopback network
  interface; no live `/data`, operator Docker socket, SMTP, IMAP,
  credentials, external public ingress or provider network.
- The workspace must be an existing, owned 0700 **direct child of /tmp**
  with the reviewed `postmaster-v10-offline-ci-` prefix; it may never
  overlap the original source backup or live v9 application root.
  All target directories are disjoint, newly allocated and never reused.
- `begin_offline_transaction` claims an immutable job ID via a SINGLE
  atomic Linux `mkdir(0700)`. Cross-process races have exactly one
  winner; losing callers cannot mutate the winner's stage.
- Writes private, **exclusive-created**, fsynced 0600
  `intent.v1.json`, `claim.v1.json`, `stage.v1.json`,
  `rollback.v1.json`, and finally `verified.v1.json`.
  Each checkpoint has a mode and independently supplied pinned source
  backup SHA-256, with atomic O_EXCL|O_NOFOLLOW, fd and parent directory
  fsync, strict JSON duplicate-key rejection and no symlink trust.
- For upgrades the original source-signed v9 backup is first verified.
  Existing `stage_verified_upgrade` then preserves **all original
  data, original code tree, encrypted secrets, pending mail, SQLite,
  empty directories, modes, symlinks, xattrs and release preferences**,
  exactly as those source verifiers already enforce. The old v9 root is
  never modified. The controller then creates and verifies a
  **separate original v9 DATA+CODE rollback clone**, not just a
  theoretical inverse transform.
- For fresh installation the original `prepare_fresh` source creates
  a strictly empty new stage and **no phantom legacy backup**.
- `verify_offline_transaction` reopens the durable private journal
  and independently reruns **both original stage and rollback verifiers**,
  including the externally pinned backup. A valid JSON marker alone
  never creates a trusted install decision.
- Interrupted or tampered jobs (including real `SIGKILL` after
  source stage but before journal completion) are **quarantined**.
  Neither readback nor another invocation silently resumes, deletes,
  restages, replaces the prior source, or approves production.
  Recovery requires a completely new explicitly authorized disposable
  job with a new independent source backup pin.

## Real acceptance in original signed offline OCI

**15 zero-skip actual original source-backed Linux tests**:

- Original v9 encrypted keys, pending mail SQLite WAL/rows, stored files,
  whole v9 release/code and separate restored v9 clone survive upgrade.
- Truly new fresh installation contains no inherited v9 state.
- Wrong independent v9 manifest digest denied before job creation.
- Existing one-use job never overwritten or retried.
- Altered original v9 rollback file and altered staged v10 data are denied,
  even with all journal checkpoints present.
- Duplicate-key forged JSON, missing checkpoint, world-readable or symlinked
  intent and unknown extra state never create valid admission.
- Wrong/mixed install origin, path nesting, permissions and live SMTP
  environment refuse before mutation.
- **Two real independent Python OS processes** simultaneously race to
  claim the same stage: precisely one wins, the other refuses.
- **Real SIGKILL** in a disposable separate process after source
  `prepare_fresh` but before the stage checkpoint leaves a quarantined
  job, never auto-recovered, with the original v9 fixture unchanged.

Nine additional host-source CI gates enforce source reuse, mount isolation,
exclusive fsynced checkpoints and mandatory actual Docker test wiring.
CI executes all original tests **inside the reimported, signed first-party
OCI image**, UID65532, readonly root, `network=none`, zero mounts,
zero published host ports, and a disposable tmpfs. The existing original
signed OCI/Ed25519, Core+Rust, Compose five-stage v9 upgrade/fresh/restore,
SMTP replay and kernel crash checks remain required.

## Important deployment boundary

This is **a real durable offline staging transaction**, not a working
production installer or permission to replace a live Postmaster v9.
It does NOT yet validate a live remote Cloudflare Access JWKS,
SMTP/IMAP delivery, real operator volumes/Portainer, fully installed
plugin registry and effective owner permissions, complete v10 ingress
and provider egress, or a separately witnessed anti-rollback root
and host-only release credentials. No cutover or rollback is executed on
a real machine. Every acceptance receipt states
`full_v10_daemon_operational=false`,
`production_ready=false`, `live_cutover_authorized=false`.

Keep v9 operational until the entire v10 feature set, installed runtime,
security/supply chain, fresh and upgrade path, full rollback and automated
operator safeguards are genuinely completed and tested in isolation.

### Explicit native ninth database in the existing offline role

The isolated image entrypoint accepts `--native-ninth-staging-only` for
both upgrade stage and verify. It is rejected for source-free fresh
install, forwarded only on explicit request, and the redacted role
receipt distinguishes verified ninth staging from runtime admission.
The ordinary eight-store route does not accept a ninth receipt. The
actual OCI entrypoint test adds a real native table/row, one-use backup,
stage, verification and downgrade refusal with unchanged source. This
switch does not activate the Core, authorize mail or replace Portainer;
packaged active-host/controller handoff remains separate.
