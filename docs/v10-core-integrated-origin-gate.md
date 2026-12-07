# Postmaster v10 Core origin gate — new setup and prior-version migration in ONE tree

The original OSS signed-plugin Core lineage and the full v7/v8/v9
backup/migration line have been integrated under #241. The new first
trusted-Core startup gate (`plugin_core_origin_gate_v10.py`) invokes the
**actual** installed v10 single fresh/upgrade audit in a separate
`python -I` process with a clean environment. A guest plugin cannot
supply an unverified origin report or arbitrary code path, nor bypass
the archived original v9 rollback rehearsal. The result is a frozen
**candidate-only** in-memory evidence object, not a persisted grant.

Development-only stager `scripts/v10_candidate_stager.py` operates only
on a NEW destination. Fresh install creates an empty new state root and
verifies the correct no-legacy-key origin. Upgrade requires a complete
externally SHA-pinned version-3 two-volume v9 snapshot, two explicit
old v9 data/code roots that remain untouched, separate target and
separate rollback-rehearsal destination, original private v9 and new
Portainer env files, real nonroot UID and explicit assertion that ALL
old writers have stopped. It executes the original stage, restore and
full cryptographic+schema+permission+SMTP cutover preflight chain.

All output is redacted: no original database file names, account IDs,
passwords, tracking URLs or sensitive SQL rows. Failures leave any new
partial staging folder for operator diagnosis, but NEVER publish it as
ready and NEVER overwrite an existing destination or live v9 mount.

The Core candidate result always has
`arbitrary_plugin_execution_authorized=false`,
`external_deployment_authorized=false`, and the CLI always emits
`live_cutover_authorized=false`. No currently shipped runtime calls
this gate yet; it is a trusted Core API suitable for the future actual
v10 entrypoint once the real OCI image and Portainer controller exist.

Green migration reports must not be used to skip separate publisher
signature/WIT review, independently granted Android-style permissions,
container-native Runner sandbox evidence or actual send-idempotency
reconciliation. Community ZIP execution remains prohibited until #136
is proven on the real deployment host.

Tests use original real v9 accounts/keys, Files, tracking and scheduler
records with outgoing sockets disabled. Both installation origins are
audited through the exact shared code path, including adversarial cases
for missing rollback, tampered original blob, changed external secret,
staging volume reuse and absent v9 shutdown confirmation.

No v9 production files, live Portainer YAML, installed volumes, release
feeds or proprietary SaaS code are modified.
## Stale original v9 source is NOT a valid upgrade origin

Even a fully verified, pinned version-3 snapshot could already be stale
if the original v9 instance wrote after the backup: new IMAP contacts,
Stored Files, changed pending email statuses or updated preferences would
not be present in the new installation. The v10 offline stager now calls
`assert_v9_source_matches_snapshot` against the real, operator-identified
legacy data+code roots **before staging, after staging/rollback and after
the final preflight**. Each full read-only check compares every original
non-SQLite byte, full WAL-aware SQLite table+row/schema digests, symlink,
file mode, directory and user xattr against the pinned original source
manifest. Any drift denies the candidate, even if its own snapshot is valid.

This is NOT a kernel-enforced freeze. An external controller must stop and
verify ALL v9 writers and hold quiescence through the cutover. A writer
could theoretically change state after the final audit, so these checks
are defense in depth, NOT authorization to deploy. Test cases simulate
post-backup file/job/old-code modification and an original writer racing
after creation of the new volume, requiring fail-closed behavior.
