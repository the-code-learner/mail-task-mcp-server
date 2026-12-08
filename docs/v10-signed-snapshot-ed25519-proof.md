# v10 signed ZIP disaster recovery: independent original Ed25519 provenance

**This is development-only offline private Core backup. It cannot grant,
install, authorize or execute plugins, contact a mail server or deploy
Portainer. The v9 original runtime/data/YAML remain untouched.**

## The gap in SHA-only private SQLite backup admission

A local archive's `package_sha256` and SQLite audit fields can be
rewritten consistently with its corrupted `package_bytes`. Even if
the saved physical SQLite database passes `PRAGMA integrity_check`,
this is not evidence that a package came from an approved publisher.

The native Core's original trusted host-only staging now requires its
persistent **public** publisher root store at
`<private-core-root>/publisher-trust.sqlite`, protected together with
`authority.sqlite` by the exact SAME copy-first, SHA-pinned native Core
backup. It refuses to save signed archives whose publisher trust database
lives outside that snapshot. Host-only inspection without staging may
still use a separately trusted public root.

The existing `DurablePublisherTrustStore` now records an independent
`v10_publisher_historical_keys` table on explicit host trust of each
public key and backfills an old current v10 development trust root only
when its exact original trust audit is intact. These are **public
keys only**: original private signing keys never enter Postmaster. The
historical table is provenance evidence, not the set of CURRENT trusted
keys. Revocation deletes the live root and immediately denies all
future staging/reinspection even if that exact public key is
retrusted; the historical old key and approval revision remain
preserved so its signed archive can still be authenticated offline.

## New independent stopped-Core archive verifier

The existing `scripts/v10_native_core_private_recovery.py` now also
opens the archived public root database read-only and uses a separate
pure verifier in `scripts/v10_signed_archive_offline_proof.py`. This
code never imports original v9 mail, the live Python Core, an external
WASM plugin, Rust Runner, a network client or SMTP.

For **every project group** in the stopped owner-private Core backup,
the offline proof requires the original global installation ID,
bounded archive, signed component hash and publisher identity,
original trust revision, the matching original `trust` audit event,
the historically approved Ed25519 **public** key with exact key ID,
and the publisher allowlist containing the original plugin. It
then independently validates:

- exactly four uncompressed, bounded, safe ZIP entries with no extra
  files, duplicates, encrypted members or symlinks;
- canonical JSON signed manifest with exact signed schema, matching
  component digest, original plugin and publisher identity;
- canonical WIT ABI/version/slot declarations and one-to-one
  requested capabilities against the known Core permission operations;
- complete WebAssembly Component Model bytes/digest/size;
- exact 64-byte Ed25519 signature over the original domain-separated
  canonical manifest using the **archived approved public key**;
- matching original Core SQL audit and inactive staged/failed states,
  with the earlier private backup's 64-per-project and 4096-total
  resource limits and a bounded SQL enumeration.

Any source corruption, missing historical key, changed permission
declaration, forged signed ZIP, current/future plugin activation
masquerading as a staged archive, or missing original trust event
prevents an accepted new snapshot. The rejection does **not** delete
or repair the source data. The original Core can be restored to
a different private directory with all original public trust revision
history, archived bytes and SQL audit intact.

A publisher revoked after signing can no longer be trusted for runtime
use, but its original Ed25519 signature remains verifiable for
historical preservation. Old development roots created before
historical public-key archival can be backfilled when still active
and their original trust audit is intact. Already revoked older keys
cannot be reconstructed from their SHA-256 ID alone; they require
operator recovery of the original public key and original approval
proof before a *new provenance-complete* signed snapshot can be
declared. A previous native v10 private snapshot may predate the historical
publisher-key table while still containing the original **currently
approved** public key and its exact original trust event/revision.
For this specific legacy format, the offline verifier reads the same
CURRENT root **read-only**, verifies its exact original audit and full
Ed25519 ZIP/WIT source, and preserves every byte. It does NOT create
the historical schema in the original snapshot. A separate restored
Core can safely backfill that old approved public key when first
opening its own copy. Once the historical table already exists,
**missing rows are never auto-repaired**; this is a tamper/error, not
a license to remove the table to reactivate a revoked publisher.
Previously revoked public keys whose bytes are genuinely no longer
available still cannot be reconstructed from key IDs alone.

Existing earlier snapshots are not automatically deleted,
rewritten or used as runtime permission.

## Acceptance boundaries

The new tests generate ephemeral original publisher Ed25519 keys,
prepare the real nonroot native Core with private publisher trust,
stage a canonical signed Component Model archive and attempt to
forge both its SQLite package SHA and its matching journal SHA.
The private backup must reject even these matching internal hashes
when Ed25519 signature or signed WIT contract is invalid. Tests
also verify original signer revocation and retrust, archival public
key history after revoke, old-development root backfill, current
root loss, copy-first recovery to a NEW directory, and explicit
no-plugin-execution/MCP grants.

**A successful backup origin signature is not authorization.**
It does not prove a live publisher is still trusted, the WIT services
are host-reviewed, an end user consented to resources, that the
per-plugin Linux cgroup/user/network namespaces were independently
attested, or that a Wasmtime guest may ever run. The signed
snapshot remains separately SHA-pinned outside its own directory:
an adversary controlling the entire original private storage can
rewrite multiple cooperating SQLite tables, so an independently
retained external witness is still necessary to detect full-state
rollback or owner-root substitution.

The production single-YAML Portainer cgroup and identity blocker
remains issue #136. No deployment, release, original v9 data
mutation, SMTP, plugin execution or auto-restart results from this
offline verifier.
