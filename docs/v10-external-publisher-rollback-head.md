# v10 Core publisher trust and signed package external rollback floor

**Development-only stopped-Core host backup tool. No production installation,
Portainer deployment, native plugin execution, SMTP or new MCP/HTTP/WIT tool.**

The previous native Core signing checks prove the original ZIP is correctly
signed with Ed25519 and its old **public** signing key was approved. This
does NOT detect restoring an entirely older internally consistent copy of
both `authority.sqlite` and `publisher-trust.sqlite`, from before a
publisher revocation or a signed package was disabled. The original signed
bytes and their original SHA/audit would still be valid.

## Separate original-owner externally SHA-pinned witness

New read-only offline utility:
`scripts/v10_publisher_external_rollback_head.py`.

The owner, after STOPPING **all** native Core and Runner writers, explicitly
exports a new exclusive, 0600, nonroot-owned external JSON witness into a
private 0700 directory **outside** the original Core volume and backups.
The owner must independently retain the returned exact SHA-256 pin,
preferably on a different physical/security boundary. A SHA supplied by
the same attacker who replaced the witness does NOT constitute a valid
independent pin.

The only contents of the witness are canonical metadata and SHA-256 digests
of exact prefix histories, **not** signing private keys, live account
credentials, raw ZIP/WASM bytes or Core data. It pins:

- the full original public-publisher approval and revocation event prefix,
  including exact original actor, publisher/key IDs, original allowed
  plugin list and event sequence;
- the separately persistent original approved historical **public** key
  revisions, including their original 32-byte keys in the SHA commitment
  (no raw public keys leak in the witness);
- the original Core's entire signed ZIP stage/failed/promoted/disabled
  audit event prefix across all project groups, with exact component,
  package and actor identity.

Every prefix has a bounded count, last monotonically increasing original
SQLite AUTOINCREMENT event ID and a domain-separated digest of every exact
canonical row up to that ID. A later permitted append can advance the
journal without invalidating the earlier independently pinned floor; it
CANNOT delete, modify, reorder or replace a witnessed original event and
still satisfy its original pin. Every current trusted public root must also
match its most recent original host approval and its preserved historic
key/allowlist; revoked roots cannot spontaneously reappear.

## Host commands

Use paths on a **synthetic/offline v10 development Core copy**, not the
live v9 volume. The exporter cannot freeze the host and flags are only an
operator assertion. Example:

```bash
# Explicitly stop ALL original native v10 Core/Runner/witness writers.
# Put the witness in an independently controlled 0700 directory.
python scripts/v10_publisher_external_rollback_head.py \
  --export-head \
  --source-core /private/v10-original-core \
  --head-file /independent-owner-retained/publisher-head-0001.json \
  --stopped-confirmed --operator-confirmed \
  --authorized-operator original-owner

# Store the external_head_sha256 in a DIFFERENT secured location.
python scripts/v10_publisher_external_rollback_head.py \
  --verify-head \
  --source-core /private/v10-original-core \
  --head-file /independent-owner-retained/publisher-head-0001.json \
  --pinned-head-sha256 ORIGINAL_SEPARATELY_RETAINED_SHA256

# During the original native Core offline copy-first snapshot:
python scripts/v10_native_core_private_recovery.py \
  --offline-snapshot --stopped-confirmed \
  --source-core /private/v10-original-core \
  --destination /private/v10-new-backup \
  --publisher-head-file /independent-owner-retained/publisher-head-0001.json \
  --pinned-publisher-head-sha256 ORIGINAL_SEPARATELY_RETAINED_SHA256

# Use the SAME witness + separately retained SHA for --verify-snapshot
# and --copy-only-restore, not just for the initial snapshot.
```

As a subsequent trust mutation occurs, export a NEW, separate exclusive
`publisher-head-0002.json` after the original Core is stopped. Preserve
older witnesses, but use the **latest separately retained pin** as the
floor for all future backups and restores. If a valid old backup predates
a revoked publisher or newer signed ZIP audit event, it can still pass
older internal/private SHA and Ed25519 checks, but MUST fail against
the newer independent head. The utility never silently resets the
witness to the older head.

The private native Core backup/verify/restore CLI accepts optional paired
`--publisher-head-file` and
`--pinned-publisher-head-sha256` flags. An incomplete pair is denied. If
supplied, it verifies the external head against the source before copying,
against the copied private Core, and against restored state. An external
witness hidden inside original Core data or inside a backup tree is
denied, as are unsafe symlinks, world-readable files, wrong owner,
duplicate filename overwrite, forged SHA pins and malformed canonical
JSON. Previously supported snapshot commands WITHOUT this new optional
head remain compatible; therefore callers that omit the new flags do
**NOT** gain rollback protection and must not claim they do. A final
production installer should REQUIRE a pinned external floor, but the
public v10 Portainer installer is not yet ready.

## Real acceptance tests and current limits

New `tests/test_v10_publisher_external_rollback_head.py` starts the
actual nonroot native Core with a fresh genuine Ed25519-signed ZIP,
persistent approved publisher root and original scoped broker. It
creates head #1, freezes a valid original Core backup, revokes the
publisher and fails the signed ZIP stage, and exports head #2.
The old snapshot still passes earlier SHA, original signed package,
historical public key, and original legacy witness #1; it MUST fail
private snapshot verification and new-directory restore under head #2.
The latest snapshot/restored Core must pass both heads. No plugin
starts, no old grants are replayed and the revoked key never becomes
current trust.

Tests also cover empty package genesis, accepted future append,
same-event-count altered trust approval actor, altered signed ZIP audit
actor, incorrect external pin, one-time file and existing destination
protection, unauthorized operator, partial witness flags, symlinks,
private 0600/0700 paths, current/snapshot scope separation and CLI.

The proof is meaningful only if the independent head **and latest pin**
are preserved outside the attacker's rollback domain. A compromised
operator able to rewrite both the entire Core state AND the external
head/pin can still forge a new reference; this is not remote timestamp
authority, transparency log or cryptographic immutable media. No
automated version-floor update is permitted: every new witness needs
a separate deliberate original-owner action to prevent weakening
the rollback floor. The external witness cannot authorize active WIT
services, user resource grants, network/IMAP/SMTP, nor any plugin run.

The outstanding real Portainer kernel/network/per-plugin delegated
cgroup and owner-permission issue #136 remains OPEN. This external
witness is a prerequisite building block, not a bypass of isolation.
