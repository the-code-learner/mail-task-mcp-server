# Native OCI v10: full verified backup, rollback and config owner proof bundle

An owner-mapped **data** volume alone is not enough for a real v10
nonroot first boot. The independent revalidation also needs read-only
access to the complete externally pinned v9 two-volume snapshot,
the full original v9 rollback clone and the original/candidate
private Portainer env values. Those originals can belong to a
different UID and have 0600 file permissions.

The new one-shot root-only `scripts/v10_uid_proof_bundle.py`
copies *those already verified original artifacts* into a completely
NEW owner-private snapshot/rollback/config proof bundle and changes
UID/GID only in those NEW copies. Before copying it verifies the
full original rollback, all original backup bytes/SQLite/xattrs/modes,
and exact private environment file bytes/modes (without parsing under
the wrong UID). After copying and owner remap, it rechecks the
SHA-pinned v9 manifest, private environment byte identities and original
source again. The native Core, launched as UID 10001, separately verifies
every original vs candidate environment value before opening the Broker.
A new
separate empty security-ledger directory is created owned by the
future runtime UID. No value is printed or placed in a log.

The original v9 snapshot, source data/code, rollback and operator env
files stay untouched and keep their original owners. The future OCI
default UID=10001 Core can therefore mount the verified new candidate
plus these independent private proof artifacts read-only and open its
OWN brand-new Broker SQLite in a separate writable mount.

Development-only proof: no live Portainer or mail action, and passing
this audit still produces live_cutover_authorized=false. Final release
requires a host-controlled and revocable old-v9 writer freeze through
the full cutover, a trusted deployment controller, pinned image/build
provenance and real plugin kernel isolation (#136).

## End-to-end default OCI UID 10001 legacy upgrade

CI now runs a second restricted one-shot Docker converter with the
original complete v9 backup, independently reconstructed rollback and
old/candidate private example environment mounted READ-ONLY. It makes
a separate fully verified private proof bundle owned by UID 10001,
including a new, empty private Core authority directory.

An entirely new MCP client invocation then starts the original native
v10 Core image at its BAKED DEFAULT USER 10001 (no user override),
mounts the UID-mapped new data, new copied backup, rollback and
private env all READ-ONLY, and uses the separate Core-owned writable
security ledger. The SDK performs initialize/tools/list/tools/call,
validates retained v9 queued email count, confirms no SMTP or external
plugin execution and demands origin+rollback evidence. This proves
actual native v10 Core startup for copied previous-user data using
the default nonroot runtime UID, not just a filesystem access check.

All source legacy volumes and private external settings are unchanged.
CI cleanup reowns only its disposable destination trees.
