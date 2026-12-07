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
and old vs candidate settings. After copying and owner remap, it
rechecks all records and the SHA-pinned v9 manifest, verifies the
private environment values and the original source again. A new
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