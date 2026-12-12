# v10 preproduction: exact original v9 DATA manifest coverage across three private derivatives

**No live v9 deployment, no Portainer, no SMTP, no implicit plugin authority.**

After a full original nine-service V3 DATA+CODE backup/reimport, signed
offline OCI preview, source-pinned eight SQLite read model, and nonroot
authenticated Core HTTPS/Rust staged checks, three independently verified
private derivative classes exist:

1. Eight physical SQLite working copies, each pinned by original source
   inode, raw SHA256 and HMAC manifest, but not yet used by a writable
   production daemon.
2. All original first-party StoredFile digest-addressed blobs, including
   orphans, with distinct private HMAC manifest and source filename
   and metadata digest witnesses.
3. Every other original v9 DATA file in an inert per-file AES256-GCM
   envelope, including credentials and unknown project state, and an
   HMAC-sealed record of legacy symlink targets, directory modes and
   user-xattr digest evidence. No historical key or script is activated.

## Exact one-to-one partition invariant

`audit_original_v9_data_three_copy_coverage` independently reruns the
full original sealed data-vault readback (which recursively reverifies
both earlier HMAC derivative manifests and the original source), reloads
the externally SHA-pinned V3 `backup_manifest`, and constructs three
disjoint path sets under the original DATA root: known original eight
SQLite file paths, all first-party StoredFile blob digest paths and
remaining raw file/symlink records held in the opaque vault.

It refuses if ANY original V3 record is missing, assigned twice, has
the wrong kind, SHA256, size, mode, symlink link target, or references a
source DB/blob different from its separately pinned original witness.
The independently signed list of empty original directories and
`user.*` xattr digests must match the original V3 backup verbatim.
Unknown SQLite/secret types remain blocked by existing strict original
inventory gates; no opaque vault can reinterpret them as authorized
new plugin state.

Four signed nine-service, networkless OCI cases assert full exact
coverage, missing original StoredFile blob rejection, forged sealed
vault manifest rejection, and fail-closed refusal when an extra
synthetic original V3 manifest file is introduced into an otherwise
legitimate, already-verified three-way partition.

Only aggregate counts and booleans are returned; neither private names
nor keys, email addresses, ciphertext, plugin code or owner IDs appear
in the receipt. The original source DATA+CODE, backup and rollback are
always rechecked; no mutable source handles are returned.

The exact DATA snapshot coverage is NOT semantic v10 data migration:
legacy credentials must later be adopted into a separate permissioned
vault without exposing plaintext; user/project ACLs must be reconciled;
first-party mutating services and custom plugin data require explicit
versioned adapters and separate crash-safe generation journals.
No original scheduled mail is rearmed and no public MCP route is added.
Production deployment, kernel plugin isolation, signed owner cutover
and automatic rollback acceptance still block v10.

Mandatory staged suite grows to **94 source-backed cases**:
64 signed Core HTTPS/Rust + 10 SQLite private + 7 StoredFile blobs
+ 9 AES sealed original DATA + 4 exact V3 file-partition checks.
All must pass with zero skip before this component can be integrated
into the v10 nondeployable preproduction branch.
