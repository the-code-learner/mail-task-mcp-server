# v10 preproduction: sealed original v9 DATA leftovers (keys, private files and metadata)

**No live installation, no Portainer activation, no plaintext credential export.**

Original v9 DATA+CODE V3 manifest + independent rollback are always retained
separately. The existing strict original staged reader and Core HTTPS/Rust
runtime physically prove all eight source SQLite DBs. The independent
working copy now covers eight SQLite databases (#442) and every
content-addressed first-party StoredFile blob including orphan digests
(#443). A third category still needs preservation: everything else in the
original v9 DATA volume, including mail encryption key files, tracking
keys, user-created private notes and unknown opaque project files.

## Encrypted inert legacy-data vault

Trusted host-only CI calls `derive_original_v9_opaque_data_vault` ONLY after
independently reopening the original signed DATA+CODE stage, first-party
read-only FileStore, full v9 rollback, and verifying BOTH private SQLite
and StoredFile companion copies against their host-keyed HMAC manifests.
The exact stage `backup_manifest` records are used to enumerate all
remaining original `data` files, strictly excluding the eight pinned
original databases and the separately verified first-party blob root.
Unknown SQLite/secret types still cause the pre-existing strict original
inventory gate to refuse until a versioned migrator can prove their
semantics; this vault is not a way to bypass that gate.

Every original regular file is reverified from a no-symlink, no-hardlink
read-only Linux FD against the original pinned V3 SHA256, inode and size.
The trusted host derives a separate domain-keyed 256-bit AES-GCM key
from an independent host-only secret. Each original file is copied into
its own random-nonce, 1-MiB chunk-authenticated encrypted envelope under
a private `0700` directory with `0600` files, NEVER as plaintext. Files
are sealed using authenticated original relative-path + source-manifest
associated data. No extracted secret is interpreted, decrypted to obtain
its original meaning, logged, delivered to an MCP tool or exposed to
a plugin. Only host-only encrypted integrity readback decrypts chunks
transiently in memory to compare the original SHA256.

Original relative paths, modes, inode evidence and backed-up empty
directory and `user.*` xattr **hash records** are included only inside
a private HMAC-protected manifest. Original symbolic links are recorded
as inert relative-target metadata: they are never recreated as active
symlinks in the new vault. The original verified V3 backup retains the
precise original directory/xattr bytes for eventual signed re-adoption.
All original source files, backup and rollback stay unchanged.

A nonblocking Linux kernel directory flock grants one publisher.
Any stale `.partial-*` snapshot or unexpected file remains quarantined;
there is no destructive retry, no resumptive writer, and no deployment
permission. `fsync` on each ciphertext, HMAC manifest and directory
precedes atomic one-use rename. A fresh verification independently
rechecks all original manifests and performs an authenticated decrypt
on EVERY stored ciphertext, refusing a missing, extra or tampered file.

Nine real isolated original nine-service OCI tests now cover the full
encrypted source/clone parity, host-key nonreuse and opt-in denial,
single-ciphertext tamper, HMAC manifest mutation, source inode swap
with unchanged bytes, incomplete crash snapshot, second publisher
refusal, kernel lock conflict and unknown extra ciphertext refusal.
Combined original staged suite: 64 signed Core/Rust + 10 SQLite copies
+ 7 StoredFile blobs + 9 sealed residual-data tests = 90 cases.

## Explicit uncompleted release requirements

Original private encryption keys are **preserved, not adopted** by
a running v10 secret manager. No password or decryption key is loaded
into an operational email or plugin service. Original user/project ACLs
and versioned unknown plugin data semantics require dedicated adapters.
Empty dirs, modes, symlinks and user xattrs are sealed as provenance
metadata; the vault alone does not recreate a semantically equivalent
active v10 file tree. Original code is retained by the V3 DATA+CODE
rollback, not executed or trusted as new plugin code.

Scheduled mail remain held/manual-review; live v9 stop/restart
protection, kernel plugin isolation, production deployment controller,
no-loss rollback and signed operator cutover are still blocking.
`production_ready=false`, `live_cutover_authorized=false` are unconditional.
