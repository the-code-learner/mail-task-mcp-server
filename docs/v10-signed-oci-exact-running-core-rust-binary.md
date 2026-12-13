# Signed OCI TAR to exact running Core and Rust binary — CI preproduction

This closes an image-to-service identity gap between the real signed OCI
archive/one-use original nine-service install and the existing actual
source-built Core plus compiled Wasmtime Runner service.

The existing archive gate authenticates a whole physical Docker-save TAR,
nested OCI descriptor graph, detached Ed25519 test signature, pinned source
commit and immutable manifest leaf. The Core/Rust runtime host is separately
verified, but a successful host test alone did not prove the **actual**
compiled Rust ELF and exact Core source being executed were the final
filesystem bytes inside that same signed archive.

New `ci/v10_original_oci_rootfs_runtime_binding.py`:

- Calls the original archive verifier FIRST, before reading any layer.
- Traverses the ordered Docker-save OCI rootfs layers as streams; never
  extracts files, executes a shell, invokes Docker, downloads anything or
  modifies a filesystem.
- Selects eight real runtime members: Rust Wasmtime Runner ELF, native Linux
  fence ELF, the pinned source SHA file, the actual v10 OCI entrypoint,
  the first-party Core/Runner supervisor, the original one-host boot, the
  signed installed-runtime admission and both-mode first-install/upgrade
  runtime host.
- Rejects missing files, duplicate target entries in the same layer,
  target hardlinks/symlinks, non-directory relevant ancestors, relevant OCI
  whiteouts and opaque path overlays; resolves valid ordinary later layers.
- Compares actual final layer SHA-256, byte length, UID/GID and mode against
  the corresponding **real filesystem files executing in the source-built
  UID65532, read-only, networkless OCI**.
- Refuses a foreign source commit, invalid independently measured TAR SHA,
  mismatched runnable OCI primary leaf, provider environment, Docker socket,
  or missing three development isolation requirements.
- Never claims external registry publisher provenance or live v9 production
  readiness.

The new independent fast source CI tests twelve overlay/alias/whiteout
and file-identity cases. The mandatory full original source-built OCI
export workflow now performs a **fifth** real image-and-operator case under
the original Ed25519 signed whole-TAR gate, using an additional readonly
mount of the reviewed CI verifier source. The original signed one-use
nine-service DATA+CODE upgrade/rollback and fresh cases remain unchanged.

**Nothing here activates the v10 production entrypoint or modifies main,
deployed v9, Portainer, original user volumes, SMTP/IMAP or releases.**
The v10 service switch and rollback, host global v9 writer/restart gate,
publisher provenance and plugin sandbox remain separate release blockers.
