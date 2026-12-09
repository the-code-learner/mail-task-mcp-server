# Postmaster v10 — original Rust/C native ELF dynamic-linker ABI gate

**Development-only stacked step after #327.** This gate deliberately never boots the Core, Runner or a container, never downloads a base image, never contacts mail/SMTP/IMAP/network, never updates Portainer, v9 volumes, secrets, plugins or `main`.

## Release blocker being reduced

The original source-signed first-party OCI payload contains real native compiled Rust Wasmtime Runner and C seccomp/Landlock launcher. Both are dynamically linked Linux ELF binaries: a runnable image must contain the actual compatible `PT_INTERP` loader and all dynamic `DT_NEEDED` libraries in its *exact* rootfs. Merely signing the executable SHA does **not** prove those library bytes will exist.

The new `scripts/v10_original_native_elf_linkage_gate.py` performs **read-only, static** ELF64 AMD64 parsing of original already compiled executables, without calling `ldd` or executing the binary. In the native file it validates:

- ELF64 little-endian x86-64 architecture, required program headers and strict on-disk bounds.
- Exact `/lib64/ld-linux-x86-64.so.2` loader, dynamic string table mapping and canonical `DT_NEEDED` SONAME list.
- Private regular executable with no symlink, hardlink, group/world write or setuid/setgid.
- Nonexecutable stack and mandatory GNU RELRO memory segment.
- No RPATH/RUNPATH, text relocations, audit, filter or auxiliary executable dynamic-linker injection.
- An explicit reviewed set of known standard library SONAMEs; unexpected linking fails before a runtime image is accepted.

Before producing any ABI receipt it independently rechecks the previous actual original Git Core + native executable SHA inside its host-Ed25519-signed, source-Git-pinned OCI staging layout. The result is a canonical, domain-separated *new* Ed25519 host signature over the required loader, each executable's dynamic libraries and digest, source Git commit, original OCI manifest, original v9 backup identity or explicit fresh-install sentinel, and minimum anti-replay epoch. A signed but substituted executable or changed original source cannot pass.

## CI test evidence

The existing two-job source OCI workflow runs 43 original Git source / source-lock tests, 16 wheel archive tests and **16 compiled real ELF fixture / injection / permissions tests**. After `cargo build --locked` compiles the ACTUAL Rust Wasmtime runner and `cc` compiles the ACTUAL seccomp/Landlock launcher, an additional **6 real original executable CI integration checks** produce and verify the host-signed ABI receipt and deny signature, source SHA, signer identity, epoch, backup identity and binary tampering. The previous five actual source-payload integration tests and five 66-wheel OCI tests are retained.

A green result means the **names of required libraries** are independently sourced and verifiable; it does not mean they are yet installed, pinned or audited in any image. Any production base-image loader/libc/plugin wheel extension closure must be verified separately.

**Not production readiness.** The outputs explicitly keep `production_libraries_byte_closure_verified=false`, `container_base_image_verified=false`, `oci_image_can_execute=false`, `production_ready=false`, `live_cutover_authorized=false`. No original v9 user-machine migration is authorized and all existing v9 state remains unchanged.
