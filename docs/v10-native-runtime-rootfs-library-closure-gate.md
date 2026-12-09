# Postmaster MCP v10 — actual native glibc + libgcc byte closure on the signed Rust/C ABI

**Preproduction staging only.** Follows #328's original Git source-anchored, independently host-signed ABI and #327's verified 66 Python wheel OCI layer. This gate still does not boot any container, install on the user's server, touch v9/Portainer/data/mail, contact SMTP/IMAP/network or authorize a migration.

## Problem addressed

Checking a native executable's `PT_INTERP` and `DT_NEEDED` names is insufficient. A substituted `libc.so.6`, a missing transitive `ld-linux-x86-64.so.2`, incompatible GNU symbol-version requirements, a symlink outside the rootfs, or an unexpected library would make an actual release unsafe or nonfunctional.

`scripts/v10_native_runtime_elf_closure.py` adds an **entirely static** Linux AMD64 ELF64 parser and a strict rootfs inventory under a private, ephemeral, independently selected directory:

1. Rechecks the original first-party Git source SHA, original signed source OCI artifact, exact *compiled* Rust and C ELF byte hashes and the separately domain-separated host Ed25519-signed ABI preflight from #328.
2. Scans all direct `DT_NEEDED` executable SONAMEs and recursively scans each shared library's actual original ELF bytes to ensure the transitive dependency graph is complete. Refuses any unexpected ELF SONAME, additional rootfs file, directory, symlink, hardlink, unsafe privileges, RPATH, RUNPATH, TEXTREL, executable stack or absent RELRO.
3. Requires the exact GNU `PT_INTERP` loader file at `/lib64/ld-linux-x86-64.so.2` and a matching copy at `/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`, identical SHA256 bytes, with no external symlinks.
4. Reads GNU `DT_VERNEED` and `DT_VERDEF` version tables and checks declared requirements against the exact scanned provider library's version **names**; corrupt/truncated/duplicate/bad-offset records are refused. This is **not** a full relocation/symbol binding/linker semantics verification.
5. Requires independently supplied SHA256 pins for **every** member of the minimal rootfs; binds original Git source SHA, compiled Rust/C ELF identities, original ABI signature, anti-replay epoch, exact library hashes, transitive dependency graph and matched GNU version names to a *third*, domain-separated host Ed25519-signed CI receipt. The verifier rescans each library and checks both signatures before returning success.

The GitHub Actions runner creates only an unprivileged **test fixture**: it copies the actual standard OS `libc.so.6`, `libgcc_s.so.1` and `ld-linux-x86-64.so.2` bytes into a disposable private staging directory. The copied library bytes are hashed and verified as received, but their Ubuntu **OS package provenance, upstream source commitments and container image base digest are not pinned**. No `ldd` or native ELF execution, Docker, registry publishing or release action is performed.

## Regression tests

The previous **91 tests** remain. The native-rootfs gate adds **22** real system-glibc tests: real static ELF version parsing, full transitive SONAME graph, SHA changes, tampered loader copies, missing links, mutable permissions, symlinks, hardlinks, extraneous files and directories, original signed executable changes, malformed ELF version offsets, wrong provider SONAME and GNU version alterations. After compiling the *actual* Rust Wasmtime Runner and C security launcher with `cargo build --locked` in the disposable GitHub runner, an additional **7 original Git / signed ABI / real glibc** tests prove the end-to-end signing chain and reject signature, original Git source, ABI epoch and system library pin tampering.

Expected total with prior checks: **120 test cases**, split across both CI jobs. This count must only be treated as validated after the run succeeds.

## Remaining production blockers

**This is not a runnable OCI image or release.** The following remain explicitly **false** and cannot be inferred from a green CI:

- `os_package_source_digest_pinned`
- `full_elf_relocations_verified`
- `python_runtime_in_rootfs_verified`
- `container_base_image_verified`
- `oci_image_can_execute`
- `production_ready`
- `live_cutover_authorized`

The next work must pin a trusted original OCI Linux/Python rootfs and an immutable OS package repository or base-image digest, verify the full ELF symbolic/GLIBC ABI, bind the original 66-wheel CPython environment and run safe, isolated **CI-only** candidate execution before proposing any actual user-machine upgrade. **No v9 data has been migrated or modified.**
