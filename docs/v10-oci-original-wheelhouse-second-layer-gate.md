# Postmaster v10 — actual source-pinned Python wheels as second inert OCI layer

**Development / isolation only.** This stacked step follows #326. It does NOT
run or publish an OCI image, deploy v10, merge into \`main\`, change a running v9
process, touch Portainer, /data, mail accounts, SMTP, IMAP, real user backup
volumes, live plugins, or grant permission to start a migration.

## Previously missing supply-chain artifact

#326 bound the *source-committed* original 128-crate Cargo lock and 66-wheel
Linux CPython 3.12 source lock to an actual signed Git Core + native Rust/C
first-party OCI scratch layout. It did **not** put the actual third-party
wheel ZIPs into OCI. A later builder might otherwise use a different wheel
artifact from the one authenticated in CI.

\`scripts/v10_original_wheelhouse_oci_layer.py\` now:

1. Independently re-verifies the original first-party manifest, original
   Git source commit, actual compiled Rust Wasmtime Runner and native
   seccomp/Landlock ELF SHA, original signed host Ed25519 witness, signer
   public key and its host SHA, anti-replay epoch, and original v9 backup
   manifest identity (or the explicit *fresh-install* sentinel).
2. Reads original \`requirements.txt\` and
   \`ci/v10-python-linux-cp312.lock\` through the immutable original Git
   objects; audits the original Python PEP 508 closure, 66 original SHA-256
   hashes and 17 direct dependencies.
3. Requires precisely one original platform-compatible binary wheel per
   locked package, forbids extra/duplicate wheels, linked/unsafe files and
   changed bytes; verifies each ZIP's actual METADATA and active transitive
   dependency graph through the existing offline wheel auditor.
4. Appends **actual checked wheel ZIPs**, not placeholder hashes, as the
   second deterministic OCI tar layer alongside a canonical wheel inventory
   that binds the original Git SHA, source lock hash and baseline first-party
   manifest SHA. The original, previously signed first-party tar remains
   byte-for-byte unchanged and is the first layer.
5. Generates an amended two-layer OCI image config with *both real layer*
   digests and keeps the deliberately nonexistent first-party ENTRYPOINT
   \`/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN\`.
6. Independently verifies an **additional domain-separated Ed25519
   attestation**, created by the original host/test signer and *not
   imported from inside the image*, that binds the resulting composed OCI
   manifest hash, exact wheel tar hash, original Python lock hash, source
   Git commit, original first-party manifest and original backup identity.
   Even a validly *re-signed* candidate containing altered third-party
   package bytes is rejected against the original immutable lock.

All output is written only to a newly created absolute private development
directory. The OCI scratch filesystem is still **NONRUNNABLE**: no Python
interpreter, full Linux userspace, package installation, verified base image,
pinned toolchain, trusted compiler provenance, or live migration authorization.
A source-pinned SHA does not establish that an upstream wheel is safe.

### CI evidence required

The existing two-job original-content CI first runs the preexisting 43 Git
source/BPF/Rust/cryptographic regression cases and 15 standalone wheel layer
boundary tests. It then compiles the **real** Wasmtime Runner using
\`cargo build --locked\` and the real native Linux C seccomp/Landlock
launcher, stages the first source-authenticated OCI content, downloads all
66 SHA-pinned prebuilt CPython 3.12 Linux wheels into a private disposable
GitHub Actions directory, and runs an additional five actual repository
integration tests. These cover original full ZIP PEP 508 closure, deterministic
two-layer packaging, signature and epoch refusal, plus a changed wheel in a
correctly recomputed and **validly re-signed** new OCI manifest that still
must fail against the immutable original Git wheel SHA. The CI does not
execute a container, send mail, install on the user's machine or publish an OCI
image.

### Intentionally unresolved release gates

- An independently trusted, fully digest-pinned runnable base and native
  runtime library/glibc closure, executable real container boot, and hardened
  production Core startup are still missing.
- CPython wheels are locked for Linux x86_64 / CPython 3.12 only; no
  cross-platform equivalence is asserted.
- Rust registry SHA and Python wheel SHA pin dependencies but **not**
  compiler and runtime toolchain provenance, audited vendor behavior,
  container SBOM transparency log or production artifact signing.
- Real v9 backups, live secrets, opaque state and all migration/rollback
  adapters still require complete pre-deployment checks. No real machine
  trial is authorized.

\`actual_original_wheel_bytes_in_oci=true\` is a narrow supply-chain
artifact claim. \`oci_image_can_execute=false\`,
\`container_base_image_verified=false\`, \`production_ready=false\`, and
\`live_cutover_authorized=false\` remain explicit.
