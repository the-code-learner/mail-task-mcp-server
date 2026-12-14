# v10 registry distribution: real push + digest-pinned pull, distinct from archive OCI signing

**Preproduction CI only. No GHCR release, Portainer action or operator credentials.**

The complete first-party v10 image is already compiled from the pinned Git
commit, exported to a physical Docker-save TAR, audited for source, exact
rootfs Python/Rust bytes, primary OCI runnable manifest, original nine-service
migration/rollback, and signed with an independent ephemeral test Ed25519
fixture. The same image boots both source-free fresh and complete original
v9 upgraded Core+Rust under a one-use owner-HMAC handoff.

There is one missing supply-chain bridge before any actual distribution:
**Docker-save's primary OCI manifest digest and a registry's remotely
distributed manifest digest are different address spaces.** A registry
may use its own media type, compressed layer descriptors, manifests and
SHA-256. Docker Engine's OCI push can also **reencode the runnable image
configuration JSON**, changing its content SHA-256 without changing the
complete ordered uncompressed rootfs layers or actual Core/Runner execution
configuration. This case is never accepted based on a source label alone. Merely
inserting the locally signed OCI manifest SHA into a
registry.example.invalid/postmaster@sha256:... reference is not proof that
this digest can be pulled from GHCR or that an owner-approved publisher
uploaded the matching artifact.

## What this iteration actually proves

The source-built v10 image's main GitHub Actions suite performs a real,
temporary, Docker Registry HTTP API v2 push and readback after all physical
original Docker-save TAR/OCI checks have succeeded and the exact image has
been independently removed/reimported. The separate registry service uses an
immutable pinned official distribution image on an ephemeral Actions runner,
listens on **127.0.0.1:50417 only**, has a private disposable volume, a
read-only container root, no Docker socket, all Linux capabilities dropped
and no credentials. It is not GitHub Container Registry.

1. The host records the original Docker Image ID, which can identify
   the **OCI index/manifest** in Docker Engine's containerd image store
   rather than the configuration blob SHA-256 used by older graphdrivers.
   The independently verified physical Docker-save archive remains
   the source of truth for the executable image contents. The host also
   checks the source revision label, nonroot UID65532,
   disabled cutover, and verified original runtime entrypoint. It also
   independently records all ordered **SHA256 rootfs diff IDs** and the
   complete selected executable/security runtime config from that exact
   source-built image *before* any registry push.
2. It tags **that exact pre-audited actual source-built image** and
   pushes it into a new temporary registry namespace. Registry v2 GET
   negotiates OCI index, Docker manifest list and executable manifests.
   The SHA-256 is calculated from the actual raw root manifest bytes and
   the same root bytes MUST be available again via a fresh immutable
   GET-by-digest. Any reported Docker-Content-Digest HTTP header must match.
   The remote top index SHA is NEVER assumed to equal either its selected
   executable child SHA or the signed Docker-save OCI primary leaf.
3. The independent Python auditor performs actual loopback-only Registry
   v2 GET requests. It supports a simple runnable manifest OR an actual
   **top-level OCI image index** with precisely one runnable linux/amd64
   child; any second child must be an explicitly labeled nonrunnable
   in-toto attestation referring to that exact executable manifest.
   The index, child runnable manifest, original image config blob, in-toto
   attestation manifest, attestation config and in-toto layer are SHA-256
   checked independently. Unknown architectures, multiple runnable images,
   foreign attestations, ambiguous indices and duplicate JSON keys fail
   closed. The selected runnable remote config blob must have **its own
   exact SHA matching the remote descriptor**. If it differs from the
   independently pinned original Docker Image ID, the verifier cannot
   infer equivalence from those two SHA values alone; it requires
   the entire **ordered rootfs SHA256 diff ID list** AND the
   executable/security runtime config match those captured before push.
   This includes source commit label, UID65532, all environment variables,
   Python entrypoint/command, volumes, exposed ports, shell, stop signal
   and other active runtime controls. No unsigned "verified" field is trusted.
4. The host removes the mutable pushed tag, then explicitly pulls the
   remote image by **the verified immutable top-level registry digest**.
   The pulled image's **RepoDigests** must contain that exact
   `127.0.0.1:50417/...@sha256:...` immutable reference. Docker
   Engine's local pulled `.Id` may be a configuration, runnable manifest,
   or OCI index SHA depending on the image store; it is allowed only if
   it equals one of the independently validated source/index/child/config
   digest identities. **Neither ID is sufficient by itself.** The
   pulled image's entire ordered rootfs SHA256 diff ID list and complete
   first-party executable/security runtime config must match the original
   source-built Core+Rust image. The original source-built tag remains
   intact for all subsequent owner HMAC, source migration, Rust
   supervision and SMTP no-replay regression tests.
5. The registry container and private data volume are destroyed at the end,
   including on failure. No image is published to GHCR, GitHub Releases or
   any operator-visible distribution namespace.

Twenty-three focused verifier cases, fifteen OCI index/attestation
cases and eleven digest-pinned pull identity cases (**49 tests total**)
independently exercise digest header
substitution, post-hash payload changes, mutated config, source mismatch,
root images, changed runtime entrypoints, forbidden provider credentials,
exposed ports, arbitrary volumes, foreign registries, legacy schema 1,
duplicate/foreign layers, JSON duplicate-key forgeries,
reencoded registry config with missing original rootfs/runtime SHA pins,
changed rootfs ordering, changed environment after a push,
missing immutable RepoDigest, unknown Docker local Image ID outside the
audited OCI identity graph, changed pulled runtime/healthcheck/privileges
and missing explicit admission. A separate fast source/AST/compile gate and the entire genuine
source-built OCI integration suite must pass.

## Remaining production-release authority, not silently granted

The localhost proof does **not** establish external GHCR publisher identity,
independent off-host release-key custody, OCI registry namespace ownership,
OCI artifact retention policies, attested build provenance/SBOM, protected
release tag and monotonic feed, externally signed **actual registry
manifest digest**, Portainer's ability to switch its own container image,
live v9 global restart/writer fence, or crash-safe owner-confirmed rollback.

The original offline signed TAR + primary leaf provenance remains mandatory.
A real publisher must independently verify the **actual pushed GHCR digest**,
bind it to the original **ordered rootfs layer identity and complete
execution configuration** (including any declared registry reencoding),
then sign that
specific registry address with the separately held release key, without
emitting v10 numeric releases into the installed v9 latest/beta feed.
Neither this CI check nor an ephemeral test Ed25519 key can do that.

Every generated report explicitly has
`actual_GHCR_publisher_identity_proven=false`,
`actual_offhost_registry_artifact_published=false`,
`production_ready=false` and
`live_cutover_authorized=false`. The prior signed Core/Rust
and original data/rollback protections remain unchanged.
