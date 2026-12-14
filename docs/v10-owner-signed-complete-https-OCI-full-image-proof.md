# Complete original v10 OCI over owner-signed HTTPS: all layer bytes

**Preproduction read-only — no release publication, no real GHCR push and no
authority to change installed v9/Portainer.**

This joins the verified release metadata path to the exact complete OCI image
material path, not two unrelated positive booleans.

## One source-locked proof chain

1. Independently installed original owner policy authenticates both detached
   Ed25519 signatures of release v1 and source-built registry link v2. Both
   original Docker-save archive SHA256 / primary OCI leaf / source image store
   ID and original complete ordered rootfs diffIDs are pinned before network.
2. The previously proven HTTPS readback validates real TLS CA and hostname,
   exact immutable root/index, chosen linux/amd64 child and OCI config,
   original complete runtime contract, the signed rootfs diffIDs and source SHA.
   GHCR public anonymous authentication uses only its fixed scoped
   same-origin pull token endpoint; local GHA loopback requires a private
   0600 X509 CA. The original implementation remains unchanged.
3. The exact signed runnable manifest is fetched again by SHA over the same
   approved HTTPS origin. Its **entire ordered layer descriptor graph** is
   validated against all independently signed original diffIDs, with duplicate
   or unknown media, invalid/oversized size, missing layer or mismatched count
   refused BEFORE any layer GET.
4. Every layer is downloaded by original SHA256 from the approved immutable
   repository (not a tag), in the signed original order. GHCR may respond
   with exactly one 307 to the fixed, separately TLS-verified GitHub package
   CDN. No token, Authorization, user credentials or cookie goes to that
   CDN; other redirects, host substitutions, HTTP and partial downloads
   are refused.
5. The original **same O(1MiB) streaming verifier** is used by the local
   source-built real Docker Registry and the new HTTPS transport. It hashes
   the complete compressed registry bytes against the signed descriptor
   SHA256 and separately hashes all decompressed gzip/TAR bytes against the
   independent original source-built Docker RootFS.Layers diffID. Whole-image
   and per-layer ceilings, exact EOF, one gzip member, invalid headers,
   incomplete blobs and mismatched source SHA all fail closed.
6. Only a fixed-redacted, non-sensitive receipt with boolean proof and byte
   counts is returned. Nothing is installed, activated, executed or written
   to a customer directory.

## Test coverage and honesty boundaries

The new **10 full image real localhost X509/TLS tests** perform signed root,
child, config and two real compressed OCI layer reads over verified TLS. They
include second-layer substitutions, wrong original diffIDs, invalid owner
signature before network, 206, invalid gzip, absent layer, bad CA and
extraneous trailing bytes. These complement the earlier **52 original TLS +
GHCR 307 fixed CDN/no-bearer** cases and the **25 local real HTTP OCI
streaming cases**, all mandatory with zero skips.

The physical Core+Rust Python/Cargo source-built Docker-save → real
ephemeral Registry v2 push → dual-owner-signed four-file release → ALL
remote blobs' compressed/uncompressed SHA → actual private TLS metadata
readback → immutable remote digest Docker pull → complete original
nine-service v9 upgrade/fresh and rollback remains enforced by the heavy
workflow. The source-built image is never shipped outside GHA.

**Still not verified:** an actual official external GHCR release image or
publisher authenticity, independently controlled signing private key,
remote CDN real-world availability/interoperability, untrusted arbitrary
ZIP/plugin side effects, complete production OCI attestation, external
monotonic rollback witness, live Portainer controller or production
cutover. The function can read approved public GHCR blobs if an owner-signed
image later exists, but tests deliberately contact **no external registry**.
All receipts preserve production_ready=false and
live_cutover_authorized=false. No original v9 DATA/CODE, mail credentials,
Portainer installation, main/release feeds or real SMTP/IMAP is touched.
