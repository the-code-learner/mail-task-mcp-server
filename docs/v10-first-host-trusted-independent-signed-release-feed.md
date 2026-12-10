# v10 — independent **signed** OCI release metadata admission (NOT release, NOT installer)

**Draft OSS-only development, stacked on #362 → #361 → #360.** This gate is offline and verification-only. A real independent v10 release registry, long-lived official signing key and signed OCI attestation do **not** exist in this implementation. No GitHub Release was published.

## The threat

The original v9 `POSTMASTER_VERSION: latest` and stable/beta updater look at GitHub Releases in the source repository and accept higher majors. #362 blocks v10 publication in those historical workflows. But preventing a legacy v9 update is not enough: a safe v10 installer must also refuse arbitrary/mutable packages, self-signed external feeds, cross-project substitutes and rollback.

## Implemented trust boundary

`src/postmaster/core_v10_signed_release_feed.py` provides a **pure verify-only**, fail-closed detached Ed25519 admission function, using the original hash-pinned `cryptography==50.0.2` Python dependency. The trusted **host** supplies the public root separately; a manifest can never replace that root. Verification accepts exactly one canonical, bounded, UTF-8 ASCII-encoded JSON object with no duplicate/extra/missing keys, `NaN`, flexible aliases, or embedded signer keys. The release signature is checked against the exact canonical bytes.

The *signed* manifest binds the independent feed ID `postmaster-v10-oss-independent`, a `v10.X.Y` stable or beta semver, the source repository and exact 40-character Git commit, the operator-allowed OCI registry repository and an immutable `@sha256:<64 hex>` image reference, independently measured `image_archive_sha256`, and strictly increasing integer sequence. Already installed host policy supplies the previous v10 version and highest accepted sequence: downgrades/replays are rejected even with a correctly signed message.

For now the only recognized source repository remains `the-code-learner/mail-task-mcp-server`, and the separately configured image repository must not point into `github.com` or `api.github.com` as a surrogate legacy release source. No tag `latest`, writable default channel or public network link can authorize an update. A signed manifest must explicitly retain `operator_migration_required=true`, `production_ready=false`, `live_cutover_authorized=false`. The output receipt repeats these denials and `real_v10_feed_published=false`, `upstream_oci_publisher_attestation_verified=false`. Signature verification **does not** authorize image load, process execution, data migration, account access, SMTP or Portainer.

## Real runnable CI proof

The new `--ci-signed-v10-distribution-feed` mode boots only in the **already re-imported** 66-pinned-wheel, compiled Rust/Wasmtime/C OCI stage with UID 65532, all capabilities dropped, `--network=none --read-only`, private ephemeral tmpfs, no mounts, ports or real mail/cloud credentials. It runs **41 original ephemeral Ed25519 cryptographic cases**, never with a stored private key: valid stable/beta, trusted issuer mismatch, detached signature tampering, malformed schema and signing-key insertion, original major 9/future major 11, noncanonical signed JSON, source-repo substitution, mutable tags and digest mismatch, version/sequence rollback, attempts to self-authorize production or migration, and more. 10 extra static source integrity cases bind the implementation and mandatory Docker re-import workflow. Zero skipped cases permitted.

## Blocks still open before on-machine v10 trials

1. A dedicated v10 release feed/registry namespace and long-lived independent trusted signing root, published and securely provisioned **outside** the v9 GitHub Releases feed.
2. Actual reproducible OCI publisher provenance, artifact/build attestations, vulnerability remediation, immutable distribution endpoints and scoped key rotation/revocation.
3. Full operational v10 Core + Wasmtime daemon, production ingress/egress, plugin tools, real accounts and scheduler/email wiring — not the current CI-only no-send Core.
4. Production-ready fresh-install/migration YAML and orchestrated staged snapshots, operator approvals and reversible cutover with complete v9 data parity.

The immutable image format validated by #361, the v9 legacy feed guard in #362 and this detached-signature policy are distinct mandatory controls. **No main merge, release, actual v9 data, user's machine, Portainer, external SMTP or IMAP access.**
