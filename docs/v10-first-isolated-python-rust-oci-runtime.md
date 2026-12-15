# Postmaster v10 — immutable Python OCI rootfs and first REAL isolated Core/Wasmtime execution

**Stacked developer-only PR #330, after #329 → #328 → #327. Not a release.**

This experiment is intentionally independent of the operator's installed v9,
mail accounts, Portainer, /data volumes, secrets and SMTP/IMAP/network. Nothing
is merged into main, deployed, published to a container registry or migrated.

## Immutable base selection, not an upstream authenticity claim

GitHub Actions resolved the official Docker Library
`docker.io/library/python:3.12-slim-trixie` index on 2026-12-09.
The **linux/amd64 image manifest digest** was recorded as

`sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217`

(the broader multiarch index was
`sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`).
It advertised CPython **3.12.16**, Debian **trixie**, Docker Library source
revision `3d7e95597e56a415d9e4abc0f15877e005d2cb2e` and upstream Debian
base annotation `sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d`.

`ci/v10-python312-trixie-amd64-base.pin.json` records this identifier and
explicitly refuses mutable image references, architecture changes, duplicate
JSON members, unknown metadata or any supposed production authorization.
The registry digest identifies immutable bytes, **not an independent signature
of the upstream publisher, vulnerability scan or verified SLSA provenance**.
Further upstream publisher validation remains a release blocker.

## Offline image composition

`ci/v10-python-runtime-candidate.Dockerfile` is used exclusively by the CI
workflow. Before building, GitHub Actions:

1. Compiles the original Rust Wasmtime Component Model Runner with the
   repository's original 128-crate `Cargo.lock` and `cargo build --locked`.
2. Compiles the original C seccomp-BPF/Landlock launcher; no kernel fence is
   applied to the synthetic Core test here because it would prevent its
   intended Unix IPC smoke and is a distinct release gate.
3. Downloads precisely the 66 wheels from the original Linux CPython 3.12
   SHA256 lock; runs the previous independent wheel-byte and dependency
   closure auditor over the *actual* received ZIPs.
4. Copies only checked-out source, existing synthetic regression fixtures,
   the compiled original ELF binaries, 66 locked wheel ZIPs and an exact
   Git source commit into an **ephemeral Docker build context**. No user
   source folders or stored files are mounted.
5. Builds the candidate with the **exact pinned amd64 base digest** and
   Docker `--network=none --pull=false`. A separate intermediate stage
   creates `/opt/venv` and installs offline using `pip --no-index
   --no-deps --require-hashes --only-binary=:all:`, then `pip check`.
   The final candidate copies only the resulting virtual environment,
   original Python package, original Runner/launcher and synthetic tests.
6. Uses an explicit UID/GID **65532:65532**, no exposed ports and a test-only
   entrypoint; without `POSTMASTER_V10_DEV_ONLY=1` and exactly
   `--ci-synthetic-smoke`, startup refuses.

## Actual CI-only first boot

GitHub Actions creates a disposable container with **network=none**,
`--read-only`, no Docker socket, all capabilities dropped,
`no-new-privileges`, bounded CPU/memory/PIDs and only a private `/tmp`
tmpfs. Docker's **`--init`** supplies a minimal PID 1 reaper so the
original Python Core has a separate nonzero trusted parent PID for the Rust
Runner. This is required by the existing Rust parent-identity guard: the
guard is not weakened or bypassed. The workflow independently verifies
`HostConfig.Init=true`. The process checks kernel-reported network
interfaces and rejects secrets or `/data` at entry. Neither the old
`postmaster.runtime` nor the old `postmaster.server` is imported.

The candidate really executes the compiled original Rust Wasmtime
`--self-test`, then starts the original **v10 Core** FileStore/Access
ASGI lifespan, the genuine v2 MCP SDK HTTP transport in-process and the
original file-store read-only tool. It runs synthetic original signed
Cloudflare Access JWT security and strict mutation denials, followed by
original Python Core → Unix-domain socket → Wasmtime Runner permission
broker calls, including a denied call with no grant. No network listener
is opened and there is no SMTP, IMAP, actual plugin, account, job or
production daemon startup.

The JSON output is deliberately precise:
`real_original_v10_core_asgi_lifespan=true`,
`real_sdk_mcp_file_tool=true`,
`real_rust_wasmtime_self_test=true`,
`real_unix_ipc_broker_probe=true`, but
`full_v10_daemon_operational=false`,
`v9_migration_tested=false`,
`production_ready=false`, and
`live_cutover_authorized=false`.

## Remaining before user-server testing

A green container probe is **not the full Postmaster v10 application**.
This work does not yet include every Core email/scheduler/analytics service,
a full production Runner supervisor, a real externally authenticated TLS
ingress, signed OS image publisher provenance, an immutable release signing
chain, automatic rollback, a newly installed production stack, or a full
no-loss synthetic migration. Those require separate end-to-end gates.
The default entrypoint cannot silently turn this candidate into a
production server and CI never publishes an image.

Keep the user's current v9 active throughout all development. Only after
full v10 staging, synthetic fresh-install, synthetic data-preserving upgrade
and rollback gates succeed should an independently authorized actual-server
migration test be considered.

## Optional exact-byte operator review archive (not a release)

The full OCI workflow has an optional, default-off manual input
`retain_review_archive`. It refuses retention unless the exact canonical
preproduction branch and separately supplied expected source SHA match
the workflow and checkout. Ordinary PR/push runs still remove the TAR.
The optional path preserves the already audited and reimported physical
TAR, not a second build or re-export, and only uploads the two explicit
review files to the Actions run after all mandatory regression steps pass.
The unsigned review JSON includes archive/leaf/config hashes, ordered
diffIDs, runtime configuration, CI-reported store ID, source and run
identity. It is not a trusted signature or upload authorization.
The review archive must be accepted only after independently checking the
whole workflow conclusion, exact run/source and hashes; the helper cannot
attest that the workflow succeeded. Retention is three days. No GHCR
write, GitHub Release, owner private signing key, or deployment is enabled.
Manual dispatch requires this workflow to be available for dispatch in
the repository's default-branch workflow configuration; do not merge
unreviewed workflow code into v9 merely to enable dispatch. No artifact
has been exported or published by this implementation alone.

### Review-ref alternative without changing the v9 default branch

The full workflow is not present on main, so manual dispatch cannot be
assumed available. Once the retention implementation has been integrated
and validated on the canonical branch, an operator may explicitly push
a new review branch pointing at its exact reviewed tip (no source edits):
```sh
git fetch origin integration/v10-oss-consolidated-preproduction-20261212
# Independently review the commit and set SHA to its full 40 hex characters.
test "$(git rev-parse FETCH_HEAD)" = "$SHA"
git push origin "$SHA:refs/heads/review/v10-oci-$SHA"
```
This is an opt-in Actions artifact export, not a deployment. Do not push
the review branch until the owner authorizes export; do not use force push.
The workflow validates the exact repository, event, ref suffix, checkout
and current canonical tip before building and again before retaining the
TAR. If canonical moves, fail closed. No ordinary canonical push or PR
retains an archive. Push path filters were removed to allow a new branch
at an already existing commit, so ordinary canonical pushes now run the
full workflow even for documentation-only changes. The owner must
independently verify the successful run and artifact hashes; this change
does not itself create a review branch or export any bytes.
