# First jointly VERIFIED original Core+Rust OCI image through REAL Portainer CE (CI-only)

**Purpose:** close the gap between #518 (genuine original nine-service upgrade,
signed Ed25519 OCI archive, owner HMAC, separate operator Ed25519 approval →
real X509 TLS Portainer REST **simulator**) and #519 (real Portainer CE 2.39.0
+ Docker Engine with **synthetic BusyBox** stacks).

This new mandatory acceptance executes the **identical actual source-built
Postmaster v10 Core + Rust Wasmtime OCI image** through a **real Portainer
CE 2.39.0 instance on the same disposable GitHub Actions Docker Engine**
AFTER the existing CI has built the original nondeployable image, exported
its exact Docker-save bytes, verified source/config/OCI/rootfs signature,
deleted and reimported the identical image, and passed the original
nine-service DATA+CODE, rollback, OCI Ed25519/HMAC and 18 original source
Portainer TLS operator approval tests.

The isolated test always uses a *second*, synthetic protected v9 BusyBox
stack. There is NO installed user Portainer, v9 database, SMTP, original
volume, GHCR image publication, release feed, or external network
capability in Postmaster. Portainer CE alone receives the Docker socket
on a fresh CI runner. No Docker socket enters Core/Runner/guest.

## Exact image identity and runtime restrictions

The host independently fetches the Git commit from Git checkout and
checks the existing local original image tag
`postmaster-v10-local-ci-only:smoke` (it NEVER pulls another original
image). Docker inspect must show the exact source SHA-1, full immutable
image ID `sha256:...`, nonroot UID/GID 65532, true original source-built
Python 3.12 entrypoint, and explicit OCI status
`PREPRODUCTION-NOT-DEPLOYABLE` / cutover `DENIED` / migration
`NOT-PERFORMED`. The real Portainer candidate Compose is **CI-only
and not the signed deployment YAML**: only the already verified local
image, `pull_policy: never`, `network_mode: none`, read-only
rootfs, no ports, no persistent volumes, no Docker socket, all caps
dropped and no-new-privileges. Its only entrypoint argument is
`--ci-synthetic-smoke` with the two explicit development-only flags.

The real Portainer API provisions the candidate stack once using the
previously hardened, immutable-ID-bound TLS X-API-Key client. Docker's
real container inspect must prove its image ID equals the previously
verified source-built original OCI image ID (not merely the same tag),
exact revision and security labels, original Python entrypoint and
exact CI-only command, no privileged mode or mounts, no exposed ports
and no network. The original Core+Rust OCI self-tests MUST physically
run and **exit 0** (source code includes original MCP FileStore/Access
ASGI lifespan and compiled Rust Wasmtime selftest; not an HTTP service).
The test independently runs the ORIGINAL image's `--core` entrypoint
with developer flags and demands exit code 71, demonstrating a
production Core cannot silently activate without separate authorization.

The separate protected v9-like stack's Portainer metadata/Compose and
real running Docker container remain unchanged. After the candidate
has exited with 0, the restricted client sends exactly one DELETE to
the new candidate ID with `removeVolumes=false`; Docker and Portainer
must both show it absent. The protected synthetic v9 is NEVER deleted
through Portainer, and is destroyed only locally by the disposable CI
runner's fixture cleanup AFTER proof of preservation.

## What this specifically does NOT prove

- The real v10 Core daemon is **NOT running**. The image's normal
  `--core` mode intentionally refuses operation until a separately
  signed operator controller, host generation witness, v9 all-writer
  freeze and post-cutover health/rollback exist. The smoke probe is
  original compiled Core+Rust code, but only an isolated no-network
  CI acceptance path.
- The independent operator consent verified in #518 is tested with a
  TLS Portainer API simulator and synthetic signer; it is **not**
  cryptographic human approval for the real CE test.
- The source-built image has been verified against the signed original
  OCI/archive in the SAME job, but the CI-only Compose used against
  real CE is **not** the live signed/approved production YAML.
- No real original v9 DATA+CODE enters Portainer CE. The exact-byte
  original v9 nine-service upgrade/rollback tests run in independent
  rootless OCI steps of the same job; no claim of actual Portainer
  migration cutover or simultaneous legacy writer shutdown is made.

The mandatory real-image real-CE test is located in
`.github/workflows/v10-candidate-python-offline-container-ci.yml`
directly following 18 original signed nine-service operator approval
cases. Eight fast host-only source-image admission negative/positive
tests run in the dedicated real CE workflow, but cannot substitute
the expensive compiled-image actual Portainer test.

Remaining blockers: durable production operator consent, actual signed
v10 Compose deployment/health/roll-forward/rollback; immutable signed
external release feed custody and global host v9 writer/freeze, generic
plugin dispatch #394, scheduled-mail two-SQLite WAL uncertain handoff
#381, and v9 SQLite physical source byte invariance #405. Always
`production_ready=false`, `live_cutover_authorized=false`. Do
not merge, publish or deploy these developer-only source images.
