# Postmaster v10 OSS — integration handover, 7 December 2026

## Development branches — do NOT open a PR or merge while GitHub Actions minutes remain scarce

- `ci/v10-kaggle-cpu-t4-offload-manual-only` pinned at `d0f1c1f5079c5140a83828dd04a4e05590f8a0af`. Do not advance it while the approved CPU Kaggle job uses that branch for exact git HEAD verification. The Kaggle notebook source is SHA-pinned and its first cell receives the non-secret exact commit/repo/path from the Core-owned Cloudflare D1 project.
- `ci/v10-oci-alpha-consolidation-no-actions` is the current development branch, based on the pinned CPU candidate. Its OCI and later hardening commits must not change the pinned Kaggle source branch.
- Previous stacked PRs #131, #134, #135, #206–#209 remain draft. Do not push to those PRs during the remaining December GitHub Actions budget.

## Security work already committed

- `bf5bd4c3f551d6d30e5ebfaa3c7f525abfb56f04`: Rust throwaway hostile kernel probe that runs rootless namespace, seccomp and Landlock with synthetic Core/plugin files and Unix IPC.
- `c0e9dd347ce61e48615eb29c54361512d68fe48c`: Core-owned cgroup-v2 admission gate before the probe start byte, separate real kernel test, and Kaggle CPU matrix entry.
- `79f38883ac7fca8d72f49cdddc0b636c70338ff7`: Linux-only compilation guard and non-Linux fail-closed probe stub.

Real host verification is REQUIRED: if `POSTMASTER_V10_TEST_STRICT_CGROUP_ROOT` is absent, live hostile kernel testing is SKIPPED. Without a real cgroup delegation and tested Portainer runtime do not close issue #136 or run arbitrary third-party ZIPs.

## Immutable CPU validation

- `d0f1c1f5079c5140a83828dd04a4e05590f8a0af`: `ci/kaggle/v10_continuous_cpu.py` + two-cell Jupyter payload (Core-approved SHA and repo in separate cell) to run the existing original-source Git checkout / Wasmtime test suite without touching GitHub Actions.
- Authenticated Cloudflare D1 project `postmaster-v10-ci` in `postmaster-compute-mcp` (`JOBS_DB`), explicit CPU-only Internet-enabled validation with GPU budget = 0 and Modal disabled.
- Job ID `postmaster-v10-cpu-sec-20261207a` is submitted to the existing Durable Object queue. State was QUEUED at initial checks, not proof of Kaggle launch or test success. Read it via the connected Cloudflare MCP D1 API and review Kaggle's actual result JSON/log if SUBMITTED/RUNNING/COMPLETE. Never confuse COMPLETE with PASSED.
- Other `compute_projects` records belong to separate agents; NEVER change their rows, quotas or source SHA.

## Disposable OCI development candidate

- `70a1fab7e6f6b9d208b29d6d7e1dbcfb5fa0e6f9`: consolidate nonroot Python-core packaging prototype from draft PR #134, using `docker/Dockerfile.v10.candidate` and opt-in `docker/v10-candidate.compose.yaml`. Exact loopback MCP smoke has synthetic `.invalid` mail endpoints, `ENABLE_SEND=false`, ephemeral tmpfs /data, no live v9 volumes, no Docker socket and no OCI publication.
- `b83206e5e59ae3e76b7cc9cb7b5167252dc06a64`: `scripts/v10_release_safety_check.py` produces separate candidate/release readiness JSON; `--require-release` fails until final host isolation, signed artifacts, v9 feed isolation, migrations and provenance are independently verified.
- v9 primary `postmaster-mcp.yml` Git blob remains **unchanged** from main at `f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9`.

## Verification and release policy

OCI candidate is source-only; Docker is not installed on the current ChatGPT container. Cargo/Rust is not installed there either. Do not claim the new Rust probe is compiled or that host security tests passed solely from GitHub source/Cloudflare deploy. The prior 14 GitHub CI runs on PR #209 passed, but they predate this branch's changes.

No GitHub Actions runs were triggered for commits in this block. Do not create a PR or publish v10 to the v9 GitHub Releases feed. The open issues #130, #133 and #136 remain required release gates. Future priorities: complete real Linux/Portainer hostile isolation, integrate signed Rust Runner into a dedicated v10 Core OCI image, implement a safe separate v10 update feed, prove v9-to-v10 copy migration with rollback, and package a standalone first-party plugin.
