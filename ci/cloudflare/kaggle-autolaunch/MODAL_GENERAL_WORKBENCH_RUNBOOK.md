# CORTEX private general Modal Workbench: operator contract

**Status snapshot 2026-12-07 16:09 UTC:** the separately deployed general Modal app exists on secondary workspace; its actual API-token GitHub Actions deploy and private source checksum are confirmed, but Cloudflare HTTP Proxy Auth preflight remains **pending** (app registry `enabled=0`, `verified=0`). Global `COMPUTE_MODAL_WORKBENCH_ENABLED=0` prohibits submitting workbench jobs until this validation succeeds. Do not equate any previous hardware/CPU/neuronal canary PASS with general-workbench acceptance.

## Source and endpoints

- CORTEX reviewed immutable release `6d85d9d9675b8b5bf162fc78b619f84745cf3d46` from [merged PR #289](https://github.com/the-code-learner/CORTEX/pull/289); deployed secondary with [GitHub Actions 47861746276](https://github.com/the-code-learner/CORTEX/actions/runs/47861746276) (deployment only, zero GPU execution).
- Secondary Modal workspace `andanotheroneandanotherone`, environment `main`, app `cortex24b-workbench2`, URL `https://andanotheroneandanotherone--cortex24b-workbench2-bridge.us-east.modal.run`.
- Primary planned for January 2027: workspace `the-code-learner`, app `cortex24b-workbench1`, URL `https://the-code-learner--cortex24b-workbench1-bridge.us-east.modal.run`, first eligible cycle `2027-01`, **disabled until independent provider authentication and billing proof**. [Scheduled source-pinned deploy](https://github.com/the-code-learner/CORTEX/blob/main/.github/workflows/modal-general-workbench-primary-monthly.yml).
- Both app registry records are pre-registered with exact expected SHA. The primary SHA registration is **not evidence of an actual deployment**.
- SDK credentials only deploy apps, never authenticate HTTP proxy calls. Existing Cloudflare-encrypted `MODAL_PROXY_TOKEN_ID(_2)` and `MODAL_PROXY_TOKEN_SECRET(_2)` authenticate those HTTPS requests, provided the tokens are authorized for the exact workspace and `main` environment.
- Source/worker: [CORTEX general workbench operations](https://github.com/the-code-learner/CORTEX/blob/main/docs/MODAL_GENERAL_WORKBENCH_20261207.md); private source files `ci/modal/cortex_modal_workbench.py`, `cortex_workbench_contract.py`, `cortex_workbench_worker.py`.
- Cloudflare module `modal-workbench-compute.mjs`, D1 schema `compute_modal_workbench_schema.sql`, offline test `modal-workbench-compute.test.mjs` on this feature branch.

## General experiment functionality

One exact-SHA-pinned private Modal Image contains the reviewed CORTEX folders: `cortex/`, `training/`, `tests/`, `scripts/`, `ci/modal/`. Choose any existing relative `.py` entrypoint in those folders, not an uploaded arbitrary code blob. Modes: `python`, `pytest` and **single-node** `torchrun`. Resources: `gpu=null` for CPU, or a requested GPU family from the inspected published price catalog with 1/2/4/8 devices, CPU millicores, memory MiB and timeout 60–86400s (all contingent on provider availability and actual budget).

The GPU worker verifies physical CUDA devices and a tensor copy; its child Python code writes a combined log (truncated to 16 MiB), optimizer/checkpoint files and JSON metadata under per-job `/mnt/cortex-artifacts/jobs/{job_id}/` and explicitly commits the Modal Volume. Datasets belong in an independent Volume `/mnt/cortex-datasets`. A Python/pytest/torchrun job can be retried only with a *new* job ID after proven safe release of any prior uncertain request; jobs are source SHA and spec hash bound.

No automatic GPU submission occurs from GitHub Actions. Cloudflare `KaggleAlarmClock` submits only after correct account-authenticated D1 source, HTTP app ping, fresh billing proof with zero billed cost, account-specific cycle, and an atomic total-budget reservation across the **hardware GPU, fixed neural and general-workbench** queues. CPU jobs may overlap with GPU jobs, subject to shared price budget; GPU jobs still require exclusive GPU lease while old queues remain active.

Cloudflare conservative software budget: workspace metered cost + reserved cents from all three queues <= configured monthly cap (currently 2300 cents), and available free-credit proof >= job reservation + 700 cents. Rate source and estimates are not provider quotes; separately configured Modal spending limits are authoritative. An uncertain remote response is always `UNCERTAIN`, cannot auto-retry, and retains its budget reservation. The general workbench HTTP deployment/billing/admission flag is separate from previous CPU/GPU/neural flags.

## D1 query (read-only)

```sql
SELECT alias,app_url,approved_sha,enabled,verified,last_probe_ms,
       error_code,cycle_budget_cents,max_parallel_jobs
FROM compute_modal_workbench_apps ORDER BY alias;

SELECT job_id,state,workspace_alias,source_sha,reserve_cost_cents,
       receipt_url,evidence_sha256,error_code
FROM compute_modal_workbench_jobs ORDER BY created_ms DESC LIMIT 20;
```

Example source-bound no-GPU PyTorch smoke config to insert into `spec_json` **only after preflight is VERIFIED**:

```json
{
 "job_id":"cortex-run-workbench-cpu-smoke-20261207a",
 "source_sha":"6d85d9d9675b8b5bf162fc78b619f84745cf3d46",
 "entrypoint":"ci/modal/workbench_smoke.py",
 "mode":"python",
 "argv":["--steps","2"],
 "env":{},
 "gpu":null,
 "gpu_count":0,
 "cpu_millicores":1000,
 "memory_mb":2048,
 "timeout_seconds":300,
 "dataset_subdir":""
}
```

The CORTEX source also supports a Tiny two-physical-GPU `torchrun` NCCL/AdamW checkpoint smoke. Neither CPU nor GPU smoke is a full 24B model-quality result. A trained checkpoint becomes evidence only after independent source/proof/optimizer tests pass.

## Provenance and diagnostics

The first Modal workbench deployment passed SDK authentication and tested protected anonymous HTTP401, but real Cloudflare ping initially failed. Modal App logs exposed two source metadata variables missing in remote web image: `CORTEX_DEPLOY_SHA` and `CORTEX_MODAL_WORKBENCH_APP`. Fixed and published in PR #288 and #289; the existing workbench is now source `6d85d9d9675b8b5bf162fc78b619f84745cf3d46`. **Still do not enable jobs until the Worker confirms a successful Proxy Auth / exact-source ping.**

Cloudflare Worker v47 `1d7dea8c-4d0c-4e52-9d7b-f910f7e48722` includes safe bounded ping error codes and the workbench dispatcher (submit OFF). Thirteen Cloudflare mock queue/proof/security checks passed; all three updated SQL D1 reservation queries parsed via actual `EXPLAIN`. These are not a substitute for live end-to-end.
