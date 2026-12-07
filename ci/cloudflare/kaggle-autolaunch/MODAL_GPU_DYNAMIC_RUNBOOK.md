# CORTEX Modal dynamic GPU dispatcher — source-pinned, credit-bounded

**As of 2026-12-07:** a separate GPU app was deployed successfully into the secondary Modal workspace using the Python SDK, without an active GPU container. This runbook is a live operational contract; always read D1 and the deployed Worker version before claiming a real CUDA result.

## Architecture and trust boundary

The Cloudflare account-authenticated D1/Worker/Durable Object orchestrates the job. The Worker has no public compute job submission route; the existing Postmaster scheduler, Kaggle collector, CPU Modal bridge and GitHub App adapter remain separate and unmodified by GPU admission. A new Modal GPU app is hosted in each workspace, with zero warm containers.

- Secondary: `andanotheroneandanotherone` / Modal environment `main` / app `cortex24b-gpu2` / HTTPS protected URL `https://andanotheroneandanotherone--cortex24b-gpu2-bridge.us-east.modal.run`. Current source SHA `1e4e0a8de57fc6886cf56c056a05aa67b01d4356`.
- Primary: `the-code-learner` / `main` / app `cortex24b-gpu1` / planned endpoint `https://the-code-learner--cortex24b-gpu1-bridge.us-east.modal.run`, **not yet deployed**, first eligible billing cycle 2027-01. Scheduled primary SDK bootstrap uses only GitHub Actions for **deployment**, not GPU execution.
- Authenticating HTTPS calls use only Cloudflare-encrypted `MODAL_PROXY_TOKEN_ID_2` / `MODAL_PROXY_TOKEN_SECRET_2` (secondary) or unsuffixed names (primary). SDK deploy secrets do not leave GitHub/Cloudflare secrets.
- New D1 tables: `compute_modal_gpu_apps` (pinned endpoint, exact source and proof state) and `compute_modal_gpu_jobs` (exact source/recipe, requested hardware/duration, workspace chosen, USD reservation, provider receipt, result evidence). No secret contents are stored.

## Dynamic GPU API and allowed task

Modal `Function.with_options(gpu=spec, timeout=seconds, max_containers=1)` supports per-job GPU choice without deploying a function per GPU type. The GPU function and its private `ci/modal/private_gpu_canary.py` are fixed inside the SHA-pinned CORTEX image.

**Currently allowed actual task:** `cuda_driver_canary`, NOT arbitrary Python, training, model weights, user-supplied scripts, datasets or multi-node clusters. It must call the actual CUDA driver, enumerate and match all selected physical devices, allocate device memory and verify a 4096-byte host→GPU→host roundtrip per GPU. The result is a cryptographically attested original-source hardware proof. Training recipes can be added later with reviewed private source at a new immutable SHA; they cannot bypass this permit model.

Hardware allowlist: `T4`, `L4`, `A10`, `L40S`, `A100-80GB`, `H100` and `H200`; counts `1`, `2`, `4`, and `8` (eight only on H200). Actual provider capacity and account limits may reject a configuration; the allowlist is not a hardware-availability guarantee.

## Strict USD reservation

Rates were observed from [Modal published per-second pricing](https://modal.com/pricing) on 2026-12-07. They are **estimates, not guaranteed provider quotes**. Before execution, Cloudflare and the independently deployed Modal bridge compute and compare an upper reservation: `(GPU rate × GPU count + $0.000020 CPU/memory) × duration × 1.5 + $0.10`, plus 1 cent for JS/Decimal rounding. Job timeout 30–180 seconds, reservation **maximum $2.00/job**, global in-flight GPU concurrency **one**, and account-cycle billing plus all prior reservations **at most $23 of reported $30** (conservative $7 buffer). Positive billed cost, missing/older-than-six-hour monthly billing data, unverified Modal GPU app, incorrect SHA or wrong account => fail closed.

The Modal bridge independently validates GPU type/count, receipt source SHA, job ID, timestamp freshness (≤5 minutes), timeout and maximum reservation before calling `with_options`. A provider `UNCERTAIN` state **retains** its reservation and blocks another GPU job; it is never blindly retried.

Configure provider-side Modal workspace spending limits separately; Cloudflare software estimates cannot enforce the limit for other workspace users or jobs.

## D1 schema and administration

Run the idempotent `compute_modal_gpu_schema.sql` using account-authenticated `cloudflareAPI`. Never use public Worker HTTP. First deploy with Cloudflare `COMPUTE_MODAL_GPU_ENABLED=0`, verify the protected endpoint's `ping_gpu` and D1 `compute_modal_gpu_apps.verified=1`. Only then enable the independent GPU flag to permit one queued job. CPU, Kaggle and GPU flags and budgets are independent.

Example operator *read only*:

```sql
SELECT alias,app_url,approved_sha,enabled,verified,last_probe_ms,error_code
FROM compute_modal_gpu_apps ORDER BY alias;

SELECT job_id,state,workspace_alias,gpu_type,gpu_count,
       timeout_seconds,reserve_cost_cents,receipt_url,error_code,
       evidence_sha256,attempt_ms,finished_ms
FROM compute_modal_gpu_jobs ORDER BY created_ms DESC LIMIT 20;
```

Example allowed queued T4 canary, **only after real billing and app proof**; requires account-authenticated D1 permissions and a new unique job ID:

```sql
INSERT INTO compute_modal_gpu_jobs
(job_id,project_id,source_sha,source_path,kind,gpu_type,gpu_count,timeout_seconds,created_ms)
VALUES (?,?,?,?, 'cuda_driver_canary','T4',1,60,?);
```

Bind `[uniqueId, 'cortex-24b', exactApprovedGPUCommit, 'ci/modal/private_gpu_canary.py', Date.now()]`. The GPU scheduler chooses a workspace only at a single atomic reservation. Never duplicate a job; never pre-approve GPU based only on presence of Proxy Tokens.

## Receipt acceptance

An authenticated provider `fc-...` call receipt is only `SUBMITTED`. Cloudflare `pollGpuJobs` accepts `COMPLETE` only if physical CUDA driver memory roundtrip on all requested GPU devices matches the exact GPU family/count, deployment SHA and job ID; the independently recomputed SHA-256 proof matches; and the full result JSON is retained in D1 with its content hash. Any incorrect result is `FAILED` and never counts as physical CUDA PASS.

The first tiny T4 GPU proof uses job ID `cortex-gpu-modal-t4-20261207a`, cost envelope **13 US cents maximum reservation**, no forced runtime. It is not a model-quality or neural-training benchmark.

## Files

- Private CORTEX `ci/modal/private_gpu_canary.py` and `ci/modal/cortex_modal_gpu_bridge.py`, source branch `ci/modal-gpu-autonomy-20261207`.
- Modal GPU offline tests: `ci/modal/test_gpu_bridge_static.py`.
- Cloudflare dispatcher: `modal-gpu-compute.mjs`, tests `modal-gpu-compute.test.mjs`, Durable Object integration `worker.mjs`.
- Existing independent CPU bridge `modal-dual-bridge.mjs` and existing multi-repo [operating guide](MCP_MULTI_REPO.md).

**Do not overclaim:** the bridge's real GPU allocation proof is separate from previous Kaggle two-real-T4 neural EP2 tests. Packaging new original neural recipes for Modal is the next stage.
