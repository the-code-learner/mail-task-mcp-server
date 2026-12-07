# Compute MCP — multi-repository Kaggle & Modal orchestration

> **Operational guide; evidence checked 2026-12-07 14:07 UTC.** The previous URL pinned to commit `a488ff5128856958907653a410ffbe08938c6f23` is **immutable** and continues to show an older architecture. Use this document on the default branch or the active compute feature branch for current instructions. Recheck Cloudflare D1 before treating this snapshot as live state.

## Authentication contract

**Account-authenticated Cloudflare API/MCP ONLY.** Other AI agents must connect this authorized Cloudflare account with the `cloudflareAPI` MCP connector. No public job submit, status, admin or secret endpoint is exposed; Worker HTTP returns 404 and the `workers.dev` route is disabled. Being able to guess a Worker URL or D1 UUID grants no access. This is Cloudflare account-level authorization, **not** per-project RBAC.

The GitHub App adapter permits private-source reads **only** from `the-code-learner/CORTEX` at an approved immutable 40-hex commit, with `contents:read`. It uses a short-lived installation token and checks the Git blob SHA-1 for the retrieved Python source (maximum 128 KiB). GitHub App credentials and installation tokens never enter D1, Kaggle, Modal or notebook logs. **There is no public raw-GitHub fallback for CORTEX.**

Modal SDK credentials are not Modal HTTP Proxy Auth credentials. The SDK token pairs are only for deployment; the Worker uses encrypted `wk-` / `ws-` Proxy Tokens to call protected Modal endpoints. Never copy secrets to chat, GitHub source, notebooks or D1.

## Cloudflare resources

| Resource | Identifier / binding |
| --- | --- |
| Worker | `postmaster-v10-kaggle-autolaunch` |
| Last checked deployed Worker version | `7f4b1b71-d8d5-4530-91b6-bd4c83b0e1c0` (100%) |
| Compute queue D1 | `postmaster-compute-mcp` / `JOBS_DB` / `b364098a-920c-4349-ab1d-8f47f9472a86` |
| Shared Postmaster quota D1 | `postmaster-v10-kaggle-launches` / `RUN_DB` / `e5601388-b983-4cfa-8ff3-6b41ceb53fb8` |
| Scheduler | Existing SQLite `KaggleAlarmClock` Durable Object; about five-minute alarm polling, no public submission route |
| CORTEX project | `cortex-24b` → private `the-code-learner/CORTEX` |
| Approved pinned Modal source SHA | `9cc657ff52fe379447774bd824bed6c59b43ec93` |
| Private CPU canary in Modal image | `ci/modal/private_cpu_canary.py` |
| Generic source transfer | One `.py` script, <=128 KiB; **not** a multi-file 24B training checkout |

The compute project is enabled and currently has `allow_modal=1` and `max_modal_jobs=1`; the global budget likewise has `max_modal_jobs=1`. `COMPUTE_MODAL_ENABLED=1` enables strict account/source/billing checks. **Neither flag allows arbitrary Python, GPUs or 24B training.**

## Actual status at the evidence snapshot

| Check | Evidence and limitations |
| --- | --- |
| GitHub App private → Kaggle CPU | `cortex-private-app-cpu-20261207a` marked `COMPLETE` by the queue; check the underlying Kaggle output before claiming script-level assertions passed |
| Modal secondary Python SDK app | Deployed as `cortex-24b-modal-secondary`; the [GitHub Actions deployment](https://github.com/the-code-learner/CORTEX/actions/runs/47833733272) tested its private-source CPU canary |
| Modal secondary HTTPS Proxy Auth | `modal-secondary`: `bridge_verified=1`, `enabled=1` after granting the token access to Modal environment `main` |
| Secondary account billing | December 2026: `metered_cost_cents=1`, `billed_cost_cents=0`, `verified_available_credit_cents=2999` (calculated allowance estimate, **not a guaranteed billing cap**) |
| Modal primary | `modal-primary`: `enabled=0` and `bridge_verified=0`, ineligible until `2027-01`; December SDK deployment was rejected by the workspace spending limit |
| End-to-end Cloudflare → Modal CPU | `cortex-modal-cpu-20261207a` still `QUEUED`, no provider receipt, no confirmed execution at 14:07 UTC — **NOT a passing end-to-end job yet** |
| Modal GPU | **NOT IMPLEMENTED / NOT ENABLED** in either Python endpoint |
| Kaggle T4 | Existing independent quota-protected path; provider `COMPLETE` does not prove a specific CUDA assertion passed |

**Important code/deployment distinction:** The live Worker can lag behind feature-branch fixes. A 2026-12-07 change to avoid downloading private GitHub Python again for the already packaged Modal canary was committed to the compute branch, but this exact fix was **not verified deployed** when this snapshot was written. Consult the active Cloudflare version before declaring it live.

## Instructions for a second authorized AI agent

1. Connect the authorized `cloudflareAPI` MCP app. Use its account-authenticated D1 REST query action, **not Worker public HTTP**.
2. Select a registered or expressly authorized `project_id` matching `[a-z][a-z0-9-]{2,43}`, exact `owner/repo`, approved lowercase 40-hex commit and safe relative Python `.py` path. For **private** repositories, an explicit allowlisted credential integration is required; the existing CORTEX GitHub App cannot read arbitrary private repositories.
3. For a **new public** project, start with `enabled=1`, `allow_internet=0`, `max_kaggle_gpu_seconds=0`, `allow_modal=0` and `max_modal_jobs=0`. Do not alter global budgets to onboard a project.
4. Insert an idempotently named job (`job_id` matches the project ID pattern). For Kaggle CPU use `provider=kaggle`, `profile=cpu` and `planned_gpu_seconds=0`. `created_ms` and `not_before_ms` are Unix **milliseconds** (use `Date.now()`).
5. Read the D1 job state, then independently inspect provider output or a cryptographically checked canary result. **Never blindly retry an UNCERTAIN request.**

Example within an authorized `cloudflareAPI.execute` action:

```javascript
const db = 'b364098a-920c-4349-ab1d-8f47f9472a86';
const r = await cloudflare.request({
  method: 'POST',
  path: '/accounts/' + accountId + '/d1/database/' + db + '/query',
  body: { sql: 'SELECT project_id, github_repo, approved_sha, enabled, allow_modal, max_modal_jobs FROM compute_projects ORDER BY project_id' },
});
return {success:r.success, rows:r.result?.[0]?.results ?? []};
```

Parameter-bind values; **never interpolate untrusted strings into SQL**. Register a **new public** project:

```sql
INSERT INTO compute_projects
(project_id, github_repo, approved_sha, enabled, allow_internet,
 max_kaggle_gpu_seconds, allow_modal, max_modal_jobs, created_ms)
VALUES (?, ?, ?, 1, 0, 0, 0, 0, ?);
```

Bind `[projectId, githubRepo, exact40HexSha, Date.now()]`. Then queue a public pinned CPU Kaggle script:

```sql
INSERT INTO compute_jobs
(job_id, project_id, approved_sha, source_path, provider, profile,
 timeout_seconds, planned_gpu_seconds, created_ms, not_before_ms)
VALUES (?, ?, ?, ?, 'kaggle', 'cpu', 3600, 0, ?, ?);
```

Bind `[jobId, projectId, exact40HexSha, approvedPythonPath, Date.now(), Date.now()]`. Do not enqueue duplicate jobs or reuse a job ID.

Read-only operational queries:

```sql
SELECT job_id, project_id, provider, profile, state, reserved_gpu_seconds,
       receipt_url, receipt_version, error_code, attempt_ms, finished_ms
FROM compute_jobs ORDER BY created_ms DESC LIMIT 20;

SELECT alias, enabled, bridge_verified, eligible_from_cycle,
       usage_cycle, usage_checked_ms, metered_cost_cents,
       billed_cost_cents, verified_available_credit_cents, last_probe_error
FROM compute_modal_workspaces ORDER BY priority DESC;

SELECT id, max_kaggle_gpu_seconds, max_modal_jobs
FROM compute_global_budget WHERE id=1;
```

## Shared quotas and provider admission

### Kaggle

For `profile=t4`, approved `planned_gpu_seconds` must equal `timeout_seconds` (maximum 21600 seconds per job), and the project needs an explicit GPU allowance. The dispatcher reserves GPU time in both the project/job D1 ledger and Postmaster `RUN_DB.kaggle_launches`. All repositories share the same **30-hour** Kaggle budget. Uncertain provider submissions retain their reservations and are not automatically retried.

### Modal (CPU-only, two independent workspaces)

The only approved Modal job presently uses `provider='modal'`, `profile='remote'`, `planned_gpu_seconds=0`, exact source SHA `9cc657ff52fe379447774bd824bed6c59b43ec93` and source path `ci/modal/private_cpu_canary.py`. Its serialized payload must exactly match `{"op":"submit_cpu_canary"}` and its endpoint must match a pinned workspace route. **No arbitrary source upload, GPU or generic workload is supported.**

| Registry alias | Workspace | HTTPS proxy token bindings | Earliest eligible cycle |
| --- | --- | --- | --- |
| `modal-secondary` | `andanotheroneandanotherone` | `MODAL_PROXY_TOKEN_ID_2` / `MODAL_PROXY_TOKEN_SECRET_2` | `2026-12` |
| `modal-primary` | `the-code-learner` | `MODAL_PROXY_TOKEN_ID` / `MODAL_PROXY_TOKEN_SECRET` | `2027-01` |

The Modal Python SDK credentials `MODAL_TOKEN_ID` / `MODAL_TOKEN_SECRET` (primary) and `MODAL_TOKEN_ID_2` / `MODAL_TOKEN_SECRET_2` (secondary) belong to the separate **deployment** path. Proxy Tokens must be authorized for each workspace's existing `main` environment.

The dual router prefers the **primary** only after its app is actually deployed, authenticated, and separately checked for the **new** monthly billing cycle; otherwise it may use the eligible **secondary** workspace. Credits and quota counters are never combined or transferred. Fail-closed checks cover stale/missing billing, unauthorized Proxy Token, wrong deployment SHA, positive billed cost and conservative metered-cost allowance below $25 of the reported $30/month with a $5 buffer. These software gates are **not a substitute for provider-side spending limits**.

The primary app's GitHub Actions workflow is scheduled monthly for **03:17 UTC on day 1**, starting with the January 2027 eligible cycle. Actions are used for **deployment only**, not recurring job execution. The primary Modal endpoint in D1 is currently an intended deployment target, **not** proof that the primary app exists. Its December deployment failed because the primary workspace hit its spend limit.

### Job state and result semantics

`QUEUED` → `RESERVED` → `SUBMITTED` / `RUNNING` → `COMPLETE` or `FAILED`. Other states are `BLOCKED` and `UNCERTAIN`. An `UNCERTAIN` submission might have been accepted by the provider but lack a durable receipt: **never automatically retry**.

A Modal `fc-...` call receipt means submitted, not completed. The polling route checks the exact workspace and call ID, immutable deployed SHA, CPU-only proof fields, and a Python-generated SHA-256 proof before accepting `COMPLETE`. The private CPU canary proves only CPU execution of pinned private code — **not a CUDA run or completed CORTEX-24B training**. A training-capable GPU bridge, multi-file inputs, checkpoints, persistent artifacts and verified usage reservations are still missing.

## Implementation and runbooks

**The live compute modules have been deployed from a feature branch; the default branch may not yet include their implementation.** Inspect the active Cloudflare Worker version as well as:

- [Worker Durable Object entrypoint](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/worker.mjs)
- [Multi-repository compute dispatcher](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/compute-mcp.mjs)
- [CORTEX private GitHub App adapter](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/github-app-source.mjs)
- [Dual Modal CPU router and billing checks](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/modal-dual-bridge.mjs)
- [GitHub App setup guide](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/PRIVATE_GITHUB_APP_SETUP.md)
- [Modal second workspace runbook](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/MODAL_SECOND_WORKSPACE.md)
- [Private CORTEX Modal Python endpoint](https://github.com/the-code-learner/CORTEX/blob/main/ci/modal/cortex_modal_bridge.py)
- [CORTEX deployment runbook](https://github.com/the-code-learner/CORTEX/blob/main/ci/modal/README.md)

Historical SHA-pinned documents remain valid historical snapshots, **not the source of truth for live availability**.

## Live compute continuation — 2026-12-07 14:25 UTC

This section supersedes earlier `2026-12-07 14:07 UTC` snapshot rows where a Modal CPU job was still QUEUED.

- **Actual Modal CPU end-to-end: PASS.** `cortex-modal-cpu-20261207a` reached `COMPLETE` in authenticated Cloudflare D1 with exact private CORTEX SHA, trusted provider receipt `modal:call:modal-secondary:fc-01M98DTKMEZ1M9QDGARYXHZN73` and independently checked SHA-256 CPU proof. **No CUDA/GPU or 24B training** was performed.
- **Worker v37**, ID `8b0a880f-7a7e-4a92-b896-e2652b7f5880`, deployed 100%, includes the Modal prepackaged-source fix, all previous private GitHub/Kaggle/Modal quota bindings, and the original **Kaggle 2×T4 EP2 CPU-offload proof read-only collector**. The collector does not submit/restart a notebook, request GPU or trigger GitHub Actions.
- Kaggle existing notebook identity `itsameeee/cortex-ep2-t4x2-cpu-offload-47692803180-1`, original CORTEX SHA `3d499885ace4243f7b6d1188998c52cbadbb22de`. Account-authenticated D1 proof ledger `compute_external_kaggle_proofs` stores exact source/provider identity, status and (only after strict validation) a signed JSON report digest. See [EP2 monitor operator runbook](ORIGINAL_EP2_KAGGLE_READONLY.md), [idempotent D1 schema](compute_external_kaggle_proofs.sql) and [9/9 offline admission tests](kaggle-original-ep2-readonly.test.mjs).
- **At initial monitor registration:** `state=WAITING` indicates *not yet polled*, **not** Kaggle's phase and **not** physical CUDA PASS. A provider `COMPLETE` without the complete two-real-T4/NCCL/original mHC3/KDA/TopK/AdamW offload source proof is `PROVIDER_COMPLETE_UNVERIFIED`. Never duplicate the already-submitted notebook.
- The advanced original CORTEX research source and evidence are on stacked private research branches (not necessarily main): [research handoff](https://github.com/the-code-learner/CORTEX/blob/research/av-exact-sync-audio-video-cpu-20261206/docs/CORE_CLOUDFLARE_MODAL_KAGGLE_ORIGINAL_EP2_HANDOFF_20261207.md). Full 24.03B original 8-H200 partial training/checkpoint evidence is separate from the pending Tiny EP2 2-T4 job.

Use the read-only evidence query below. GPU evidence is **only** accepted in state `GPU_PROOF_VERIFIED`:

```sql
SELECT proof_id,state,provider_phase,last_checked_ms,error_code,
       evidence_sha256,
       CASE WHEN evidence_json IS NULL THEN 0
            ELSE length(evidence_json) END evidence_bytes
FROM compute_external_kaggle_proofs
WHERE proof_id='original-ep2-cpu-offload-47692803180-1';
```

**No change** to Kaggle 30h shared quota semantics, Modal CPU-only admission, or provider spending limits.

## Physical CUDA original Tiny EP2 Kaggle proof — 2026-12-07 14:37 UTC (LATEST)

**GPU_PROOF_VERIFIED: PASS.** The **existing** private Kaggle notebook `itsameeee/cortex-ep2-t4x2-cpu-offload-47692803180-1`, submitted exactly once on 2026-12-06, reached provider `COMPLETE` and the independently source-bound Cloudflare evidence validator accepted its actual result. **No second notebook was pushed** and the read-only collector reserved zero new GPU seconds.

- Exact original CORTEX source SHA `3d499885ace4243f7b6d1188998c52cbadbb22de`; real two `Tesla T4` devices, CUDA/NCCL, PyTorch `2.11.0+cu130`, `pytest_returncode=0`. Original Tiny **mHC3 + KDA + compressed TopK + EP2**, 32 global experts, 16 disjoint owners on each rank.
- Per-rank physical CPU AdamW master/moment offload: `147456` CPU master weight bytes, `295168` moment bytes, `147456` gradient-to-CPU and `147456` CPU-weight-to-GPU logical transfer bytes, one optimizer step per rank. Mean-gradient, dense AdamW and recurrent cache parity all passed their source-bound checks.
- Heldout loss for **this Tiny test only** `5.562228202819824`; this is **not** a trained 24.03B model, 4-GPU FSDP2, full model convergence or a 24B checkpoint.
- Cloudflare `JOBS_DB.compute_external_kaggle_proofs` row `original-ep2-cpu-offload-47692803180-1` contains `state=GPU_PROOF_VERIFIED`, `provider_phase=COMPLETE`, 8,705 exact report JSON bytes and SHA-256 `5c4f6474bdbd68d8f8d4a6f950d6932da552774c97abaa96972c4316f31f7c00`.
- [Complete original validated Kaggle report, private CORTEX research branch](https://github.com/the-code-learner/CORTEX/blob/research/av-exact-sync-audio-video-cpu-20261206/research_results/core_original_EP2_KAGGLE_two_physical_T4_CPU_AdamW_offload_verified_20261207.json). Its GitHub file content was separately rehashed and matched the D1 evidence SHA-256.
- Worker **v39** `0d32dc3c-1b0b-4d47-aa28-25deef665f44`, 100% deployed, allowlists only Kaggle's exact HTTPS `www.kaggleusercontent.com` notebook-output origin; no bearer is forwarded to downloaded files, no redirects allowed. The collector's security/proof suite passes **11/11 offline cases**.
- The previous `WAITING`, `UNKNOWN` (host diagnosis), provider-only `COMPLETE` and Pending snapshots remain correct **historical** observations, but the newer actual full report supersedes them. **Next** original CUDA test: source-exact shared FSDP2/Tiny neural checkpoint/restart with EP2 CPU AdamW on two physical ranks, distinct from the present one-step EP2 proof.

See [read-only monitor runbook](ORIGINAL_EP2_KAGGLE_READONLY.md), [idempotent D1 schema](compute_external_kaggle_proofs.sql) and [CORTEX private full handoff](https://github.com/the-code-learner/CORTEX/blob/research/av-exact-sync-audio-video-cpu-20261206/docs/CORE_CLOUDFLARE_MODAL_KAGGLE_ORIGINAL_EP2_HANDOFF_20261207.md).


## Autonomous Modal GPU hardware acceptance — 2026-12-07 15:09 UTC

**Update to the older CPU-only and GPU-pending snapshots above.** A separate private CORTEX **dynamic Modal GPU** application is now deployed in secondary workspace `andanotheroneandanotherone` as `cortex24b-gpu2`, with user-accepted Modal Proxy Auth on existing `main` environment, immutable CORTEX source `1e4e0a8de57fc6886cf56c056a05aa67b01d4356`, and a private CUDA-driver-memory check. The secondary app was deployed by [GitHub Action 47847288823](https://github.com/the-code-learner/CORTEX/actions/runs/47847288823) (deployment only, **zero GPU started from GitHub Actions**). The future primary counterpart `cortex24b-gpu1` is gated until independently verified 2027-01 billing and deployment.

**Real first physical Modal T4 PASS:** `cortex-gpu-modal-t4-20261207a`, requested `T4×1`, max 60s, **13-cent USD budget reservation**, finished `2026-12-07T15:07:21.741Z`. D1 `compute_modal_gpu_jobs.state=COMPLETE` and receipt `modal:gpu:modal-secondary:fc-01M98GDSGK6WKBVRNADG5B06NY` were validated. The CUDA driver really initialized NVIDIA Tesla T4 (15,651,373,056 bytes reported VRAM; CUDA driver version 13050), created a device context, allocated memory and verified a deterministic **4096-byte host→GPU→host transfer**. Independent checks of the D1 report SHA-256, source-/device-bound proof digest and memory data all passed. Exact full report: [private CORTEX original GPU evidence](https://github.com/the-code-learner/CORTEX/blob/main/research_results/core_MODAL_secondary_physical_T4_cuda_driver_20261207.json), separately rehashed from GitHub; report SHA-256 `610fbc20c7057e1fd8b2b920c9088a1cc4bd00c95c4220c68ce58d8e036fd74b`. **This proves Modal GPU hardware transport, NOT any original neural architecture training.**

The real first GPU status poll exposed a transient `FunctionCall.get(timeout=0)` failure: initial `FAILED` was provisional, because SDK read-only examination of the **same receipt** returned a completed structured CUDA result. No second GPU call, no second reservation, and no retry; D1 records a manual reclassification event. Worker **v42** fixed the early-terminal classification, and v43 `62e5ec24-99e7-44b1-bd6c-04d8b5bb8f57` added faster **60s polling only when GPU jobs remain active** (otherwise original 5-minute alarm). Both retain existing Postmaster/Kaggle/Modal CPU functionality.

**Available GPU profile-selection catalog (subject to Modal availability, not a promise):** T4, L4, A10, L40S, A100-80GB, H100 and H200; 1, 2, 4 or 8 cards (eight only H200). Python SDK `Function.with_options(gpu=spec)` selects these per job. Current job type remains **fixed source-pinned `cuda_driver_canary` ONLY**, no raw Python or 24B training. A planned GPU estimate is reserved with 150% safety factor plus buffer, ≤$2/job, one global in-flight GPU job and cumulative metered + software reservations ≤$23 of reported $30/month; first actual credit must be confirmed from fresh Modal billing and provider-side spend limits. `UNCERTAIN` jobs are not retried. Two independent later test jobs were queued after first PASS: `cortex-gpu-modal-t4x2-20261207b` (2×T4, multi-device allocation) and `cortex-gpu-modal-l4-20261207c` (L4 substitution), **not yet verified at this snapshot**.

Implementation deployed from compute feature branch (not merged into Postmaster main):
[dynamic GPU orchestrator](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/modal-gpu-compute.mjs),
[GPU runbook](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/MODAL_GPU_DYNAMIC_RUNBOOK.md),
[USD schema](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/compute_modal_gpu_schema.sql).
The Cloudflare GPU dispatcher passed **14/14 offline security/receipt/billing tests**. CORTEX's own GPU Python bridge and hardware probe are included in [merged CORTEX PR #283](https://github.com/the-code-learner/CORTEX/pull/283).

**Operations: never mistake deployed or queued hardware tests for physical CUDA PASS, and never conflate the new GPU canary with full CORTEX-24B model training or the distinct Kaggle native Tiny EP2 neural evidence.**

## General Modal Workbench activation — 2026-12-07 16:12 UTC (verified Cloudflare account)

This supersedes the older fixed `cuda_driver_canary`-only statement **for the separate Workbench**; the original GPU canary and neural dispatchers retain their own schemas and receipt history.

- **Live Postmaster Worker version:** `edd38ff4-7967-4b48-8b4c-b19ee18085fc` at 100%, with `COMPUTE_MODAL_WORKBENCH_ENABLED=1`. Its settings PATCH explicitly retained the `KaggleAlarmClock` sqlite Durable Object export and inherited all 21 other bindings including encrypted secrets and D1. The existing CPU/GPU/neural switches remain unchanged.
- **Verified private secondary Workbench:** `compute_modal_workbench_apps.modal-secondary` has `enabled=1`, `verified=1`, `error_code=NULL`, source-pinned to CORTEX `6d85d9d9675b8b5bf162fc78b619f84745cf3d46`. This was checked by Cloudflare's own **authenticated** Modal Proxy Token ping: SDK credentials are not HTTP Proxy Tokens.
- **Python capabilities packaged:** source-pinned reviewed CORTEX Python, pytest, torchrun; per-job CPU/GPU/count, RAM, duration, argv and allowlisted environment; persistent Modal Volumes for dataset/artifact/checkpoint output. This is a general single-node source-snapshot workbench, **not arbitrary uploaded code, multi-node training, or proof of a completed CORTEX-24B run**.
- **Safety:** no public Worker submit route; exact source and spec SHA, authenticated Proxy Token, atomic monthly D1 cost reservation, per-workspace billing freshness, no charged account, provider-side spending limit, no auto retry of `UNCERTAIN`. Live Workbench max parallel is still 1 and cycle software budget 2300 cents; these are operational caps, not Modal SDK hardware constraints.
- **First CPU smoke job:** `cortex-run-cpu-validation-dec07b`, `ci/modal/workbench_smoke.py`, 1 CPU, 2 GiB, 300s, 3 AdamW steps, and checkpoint to Modal Volume. At initial submission it was `QUEUED`, **not** a completed CPU or GPU proof. Prior duplicate queued records were removed before dispatch.
- **GitHub SDK verification distinction:** a GitHub `modal curl` diagnostic returned HTTP 401 because SDK tokens cannot access an endpoint requiring HTTP Proxy Auth. The misleading check was replaced by a read-only SDK-discovery workflow in CORTEX commit [e06cea5](https://github.com/the-code-learner/CORTEX/commit/e06cea541e4cfd42753dfb5da969c58f35cc773c). The Cloudflare authenticated D1 app probe is the source of truth for Workbench endpoint identity and immutable SHA.

Check live state, not the snapshot:

```sql
SELECT job_id,state,workspace_alias,reserve_cost_cents,error_code,
       receipt_url,evidence_sha256,finished_ms
FROM compute_modal_workbench_jobs ORDER BY created_ms DESC LIMIT 10;
SELECT alias,enabled,verified,approved_sha,last_probe_ms,error_code,
       max_parallel_jobs,cycle_budget_cents FROM compute_modal_workbench_apps;
```

The first CPU checkpoint proof must reach `COMPLETE` with verified report SHA-256 before claiming operational training/checkpoint persistence. Verify GPU torchrun and resume separately afterward.

### First live Workbench CPU proof — 2026-12-07 16:16 UTC

The account-authenticated D1 Workbench ledger now records **`cortex-run-cpu-validation-dec07b` COMPLETE**, source SHA `6d85d9d9675b8b5bf162fc78b619f84745cf3d46`, provider receipt `modal:workbench:modal-secondary:fc-01M98MM67D3NNKH6Z19R8PBVAP`, 13-cent software reservation and result SHA-256 `e35de19633ffec1ca797438d65edcb96ad4a17440c06546b83fea833e04eded0`. Independent rehash of the exact 1161 D1 JSON bytes matched the stored SHA; the in-Worker source/spec and Python-generated proof checks also passed. No GPU was requested.

The real 5.442-second subprocess returned 0 after 3 PyTorch AdamW smoke steps. The Modal Volume report lists `checkpoints/tiny-adamw-state.pt` (10,617 bytes, SHA-256 `c9ccbf2ef250b47ce8655fbe467bc4c2c970a6bb106c0685599af1605a9eb0ef`), `metrics.json` (552 bytes) and `combined.log` (555 bytes). A second **read-only independent Modal SDK Volume rehash** is provided by [CORTEX workflow](https://github.com/the-code-learner/CORTEX/blob/main/.github/workflows/modal-workbench-cpu-volume-proof.yml); check its actual run result before claiming that additional independent storage check passed.

A separate original-source `torchrun` 2×T4 job `cortex-run-t4x2-torchrun-dec07a` has been queued through the same authenticated Cloudflare D1 mechanism. At registration it was `QUEUED`, not a GPU PASS. Never duplicate/retry its provider call or equate queued with completed. Resume and distributed-NCCL evidence remain separate validation gates.

### Independent CPU storage validation and parallel CPU admission

[CORTEX GitHub Action 47864844089](https://github.com/the-code-learner/CORTEX/actions/runs/47864844089) completed **SUCCESS** using the secondary workspace's existing Modal SDK token, performing read-only `Volume.read_file()` on the actual committed CPU files. It independently rehashed the 10,617-byte AdamW checkpoint, 552-byte metrics JSON and 555-byte log against the Cloudflare report; the metrics source SHA, job ID, 3 training steps and CPU-only claim all passed. It did **not** create any Modal job/GPU or modify Volumes. This upgrades checkpoint persistence from provider-reported to independently confirmed.

The secondary Workbench D1 `max_parallel_jobs` setting was increased from **1 to 4** after account/bridge/billing preconditions passed. Individual USD reservations, the existing conservative cycle budget, receipt-based admission, and the separate global one-active-GPU safety gate remain enforced. This permits CPU concurrency without alleging that multi-GPU concurrency or 24B training have been validated.

### Cross-job checkpoint resume and 2-T4 job admission

`cortex-run-cpu-resume-dec07a` resumed from the first CPU job's persistent `/mnt/cortex-artifacts/jobs/cortex-run-cpu-validation-dec07b/checkpoints/tiny-adamw-state.pt`. Cloudflare D1 recorded `COMPLETE`, Python return code 0, 4.891 seconds, SHA-256 `2374868bf1d934a15e87ebb8c97fab35e984bf25ae4de207cd36d89d263a889d` over the exact stored structured report (independently rehashed). The second job emitted a new 10,617-byte checkpoint with SHA-256 `e4916307ae58a175bc96c8f95e5eefe46757475fffc0860a6389c320f6397008`, plus logs and metrics; an independent read-only Volume verification of the **actual metrics** and cumulative five steps is covered by the updated [CORTEX CPU Volume workflow](https://github.com/the-code-learner/CORTEX/blob/main/.github/workflows/modal-workbench-cpu-volume-proof.yml). Check its workflow run result before claiming that additional Volume proof passed.

`cortex-run-t4x2-torchrun-dec07a` was independently admitted with a 48-cent software reservation and original Modal receipt `modal:workbench:modal-secondary:fc-01M98MZJZAF4FRM405SPAFCNNV`, while the CPU resume job had a separate 13-cent reservation and receipt. Cloudflare held `SUBMITTED` for the T4×2 run at this snapshot; **do not claim a GPU/NCCL result until physical CUDA evidence is verified**. A [read-only existing-receipt diagnostic](https://github.com/the-code-learner/CORTEX/blob/main/.github/workflows/modal-workbench-existing-call-readonly.yml) can inspect these exact provider receipts without creating jobs.

### Bridge completion boundary and GPU reader diagnostic — 2026-12-07 18:01 UTC

The **Cloudflare → Proxy-Auth Modal Workbench bridge is operational for approved Python workloads**: deployed Worker v48, authenticated immutable source ping, budget admission, verified provider receipts, real CPU PyTorch checkpoint, independent Modal Volume read and separate CPU resume all passed. It is suitable as the default transport/control plane for ongoing CORTEX research; do not hold up CORTEX model engineering waiting for all optional hardware profiles or the January primary workspace. Dynamic GPU hardware **selection** already passed the separate T4×1, T4×2 and L4×1 CUDA canaries.

The first general `torchrun` T4×2 original receipt `fc-01M98MZJZAF4FRM405SPAFCNNV` remained `SUBMITTED` in D1 at this snapshot and is **NOT an accepted NCCL training proof**. A read-only Modal SDK receipt inspection ([run 47885599804](https://github.com/the-code-learner/CORTEX/actions/runs/47885599804)) found `modal.exception.DeserializationError` with exact categorical reason `the 'torch' module is not available in the local environment`; the same SDK client retrieved the CPU resume receipt correctly. This is a **client-side diagnostic unpickling dependency**, not evidence that the Cloudflare Proxy Auth or job-admission transport failed. A second no-submit diagnostic installs CPU PyTorch in the SDK reader to decode the *same* original call, without scheduling any GPU retry. Keep the reservation and immutable original receipt until its real status is proven.

Operational definition of **bridge complete**: authentication, version-pinned execution, source/spec attestation, dynamic resource submission, budget reservations, safe receipt tracking and cross-job artifact persistence. **Separate CORTEX runtime validation** remains necessary for PyTorch torchrun/NCCL, FSDP2, native EP2 and full 24B neural quality. No multi-node or arbitrary source-upload claim is made. Conservative `cycle_budget_cents=2300` and global GPU concurrency safeguards are still explicit policy limits, not Modal-imposed SDK limits; change only against verified billing and provider-side controls.

### Final original GPU receipt reconciliation and control-plane deserializer fix

The **same original** `cortex-run-t4x2-torchrun-dec07a` Modal call `fc-01M98MZJZAF4FRM405SPAFCNNV` was retrieved on 2026-12-07 using read-only authenticated SDK with CPU-only torch installed in the **reader**. It returned true `COMPLETE`, `return_code=0`, original source SHA `6d85d9d9675b8b5bf162fc78b619f84745cf3d46`, two real `Tesla T4` devices, torch CUDA `2.9.1+cu128`, physical tensor roundtrip and persisted original checkpoint/log/metrics. The structured original report's independent source/spec/proof SHA-256 validation succeeded. The exact original D1 record was reconciled (no retry or new GPU call) to `COMPLETE` with evidence SHA-256 `761c3e1dcfbd63e227f395558b72a35caf3700c52e0b9b11f5538678b76e3ce5` and an explicit `compute_modal_workbench_events` audit row. Original 48-cent reservation was retained.

**Root cause of stale SUBMITTED:** protected Modal control image lacked a torch import dependency to deserialize torch-containing result/exception objects. CORTEX commit [ae15b1a](https://github.com/the-code-learner/CORTEX/commit/ae15b1a6d985ec81e06bfc68bf72d5d8b978e113) adds a CPU-only `torch==2.9.1` wheel to the protected FastAPI/control image; GitHub [deployment run 47885996333](https://github.com/the-code-learner/CORTEX/actions/runs/47885996333) completed successfully, no GPU spawned. The Workbench `modal-secondary` D1 approved SHA was moved to `ae15b1a6d985ec81e06bfc68bf72d5d8b978e113`, with `enabled=0, verified=0, last_probe_ms=NULL` until the next **authenticated Cloudflare Worker probe** confirms the new exact app identity. Do not mark the new source ready before `enabled=1,verified=1` is actually observed. This is safe fail-closed rotation, not removal of credential access.

The read-only [independent CORTEX Volume test](https://github.com/the-code-learner/CORTEX/blob/main/.github/workflows/modal-workbench-cpu-volume-proof.yml) now checks the true two-T4 `torchrun` source metrics (`world_size=2`, `nccl=true`, `AdamW`, 2 steps, no resume) as well as file SHA-256. Wait for its **successful actual Action run** before calling this additional independent Volume/NCCL validation passed. Neither the original T4×2 test nor the new diagnosis trained the full 24B model.

### Workbench 2×T4 final independent physical NCCL/Volume PASS and verified redeploy

CORTEX independent [Modal Volume read-only workflow 47886370782](https://github.com/the-code-learner/CORTEX/actions/runs/47886370782) finished **SUCCESS**. It re-read the *original* 2×Tesla T4 checkpoint (10,745 bytes, SHA-256 `324cf6b7f4d9ae4f8aa0d14205094b55b71865e93bd1f24923bb4bc25d7e6d88`), metrics (549 bytes, `cd74c890d50e6d8f4a7af20bcac594907ec5c2c6c6958ab8d7e5778e36a5a052`) and log (809 bytes, `b0c0a86748ebd2ee4be0a427756e53401f54d007663d77a04a4254f3d969158a`) from the persistent Volume. The metrics assert `world_size=2`, `gpu_count=2`, `cuda=true`, `nccl=true`, `optimizer=AdamW`, `steps_completed=2`, and no resume. This is **physical Tiny torchrun+NCCL success**, not 24B training.

The corrected protected Modal control image deployed successfully from CORTEX SHA `ae15b1a6d985ec81e06bfc68bf72d5d8b978e113`, and the Cloudflare Worker independently re-probed this **exact new SHA**, restoring D1 `modal-secondary.enabled=1,verified=1,error_code=NULL`, retaining 4-job workbench concurrency and the original budget cap. Thus the original stuck GPU receipt is reconciled, future status reads have the CPU torch dependency, and the general Cloudflare→Modal transport is **operationally complete** for CORTEX experiments within supported single-node resource and credit limits. The primary Modal workspace remains gated until its own billing-cycle reset and verification.
