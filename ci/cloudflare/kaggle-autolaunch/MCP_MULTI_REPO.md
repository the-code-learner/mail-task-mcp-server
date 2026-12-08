# Compute MCP — multi-repository Kaggle & Modal orchestration

> **CURRENT OPERATING GUIDE — verified against live Cloudflare API/D1 on 2026-12-08.** Last observed Worker deployment: 2026-12-08 **19:05:58 UTC**, version `206ed90b-7ddb-4fb7-b0ff-4efe78d06ad0` (100%). All SHA, budget and provider facts below are **dated observations**, not permanent availability promises. **Read the live ledgers before every submission.** The previous 2026-12-07 guide, including historical CPU-only statements and Action deployment links, is preserved at [MCP_MULTI_REPO_HISTORY_20261207.md](MCP_MULTI_REPO_HISTORY_20261207.md).

## 1. Which compute path should an authorized agent use?

| Path | Current capability | Source and approval boundary | How to prove completion |
| --- | --- | --- | --- |
| **Kaggle CPU** | Execute an approved, immutable **single Python file**; CPU does not reserve the 30-hour GPU ledger | For private CORTEX sources, allowlisted GitHub App, exact project SHA and Git blob, `.py` ≤128 KiB; a complete private repository checkout is **not** provided | Check Kaggle notebook output and source-bound pytest/receipt, **not** only `compute_jobs.COMPLETE` |
| **Kaggle T4** | Reserved, quota-protected T4 GPU jobs; earlier separate physical **2×T4 EP2/NCCL** proof verified | Same exact source/adapter boundary; approved GPU allowance and quote before launch | Provider results and, when supported, `compute_external_kaggle_proofs.GPU_PROOF_VERIFIED` or a verified job-specific CUDA proof |
| **Modal Workbench** | **Operational general source-pinned** `python`, `pytest`, `torchrun` on CPU or selected GPU(s); persistent artifacts/dataset volumes | A **whole reviewed CORTEX source tree is baked into the Modal image** at the Workbench's own immutable SHA. Existing safe Python entrypoints and bounded args only; no uploaded arbitrary Python and no automatic new-main checkout | `compute_modal_workbench_jobs` `COMPLETE` **plus non-null validated evidence hash** and the exact source SHA/entrypoint/provider receipt |
| **Modal dynamic GPU canary** | Fixed source-pinned CUDA driver/hardware probes, physically verified | Separate `compute_modal_gpu_apps` image and `compute_modal_gpu_jobs` contract. **Not a general neural trainer** | Source/device-bound hardware proof and checked receipt |
| **Modal neural recipes** | Separate approved, predefined neural experiments; specialized lane | `compute_modal_neural_apps` and `compute_modal_neural_jobs`, each with its own image SHA and recipe restrictions | Check recipe-specific provider output and evidence; queue state alone is not a training pass |
| **Legacy Modal CPU canary** | Historical single private-source CPU smoke | `compute_jobs` provider `modal` / profile `remote` and fixed canary operation; different from Workbench | Receipt plus checked CPU proof |

**Important:** earlier sections saying *“Modal GPU NOT IMPLEMENTED”*, *“Modal supports only CPU canary”* or *“only fixed cuda_driver_canary jobs exist”* are **no longer correct as blanket statements**. The fixed driver canary still exists **in its separate lane**; the general source-pinned Workbench is operational alongside it.

**Project policy for CORTEX:** do not run, dispatch or use **GitHub Actions** for development, CI or deployment. Use the existing authenticated Cloudflare control plane, Kaggle notebooks or manually authorized Modal Python SDK/deployment path instead. Historical Action URLs in the archived guide document past events; they are **not current instructions**. Never launch jobs simply because a worker has an available GPU.

## 2. Authentication, isolation and source handling

**Use the account-authenticated `cloudflareAPI` MCP connector.** No public job submit, queue administration, status, secrets or source-loading endpoint is authorized: the Worker does not expose a public orchestration interface and `workers.dev` is disabled. Authentication is Cloudflare **account-level**, **not per-project RBAC**; an authorized agent must still validate `project_id`, registered `owner/repo`, immutable SHA, source path, billing and quota policy.

The GitHub App adapter reads **private** Python sources from `the-code-learner/CORTEX` only at the registered and approved immutable 40-hex source SHA. It verifies source Git blob SHA-1, caps input to 128 KiB, and uses short-lived installation credentials. There is **no public raw-GitHub fallback** for private CORTEX. Other private repositories require their **own explicit credential allowlist**; registering a new project in D1 does not grant GitHub App access.

The general Workbench is different: its Docker/Modal image already contains a **reviewed full directory tree** from an approved SHA (paths include `ci/modal`, `cortex`, `training`, `tests`, `scripts`). A new source commit is **not** available there merely because `compute_projects.approved_sha` changes. Redeploy a reviewed image via the authorized Modal SDK path and verify the resulting deployment SHA before claiming source-exact CI.

Modal SDK deployment tokens and Modal Proxy Auth `wk-` / `ws-` tokens are **different credentials**. The latter protect the HTTPS bridge. Never put either tokens, GitHub App private credentials, passwords or installation tokens in notebooks, SQL rows, source files, screenshots or chat.

## 3. Live Cloudflare resources and source pins

| Resource | Current identity / ledger |
| --- | --- |
| Worker | `postmaster-v10-kaggle-autolaunch` |
| Live deployed version | `206ed90b-7ddb-4fb7-b0ff-4efe78d06ad0`, 100%, deployment `7ce74f10-1b23-4858-8edd-1aafb3d152ae` |
| Compute queue D1 | `postmaster-compute-mcp` / binding `JOBS_DB` / `b364098a-920c-4349-ab1d-8f47f9472a86` |
| Shared Postmaster launch D1 | `postmaster-v10-kaggle-launches` / `RUN_DB` / `e5601388-b983-4cfa-8ff3-6b41ceb53fb8` |
| Scheduler | Existing `KaggleAlarmClock` Durable Object; normally polls around every five minutes, with special shorter checks for active GPU jobs |
| Main compute project | `cortex-24b` → private `the-code-learner/CORTEX`; currently `enabled=1` and Kaggle source `approved_sha=126cb20122df832ea97f89d6bebb1db2b9c31b59` |
| **Modal Workbench secondary** | `modal-secondary`: `enabled=1`, `verified=1`, **baked/approved SHA `ae15b1a6d985ec81e06bfc68bf72d5d8b978e113`**, configured `max_parallel_jobs=4` |
| **Modal Workbench primary** | `modal-primary`: `enabled=0`, `verified=0`, eligible no earlier than `2027-01`; **not available** |
| Modal GPU canary secondary image | Separate approved SHA `1e4e0a8de57fc6886cf56c056a05aa67b01d4356` |
| Modal neural recipe secondary image | Separate approved SHA `0ddc9707c615d18f8155e567e3dd319facec40b0` |
| CORTEX `main` at this inspection | `7e33cefb1ac083bd453c0ab47ebd43b6526be52f` |

**These source SHAs are deliberately different.** The registered Kaggle single-file project SHA (now intentionally **behind newest main** while a source-pinned T4×2 test is in flight), each older Workbench baked tree, GPU canary/recipe source and historical compute job source are **not interchangeable**. Historical validation of `ae15b1a6...` cannot be cited as CI on newer `7e33cef...` or any other untested model commit. Likewise, an 8/12-hour-old Workbench image cannot run newly introduced mHC/CSA2 files until the image is rebuilt and reverified.

Current project `cortex-24b` has `allow_modal=1`, legacy `max_modal_jobs=1` and `max_kaggle_gpu_seconds=3600` (project reservation cap raised within unchanged 108000-second global maximum for a source-bound T4×2 test). The **global** Kaggle limit is `108000` GPU seconds (30 hours) and legacy `compute_global_budget.max_modal_jobs=1`. The Workbench's configured `max_parallel_jobs=4` is an **app ceiling, not a guarantee of four simultaneous admissions**; separate workspace cost, approved-source and dispatcher constraints still apply. Do not equate any configured maximum with remaining provider quota.

For the secondary Modal workspace, last observed December 2026 billing was `metered_cost_cents=25`, `billed_cost_cents=0` and `verified_available_credit_cents=2975`. These are **ledger estimates**, not guaranteed credits, fresh provider balances or spend-limit substitutes. The Workbench account's configured cycle reservation cap is `2300` cents; individual jobs also require their conservative reservation quote, billing checks and provider-side cost protection.

## 4. Current independently evidenced jobs

- **Modal Workbench:** 7 ledger jobs `COMPLETE` with non-null evidence SHA-256. Examples at pinned source `ae15b1a6...`: `cortex-run-four-real-t4-nccl-dec07a` (**4 real T4**, torchrun/NCCL); `cortex-run-hybrid-fsdp2-t4x2-20261207a` (**2 T4**, Hybrid FSDP2 test); `cortex-run-kda-fp16-amp-t4x2-20261207a` (**2 T4**, FP16 AMP/KDA resume); `cortex-run-kda-fsdp2-t4x2-20261207b` (**2 T4**, NCCL KDA sharding/resume). These prove the recorded checks **on that image source only**, not that 24B training has finished.
- **Modal dynamic GPU:** prior source-/device-bound physical CUDA driver canaries include a real Tesla T4 memory transfer. The fixed `cuda_driver_canary` remains a hardware check, **not** general MTP/KDA training.
- **Kaggle original EP2:** `compute_external_kaggle_proofs` records `original-ep2-cpu-offload-47692803180-1` at **`GPU_PROOF_VERIFIED`**, provider `COMPLETE`, evidence SHA-256 `5c4f6474bdbd68d8f8d4a6f950d6932da552774c97abaa96972c4316f31f7c00`. This was the original research Tiny **two physical T4, NCCL, EP2 CPU AdamW offload** test; it is **not** a final trained 24.03B model.
- **Kaggle CORTEX new source-bundle examples:** `cortex-kda-mtp-blobci-cpu-dec08a` (earlier KDA-MTP) and `cortex-mhc-bank-source-ci-dec08a` (new shared mHC/KDA/MTP), both provider `COMPLETE` on CPU, with `planned_gpu_seconds=0`, `reserved_gpu_seconds=0` and **independent proof `WAITING_OUTPUT`**. The mHC runner's submitted source SHA was `94a615c4b8e15f108961852805f144217afa1d73`, with 24 verified source/test Git blob entries from `d504c2c14e38635bd4ca9db19e1fd27accc3d5cb`; the project source approval subsequently advanced to merged CORTEX main `66eb578...`. **Neither queue receipt alone is pytest CI PASS.** The new reviewed and deployed read-only collector now admits this exact job/schema (as well as four other immutable source-bundle jobs), but no successful independent receipt is assumed before its D1 evidence row has been populated by actual Kaggle output.
- **Other Kaggle CPU CI:** some older source-bound jobs have `CPU_PROOF_VERIFIED`; others have `PROVIDER_FAILED`. Read the exact job-specific source and evidence row rather than inferring a global CI status.

Provider `COMPLETE` means the provider reported a terminal job, **not that Python tests passed**. An `evidence_sha256` only supports the **specific validated schema/source/job/test** in its ledger; it never upgrades another source SHA. Do not retry `UNCERTAIN` submissions or duplicate notebooks.

### Further Cortex development — 2026-12-08 (after shared-bank GPU harness)

- **Latest CORTEX main:** `7e33cefb1ac083bd453c0ab47ebd43b6526be52f` (merged PR #313). Tiny mHC3/KDA shared compressed KV now additionally supports optional bounded-memory TopK score scanning. This is O(T×S) compute, **not** optimized CSA2 or a full 24B trained checkpoint.
- **Main compute project `cortex-24b` source pin:** `126cb20122df832ea97f89d6bebb1db2b9c31b59` (PR #312 FP16/BF16 projected-KV cache ABI fix). It intentionally remains pinned while the already submitted exact-source physical T4×2 job runs. Its project GPU reservation cap is now **3600 seconds**; global 30h maximum stays **108000 seconds**. The first proposed CUDA job `cortex-mhc-bank-t4x2-amp-dec08a` was marked `BLOCKED` while still `QUEUED`, with 0 GPU reservation and no provider receipt, after source preflight found the half-precision cache contract problem. **Do not retry or repurpose that job ID.**
- **Corrected source-bound Kaggle BF16 CPU:** `cortex-mhc-bank-amp-bf16-cpu-dec08a`: provider `COMPLETE`, zero GPU reservation; no independently verified pytest receipt yet. Its notebook is [here](https://www.kaggle.com/code/itsameeee/mcp-cortex-mhc-bank-amp-bf16-cpu-dec08a).
- **Corrected real 2×T4 NCCL/FP16 neural workload:** `cortex-mhc-bank-t4x2-ampfix-dec08b`: at the last authenticated query `SUBMITTED`, 1200 GPU-seconds reserved, [Kaggle notebook](https://www.kaggle.com/code/itsameeee/mcp-cortex-mhc-bank-t4x2-ampfix-dec08b). **No independent CUDA proof or neural pytest PASS has been established**; even a future provider `COMPLETE` would not change that without checking the actual two-rank source-bound report.
- **Separate CPU-only source project:** `cortex-csa-topk-cpu-dec08`, source pin `7e33cefb1ac083bd453c0ab47ebd43b6526be52f`, project GPU allowance 0, to avoid editing the live GPU job's source admission. Its new `cortex-csa-topk-blobci-cpu-dec08a` uses the 25-blob source-exact streaming TopK+BF16 test bundle and currently was `QUEUED`, planned/reserved GPU seconds 0. No result or PASS was implied.
- **Independent proof gate deployed at 19:05:58 UTC:** Cloudflare Worker `206ed90b-7ddb-4fb7-b0ff-4efe78d06ad0` preserves all 10 prior modules and adds [the reviewed source-bundle receipt collector](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-source-bundle-proof-ledger-20261208/ci/cloudflare/kaggle-autolaunch/kaggle-source-bundle-proof.mjs). It uses the Worker-held Kaggle API credentials only to read **version `v1` notebook stdout**, matches exact job IDs, registered CORTEX source SHA, 25/26 Git-blob closure SHA-256, test list and true return code; GPU additionally requires two physical T4, FP16, FP32 KDA state, synchronized NCCL optimizer hashes and all gradient/cached-greedy assertions. It stores a **sanitized**, SHA-256-bound receipt without raw stdout or secrets. Its [11 executable mock tests](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-source-bundle-proof-ledger-20261208/ci/cloudflare/kaggle-autolaunch/kaggle-source-bundle-proof.test.mjs) passed **75 assertions** in Cloudflare's JS runtime. The poller rotates by `last_checked_ms` and **never resubmits a job**. It is now deployed but **no `CPU_PROOF_VERIFIED`/`GPU_PROOF_VERIFIED` is claimed until real provider output is retrieved and an evidence row exists**. The CORTEX offline [two-rank proof verifier](https://github.com/the-code-learner/CORTEX/blob/main/ci/kaggle/verify_mhc_t4x2_receipt.py) separately checks content but not provider identity.

These are time-stamped ledger observations; requery D1 and active Worker deployments before using them. **No GitHub Actions** are part of these runs.

### Evidence collector release — verified 2026-12-08 19:05 UTC

**Production deployment:** `7ce74f10-1b23-4858-8edd-1aafb3d152ae` at 100%, version `206ed90b-7ddb-4fb7-b0ff-4efe78d06ad0`. Live checks confirmed 11 modules, all **22 inherited bindings** (14 `secret_text`, five `plain_text`, two D1, one SQLite Durable Object); older Worker version `433b201e-e68b-43fc-b7d8-2b68c82d5412` remains available for rollback. The first upload explicitly lacked the required SQLite DO `exports` declaration and was **not deployed**; the corrected version retained `KaggleAlarmClock` as a live SQLite export.

The new collector is **source- and job-specific**. It supports the existing CPU source-bundle job IDs `cortex-kda-mtp-blobci-cpu-dec08a`, `cortex-mhc-bank-source-ci-dec08a`, `cortex-mhc-bank-amp-bf16-cpu-dec08a`, `cortex-csa-topk-blobci-cpu-dec08a` plus physical 2×T4 `cortex-mhc-bank-t4x2-ampfix-dec08b`. Its Git-blob manifest hashes and embedded source SHAs were independently reconstructed from the reviewed private GitHub source. Provider `COMPLETE` remains insufficient; only the distinct D1 proof row can certify tests. For a live source-bound PASS, inspect:

```sql
SELECT job_id,state,attempt_count,evidence_sha256,error_code,last_checked_ms
FROM compute_kaggle_ci_proofs
WHERE job_id IN (
 'cortex-kda-mtp-blobci-cpu-dec08a',
 'cortex-mhc-bank-source-ci-dec08a',
 'cortex-mhc-bank-amp-bf16-cpu-dec08a',
 'cortex-csa-topk-blobci-cpu-dec08a',
 'cortex-mhc-bank-t4x2-ampfix-dec08b'
);
```

If `state` is `WAITING_OUTPUT`, `TESTS_FAILED`, `PROOF_UNVERIFIED`, `PROVIDER_FAILED`, or no row exists, **do not claim a verified PASS**. A `GPU_PROOF_VERIFIED` for one source is not transferable to a later `main` or to another CUDA path. The collector performs **no GPU launch, no retries and no GitHub Actions**.

## 5. Safe read-only inspection (authorized Cloudflare account)

Use `cloudflareAPI.execute`, not unauthenticated Worker HTTP:

```javascript
const db = "b364098a-920c-4349-ab1d-8f47f9472a86";
const statements = [
  "SELECT project_id,github_repo,approved_sha,enabled,max_kaggle_gpu_seconds,allow_modal,max_modal_jobs FROM compute_projects ORDER BY project_id",
  "SELECT alias,enabled,bridge_verified,eligible_from_cycle,usage_cycle,metered_cost_cents,billed_cost_cents,verified_available_credit_cents FROM compute_modal_workspaces ORDER BY priority DESC",
  "SELECT alias,approved_sha,enabled,verified,max_parallel_jobs,cycle_budget_cents FROM compute_modal_workbench_apps ORDER BY alias",
  "SELECT job_id,state,source_sha,workspace_alias,receipt_url,evidence_sha256,error_code FROM compute_modal_workbench_jobs ORDER BY created_ms DESC LIMIT 10",
  "SELECT id,max_kaggle_gpu_seconds,max_modal_jobs FROM compute_global_budget WHERE id=1",
  "SELECT job_id,project_id,provider,profile,state,reserved_gpu_seconds,receipt_url,error_code FROM compute_jobs ORDER BY created_ms DESC LIMIT 10"
];
const result = [];
for (const sql of statements) {
  const r = await cloudflare.request({
    method: "POST",
    path: "/accounts/" + accountId + "/d1/database/" + db + "/query",
    body: { sql }
  });
  if (!r.success) throw new Error("D1 read failed");
  result.push(r.result?.[0]?.results ?? []);
}
return result;
```

To check **independent Kaggle proof state** rather than provider state:

```sql
SELECT job_id,state,approved_sha,source_path,profile,attempt_count,
       evidence_sha256,error_code,last_checked_ms
FROM compute_kaggle_ci_proofs
WHERE job_id = ?;

SELECT proof_id,state,provider_phase,evidence_sha256,error_code
FROM compute_external_kaggle_proofs
WHERE proof_id = ?;

SELECT job_id,state,receipt_url,evidence_sha256,error_code
FROM compute_modal_workbench_jobs
WHERE job_id = ?;
```

Bind job IDs; never concatenate untrusted input into SQL. To inspect currently deployed Worker source, query the **Cloudflare Workers Deployments API** for `postmaster-v10-kaggle-autolaunch` and check the active 100% version. Repo `main` may not contain the deployed compute modules: some are sourced from the compute feature branch.

## 6. Kaggle: register an approved source and queue once

For any **new public** repository, register a unique `project_id` (regex `[a-z][a-z0-9-]{2,43}`), exact `owner/repo`, reviewed immutable SHA and safe Python source path. Start with **`allow_internet=0`**, **`max_kaggle_gpu_seconds=0`**, **`allow_modal=0`**, **`max_modal_jobs=0`**; do not expand global quotas as a side effect of onboarding. Private repositories need separately approved credentials; CORTEX's GitHub App is **not generic private-repo access**.

```sql
INSERT INTO compute_projects
(project_id, github_repo, approved_sha, enabled, allow_internet,
 max_kaggle_gpu_seconds, allow_modal, max_modal_jobs, created_ms)
VALUES (?, ?, ?, 1, 0, 0, 0, 0, ?);
```

Bind `[projectId, "owner/repo", reviewed40HexSha, Date.now()]`. Then, only after preflights and uniqueness checks, submit one CPU job:

```sql
INSERT INTO compute_jobs
(job_id, project_id, approved_sha, source_path, provider, profile,
 timeout_seconds, planned_gpu_seconds, created_ms, not_before_ms)
SELECT ?, ?, ?, ?, 'kaggle', 'cpu', 1800, 0, ?, ?
WHERE NOT EXISTS (SELECT 1 FROM compute_jobs WHERE job_id = ?)
  AND EXISTS (
    SELECT 1 FROM compute_projects
    WHERE project_id = ? AND github_repo = ?
      AND approved_sha = ? AND enabled = 1
  );
```

Parameter order: `[jobId, projectId, sourceSha, relativePythonPath, nowMs, nowMs, jobId, projectId, repo, sourceSha]`. Both timestamps are Unix **milliseconds**. Check **one affected row** (otherwise **do not** assume submission), then inspect the queue. CPU Kaggle workloads do **not** consume the 30-hour **GPU** quota; CPU provider runtimes, rate limits and admission checks still apply.

For `profile=t4`, explicitly approve GPU allowance; `planned_gpu_seconds == timeout_seconds`, maximum 21,600 seconds/job. The dispatcher reserves GPU time in both the project/job ledger and the shared Postmaster quota D1. Never create an arbitrary future reserve when no job is scheduled. Do not automatically retry `UNCERTAIN` or quote a provider `COMPLETE` as CUDA success.

A private source-bundle can fit the 128 KiB file limit, but **embedded modules and tests must themselves be source-hashed and checked before execution**. See [CORTEX immutable-source Kaggle CPU example](https://github.com/the-code-learner/CORTEX/blob/main/docs/KAGGLE_PRIVATE_SOURCE_BUNDLE_20261208.md). A source-bundle **does not** turn Kaggle into a direct multi-file private checkout.

## 7. Modal Workbench: CPU, pytest and real multiple-GPU runs

The **secondary** Workbench is currently `enabled=1` and `verified=1`. It supports the existing packaged source snapshot using `python`, `pytest` and `torchrun` modes, not just fixed canaries.

The job spec follows [the exact CORTEX Workbench contract](https://github.com/the-code-learner/CORTEX/blob/main/ci/modal/cortex_workbench_contract.py):

```json
{
  "job_id": "cortex-run-example-cpu-20261208a",
  "source_sha": "ae15b1a6d985ec81e06bfc68bf72d5d8b978e113",
  "entrypoint": "ci/modal/workbench_smoke.py",
  "mode": "python",
  "argv": ["--steps", "2"],
  "env": {"OMP_NUM_THREADS": "1"},
  "gpu": null,
  "gpu_count": 0,
  "cpu_millicores": 1000,
  "memory_mb": 2048,
  "timeout_seconds": 300,
  "dataset_subdir": ""
}
```

This is a **shape example only, not a dispatched job**. It must match the verified baked Workbench source SHA and pass the worker/app quote, source, spending and concurrent admission checks **before** an authorized D1 insertion into `compute_modal_workbench_jobs`. A GPU job uses an approved `gpu` family, count and `mode`, e.g. `gpu="T4"`, `gpu_count=2`, `mode="torchrun"`, and an existing distributed source entrypoint. GPU type and count are selected per job through the deployed Modal SDK, **subject to available hardware**.

The packaged snapshot's currently declared GPU catalog includes `T4`, `L4`, `A10`, `L40S`, `A100-80GB`, `H100`, `H200`, `B200` and `B300`; counts 1/2/4/8 are bounded by contract and quote, **not guaranteed availability**. The command mode/argv, CPU, memory, timeout and source path are validated. Entrypoints must be existing safe relative `.py` files under `ci/modal/`, `cortex/`, `training/`, `tests/` or `scripts/`. Environment variable names and arguments are restricted, and secrets are rejected. The spec must fit the 16 KiB bound. Persistent dataset/artifact Modal Volumes support the approved path; **do not** interpret them as a live clone of the latest GitHub repository.

Representative submission storage schema (perform admission/preflight first; parameter-bind everything):

```sql
INSERT INTO compute_modal_workbench_jobs
(job_id, project_id, source_sha, spec_json, created_ms)
VALUES (?, ?, ?, ?, ?);
```

Bind the approved `cortex-run-...` ID, project, **WorkBench image** SHA, canonical validated JSON job spec and current Unix ms. The D1 entry still requires the live dispatcher to reserve credit, authenticate the Proxy Token, submit exactly once and verify a source-bound receipt. A generated job spec or SQL row **is not execution**. Modal **CPU also consumes Modal compute credit**; “CPU doesn't count toward 30 Kaggle GPU hours” does not mean “Modal CPU is free.” The Workbench's max simultaneous job setting, rate quotes, budget and provider spending limits all matter.

**Source refresh:** to run new CORTEX main code, redeploy the reviewed source snapshot via an authorized Modal SDK deployment **without GitHub Actions**, then verify `DEPLOY_SHA` in both Cloudflare registry and Modal app. Changing only `compute_projects.approved_sha` or a Workbench SQL column **does not install new code**.

## 8. Separate Modal canary/neural lanes and spending safeguards

Do not confuse four different tables/identities: legacy `compute_jobs` Modal CPU canary, `compute_modal_gpu_jobs` fixed hardware canary, `compute_modal_neural_jobs` approved neural recipe, and `compute_modal_workbench_jobs` general **baked-source** Python/pytest/torchrun. They have **different** schemas, source pins, acceptance proofs and reservation rules. Never copy a receipt from one lane to another.

The dual Modal workspace router keeps primary and secondary **billing and credits separate**. Secondary workspace `andanotheroneandanotherone` is enabled; primary `the-code-learner` remains disabled through December 2026 and can only be enabled after independently verified January 2027 billing, deployment and auth. Historical GitHub Actions deployments in the archived guide are **not** required or permitted in the current CORTEX workflow.

Do not bypass:
- Fresh workspace billing and verified provider-side spending limits; **no** combined primary/secondary credits.
- A conservative job cost estimate, safety factor and buffer before reservation; do not mistake the configured `2300`-cent Workbench cycle cap for remaining actual credit.
- Immutable source/version/entrypoint limits; secrets are never forwarded in job environment variables.
- No retry on `UNCERTAIN`; `fc-...` proves an issued Modal call, not model quality or completed training.
- Independent provider evidence hashes and **actual pytest/physical CUDA assertions** before promoting a status to PASS.

## 9. Implementations and additional runbooks

**The live compute modules have historically been deployed from a feature branch; repository default `main` may not yet include their latest implementation.** Inspect the active Cloudflare deployed Worker before editing orchestration logic.

- [Worker Durable Object entrypoint](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/worker.mjs)
- [General multi-repository dispatcher](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/compute-mcp.mjs)
- [Private CORTEX GitHub App adapter](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/github-app-source.mjs)
- [Modal dual-workspace router](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/modal-dual-bridge.mjs)
- [Private GitHub App setup](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/PRIVATE_GITHUB_APP_SETUP.md)
- [Modal dynamic GPU runbook](https://github.com/the-code-learner/mail-task-mcp-server/blob/ci/cortex-private-github-app-source-20261207/ci/cloudflare/kaggle-autolaunch/MODAL_GPU_DYNAMIC_RUNBOOK.md)
- [CORTEX Modal Workbench and source-pinned deployment](https://github.com/the-code-learner/CORTEX/blob/main/ci/modal/cortex_modal_workbench.py)
- [CORTEX Workbench config/quotation contract](https://github.com/the-code-learner/CORTEX/blob/main/ci/modal/cortex_workbench_contract.py)
- [CORTEX exact-source remote CI gap](https://github.com/the-code-learner/CORTEX/blob/main/docs/LIVE_COMPUTE_SOURCE_GATE_20261208.md) — **dated historical snapshot**, requery source pins because `main` has since advanced
- [Original two-T4 Kaggle EP2 verified CPU-AdamW proof](https://github.com/the-code-learner/CORTEX/blob/research/av-exact-sync-audio-video-cpu-20261206/research_results/core_original_EP2_KAGGLE_two_physical_T4_CPU_AdamW_offload_verified_20261207.json)
- [Previous full 7 December historical guide](MCP_MULTI_REPO_HISTORY_20261207.md)

**Operational bottom line:** Kaggle and Modal can run **source-approved** CORTEX CPU/GPU checks today without GitHub Actions; the general Workbench can execute existing source-pinned `python`/`pytest`/`torchrun` entrypoints, including physical T4×2/T4×4 jobs. **Do not** equate these capabilities with arbitrary code execution, an automatically refreshed `main`, accepted new-source CI, proven token/s speedup, or a trained CORTEX-24B checkpoint.
