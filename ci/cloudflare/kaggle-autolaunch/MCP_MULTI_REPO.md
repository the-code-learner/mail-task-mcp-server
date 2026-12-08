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

## GPU Modal dynamic workspace control plane — 2026-12-07 15:00 UTC

**This is a new bounded GPU pathway, distinct from the original CPU-only Modal bridge and the already verified Kaggle 2×T4 original neural EP2 experiment.** Deployed Cloudflare Worker **v41** `100951ac-41a8-4e75-af7e-7cb15e1d64f6` has independent flag `COMPUTE_MODAL_GPU_ENABLED=1`. The existing `COMPUTE_MODAL_ENABLED=1` retains its old CPU canary semantics.

The new GPU backend has source `ci/modal/cortex_modal_gpu_bridge.py`, actual private CUDA memory probe `ci/modal/private_gpu_canary.py`, and immutable deployed SHA `1e4e0a8de57fc6886cf56c056a05aa67b01d4356`. The secondary app `cortex24b-gpu2` was deployed successfully by [GitHub run 47847288823](https://github.com/the-code-learner/CORTEX/actions/runs/47847288823) and independently authenticated/verified in D1 `compute_modal_gpu_apps`. Primary app `cortex24b-gpu1` is only scheduled for a verified **2027-01** billing cycle; its December workflow deliberately skipped deployment. Both have separate authenticated Proxy Token pairs.

**New D1 tables:** `compute_modal_gpu_apps` and `compute_modal_gpu_jobs`, with idempotent [schema](compute_modal_gpu_schema.sql), strict USD reservations and original source SHA. Worker code is [modal-gpu-compute.mjs](modal-gpu-compute.mjs); security tests [modal-gpu-compute.test.mjs](modal-gpu-compute.test.mjs) passed **9/9 offline synthetic cases**. The first GPU hardware job `cortex-gpu-modal-t4-20261207a`, requested `T4×1` for max 60 seconds, was `QUEUED` with a **13-cent USD budget estimate** at this timestamp; **do not claim a Modal physical CUDA PASS before the D1 `COMPLETE` proof has been read and independently rehashed.**

GPU catalog: T4/L4/A10/L40S/A100-80GB/H100/H200, with counts 1/2/4/8 (eight H200 only); not a guarantee of available provider capacity. Only **one global in-flight GPU job**, 30–180s bounds, maximum $2 reserved/job and cumulative observed+reserved ≤$23/cycle of a user-reported $30/month allowance. A fresh provider billing proof showing billed $0, an independently authenticated GPU app, exact SHA, and account eligibility are prerequisites. A provider `UNCERTAIN` GPU job is neither retried nor its reservation released. The fixed `cuda_driver_canary` does **not** accept arbitrary Python, training, model weights, datasets or multi-node launches.

Read [the detailed dynamic GPU runbook](MODAL_GPU_DYNAMIC_RUNBOOK.md), including exact D1 operator queries, modal GPU result SHA256 proof and spending safeguards. The separately validated previous Kaggle mHC/KDA/TopK EP2 training still provides the original neural GPU result; a Modal CUDA driver/memory PASS proves *hardware admission*, not a neural-training run.

## Source-pinned continuous CORTEX CPU CI — 2026-12-07 22:44 UTC

This update supersedes earlier statements in this file that the original
four-repository 8-rank/near-duplicate job was not yet verified.

- **Actual independent Kaggle CPU evidence: PASS** for
  `cortex-real4repo-native-dp1ep8-dec07b`, original source SHA
  `b74c1769a22d4a50f8dbffade6ebd76ce5b1f79d`, D1
  `compute_kaggle_ci_proofs.state=CPU_PROOF_VERIFIED`, evidence SHA-256
  `20dfe9b42afab7007c452da28f65b76b42f655fe0f9289709f4732d0bec8add3`.
- **Actual independent Kaggle CPU evidence: PASS** for
  `cortex-real4repo-neardup-dp1ep8-dec07c`, original source SHA
  `e1b12348e467cc17b2d26755292b7a51ad96200d`, 31 PyTorch/Gloo/source
  and normalized-lexical/AST test cases, D1
  `CPU_PROOF_VERIFIED`, evidence SHA-256
  `79c6db76a9732b910fadf96a4066fc9332203a73b59943456d268b68b1212d03`.
  The four cross-repository comparisons found 38, 87, 23 and 98 shared
  normalized 12-token shingles, but zero exact large normalized function
  fingerprints. This is a conservative diagnostic, **not proof of absent
  semantic contamination**. Two 8-step FIM seeds have mixed heldout CE
  differences and do not establish MTP quality gain.
- **New 50-test source snapshot:** CORTEX full immutable commit
  `ca80e4cbb435937805b9a678b0b40dd6c62b0923`; D1 project
  `cortex-fi-ca80e4cbb435`, job `cortex-fi-ci-ca80e4cbb435`, CPU-only,
  no internet, GPU allowance 0. Kaggle accepted the new source-bound 50-case
  [notebook submission](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-ca80e4cbb435),
  but the job remained **SUBMITTED**, not a proven PASS, when this section
  was written. It adds heldout *free-generation* FIM evaluation, host-only
  ground truth and 19 adversarial/original Hybrid/mHC tests.
- **Worker source live:** direct authenticated Cloudflare content-only upload
  from the dedicated Postmaster feature branch, no GitHub Actions, with the
  same 22 prior bindings and secrets preserved:
  `fd0c0265-861d-48ef-8271-4dda10b7208d`. This includes the v4
  source/proof policy, and 60s transient alarm polling while recently
  submitted Kaggle CPU CI jobs remain active, falling back to five minutes
  when idle. **Do not mistake deployment for a completed neural test.**
- Verified **10/10** negative/positive source-receipt checks on the v4
  validator using a historical real v3 proof and intentionally corrupted
  synthetic v4 metadata. A durable offline Node regression source is in
  `kaggle-ci-v4-offline.test.mjs`; this test does not use GitHub Actions.

[Current idempotent multi-snapshot runbook](CORTEX_FIM_FREE_SNAPSHOT_WORKFLOW.md).
Future reviewed CORTEX source changes require a **new immutable Git commit
SHA and D1 project/job identity**, but not a Worker redeploy unless the
source packaging, evidence schema or admission policy itself changes.
Existing UNCERTAIN provider submissions must never be resubmitted.

## Original 24B exact source CPU gate — 2026-12-08

**Latest verified native distributed source loader gate**: source Git SHA
`eb5d00d1ae57b057bd4fbd2edf887a851d33027d`, Kaggle job
`cortex-fi-ci-eb5d00d1ae57`, 50 genuine real Python-source/PyTorch CPU
cases passed and independent Cloudflare
`compute_kaggle_ci_proofs.state=CPU_PROOF_VERIFIED` with artifact SHA-256
`96e56bc6eb9c0d6b105d2b9d2a12ba732ad7923c0b053632e023a662474c0ae1`.
The receipt explicitly reports both
`real_original_4rank_ram_to_verified_disk_DCP_cold_resume_exact=true`
and `real_original_8rank_ram_to_verified_disk_DCP_cold_resume_exact=true`:
true separate four-rank DP2EP2 shared FSDP2 and eight-rank DP1EP8
singleton shared FSDP2/8 native expert-owners, original E32 mHC/KDA/TopK
neural AdamW and cross-source-reader new-OS-process cold DCP recovery.
All are **CPU Gloo only**, NOT 8-H200 or converged 24B training.
[Verified Kaggle receipt](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-eb5d00d1ae57).

**New actual fullsize 24.03B source-preflight integration snapshot**:
immutable CORTEX SHA
`c787fe90f87948325242ec901f6c6849b52e3117`, independent Kaggle CPU
job `cortex-fi-ci-c787fe90f879` on project
`cortex-fi-c787fe90f879`, provider accepted and running at the
latest check, **not yet independently proven**. The CORTEX research branch
`research/original-24b-verified-disk-source-20261208` connects the
opt-in, SHA-verified, exact-bytes disk source reader to the three actual
original 24,029,850,083-parameter eight-H100/H200 real-code neural pilots.
All nine original GitBlob source checks are upstream of their GPU/NCCL
allocations. The unchanged default RAM mode and independent four-source
CPU preflight are covered by the same 50-case Kaggle recipe. This source
revision is **not** an 8-GPU hardware test.

**Next prepared original 24B global-rank data schedule**:
`research/original-24b-disjoint-source-rank-sampling-20261208` adds a
separate opt-in source-SHA-keyed full-cycle window permutation. It prevents
identical source file/offset windows across all configured ranks in the
same training step, with a deterministic hash-stable RAM/disk coordinate
mapping. Default original sampling and model/optimizer ABIs remain unchanged;
new four-upstream-source Kaggle CPU tests target all eight rank IDs, two
batch sizes and epoch-wrap uniqueness. **Do not launch a new job on a
mutable branch name; read the actual final 40-character HEAD, review
changes, check prior verified proof and register a new D1 project/job.**

Zero GitHub Actions, zero GPU seconds and no Modal allocations occurred in
these CPU CI gates. The 2027 credit-reset condition for Modal remains a
separate account/billing decision and does not authorize December GPU.

## Source-exact 24B pre-GPU proof and global 8-rank sampler — 2026-12-08

**Sixth independent original Kaggle CPU CI gate PASSED**: immutable
CORTEX source SHA `c787fe90f87948325242ec901f6c6849b52e3117`, job
`cortex-fi-ci-c787fe90f879`, 50 genuine real Python-source/PyTorch
CPU tests and strict `CPU_PROOF_VERIFIED`. Evidence SHA-256
`40047a1056c0a616524b134133c4e3764b73b2bd18a45672869e4526fd488512`.
The original 24.03B neural coding pilots now use a single CPU-only
RAM/disk source-preflight adapter before CUDA/NCCL allocation; the source
loader and four external authentic Git-origin corpus proofs passed on CPU.
This does **not** certify the modified 24B model running physically on GPUs.
[Verified Kaggle execution](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-c787fe90f879).

**Seventh reviewed source pinned, newly registered**: immutable SHA
`20c447b623ed1fa69903828f7d5887e9af098756`, branch
`research/original-24b-disjoint-source-rank-sampling-20261208`,
D1 project `cortex-fi-20c447b623ed`, job
`cortex-fi-ci-20c447b623ed`. It adds optional source-SHA-keyed
**globally no-collision eight-rank byte-window selection** across RAM and
disk, and independently rechecks original **nine GitBlob SHA1 code pins**
BEFORE physical 24B neural GPU startup. The existing 50-case Kaggle
source suite now tests both new components using four genuine upstream
Git sources and rejects a forged, freshly reissued manifest with
modified source bytes. Source state at D1 registration: **QUEUED**,
**NOT** yet `CPU_PROOF_VERIFIED`. Zero GPU seconds, no internet and
Modal disallowed. Reuse Worker without redeployment or secret changes.

The permanent source-exact ledger in CORTEX is
`research_results/CORTEX_NO_ACTIONS_ORIGINAL_SOURCE_CI_LEDGER_20261208.json`,
containing six prior immutable **verified** source SHA/evidence hash pairs.
Never add an unverified seventh job to that ledger, treat provider
`COMPLETE` as a PASS, retry an uncertain provider job or run any
GitHub Actions. Modal physical eight-H200 source training still needs a
separate credit/reset and source-approved hardware gate.

## Verified eighth authentic FIM neural study; ninth source SHA admitted — 2026-12-08

**Eighth independent Kaggle CPU evidence PASS**: source Git SHA
`40bc4a4826f4bdf9d194a5ba0c8a4ca7fcda4ea7`, job
`cortex-fi-ci-40bc4a4826f4`, 50 genuine PyTorch source-real
original FIM/MTP source window + native 4/8rank DCP tests,
`compute_kaggle_ci_proofs.state=CPU_PROOF_VERIFIED`, SHA256
`a3cc98de7fa826ef0bc1132a88a6471f25ec2edef93d45a2ad5edc2eaa0529af`.
Observed heldout CE seed2027 after eight original Tiny AdamW steps:
legacy baseline 5.460129261, source-disjoint baseline 5.453511596;
legacy parallel MTP 5.452633142, disjoint parallel MTP 5.452687979.
Only two original FIM holes in heldout source and eight steps were
measured; **no** coding competency, MTP quality gain or full 24B
training has been established.
[Verified Kaggle notebook](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-40bc4a4826f4).

**Ninth full original native DP2EP2/DP1EP8 globally disjoint neural
checkpoint snapshot**: exact Git SHA
`9af3d933ad784f4d9985761130d80228334572e2` from CORTEX branch
`research/native-2d-disjoint-checkpoint-source-20261208`,
D1 project `cortex-fi-9af3d933ad78`, job
`cortex-fi-ci-9af3d933ad78`, CPU profile, 0 GPU reservation,
no external network, no Modal. **QUEUED** at source registration,
not yet accepted or verified. The preexisting v4 Worker binary and
all encrypted bindings remain unchanged.

New exact 50-case source gate includes actual original neural **four
Gloo process** mHC/KDA/TopK E32 DP2×EP2 shared FSDP2 and independent
**eight Gloo process** E32 DP1×EP8 models trained under both rank-local
random and source-SHA-keyed globally unique source windows, with
separate real optimizer/heldout loss comparisons, native model+DCP
cold restart across verified RAM→disk, and rejection of the wrong
sampler fingerprint *before model/optimizer deserialization*. The
original Tiny MTP/FIM training also now locks its saved optimizer to
source schedule SHA and preserves the exact legacy prefix/middle/suffix
RNG split when swapping only raw source window coordinates.
The original nine-GitBlob preflight additionally rejects oversized
files **before** any Python bytes read allocation via fstat/pread,
and the hostile Git source fixture checks that bounded refusal.

Do **not** label this ninth source as PASS until the exact SHA provider
job has completed and the independent canonical
`CPU_PROOF_VERIFIED` row, 50 case count and evidence hash are present.
Do not enqueue another job for an uncertain submitted provider run.
No GitHub Actions were used or dispatched. The previous eight source
proofs are recorded in the source Git CI ledger.

## 10th corrected native source job registered after terminal ninth failure — 2026-12-08

The ninth source `9af3d933ad784f4d9985761130d80228334572e2` reached Kaggle
`ERROR`, D1 `FAILED` + `PROVIDER_FAILED` (one provider submission,
no independent proof). Diagnostic `NO_TEST_LOG_IN_OUTPUT`: an authoritative
Python traceback could not be collected. The source itself was inspected
and a concrete malformed placement was found: run-scoped sampler
`schedule_receipt`/native DCP `fingerprint` logic accidentally appeared
inside FSDP2 `_build_model` before any such names could exist.

The corrected immutable CORTEX branch
`research/native-mtp-verified-speculative-real-fim-20261208` at reviewed
SHA `da7541f65f324df8806076382e58edebee44ed12` moves the
sampler fingerprint to the exact source-admitted `run()` DCP code path.
An AST-based assertion now refuses any sampler/fingerprint name leaking
into FSDP2 build/sharding helpers. The new source also adds authentic
trained original mHC/KDA/TopK Tiny MTP parallel future-token draft
acceptance and output-parity evaluation against independent causal cache.
It strictly distinguishes **learned future-head proposal/acceptance**
from the mandatory backbone greedy token in each draft round, and
never claims a GPU speedup.

Distinct D1 project `cortex-fi-da7541f65f32`, job
`cortex-fi-ci-da7541f65f32`, authorized exact 40hex SHA,
Kaggle `cpu`, **0 GPU seconds** and no Modal, newly registered and
initially **QUEUED**. Independent new source PyTorch 50-case proof required;
old ninth failure cannot be retried under the same ID/SHA and prior
eight validated source receipts are unaffected. No GitHub Actions.

## 2026-12-08 — Kaggle GPU quota: first come, first served, no 6h legacy auto-budget

Confirmed in the **deployed Cloudflare Worker** settings and two D1 databases
(after explicit owner request):

- `postmaster-compute-mcp.compute_global_budget`:
  `max_kaggle_gpu_seconds=108000` (30 hours),
  `legacy_reserved_gpu_seconds=0` (**was 21600**). Atomic single-row
  compare-and-set succeeded; only the 6h **fixed legacy buffer** was removed.
- Active `postmaster-v10-kaggle-autolaunch` Worker binding
  `KAGGLE_AUTORUN_ENABLED=0` (**was 1**): the old 120h-window automated
  Kaggle security CPU / **6h T4 soak** source loop is disabled. The
  generic source-locked Kaggle/Modal compute queue and Durable Object
  alarm remain enabled. The Worker has **all original 22 binding names and
  binding types intact**, and a 100% rollout was independently read.
  The configuration update explicitly preserved the existing SQLite
  `KaggleAlarmClock` Durable Object export and inherited all 21 other
  bindings; no GitHub Actions were triggered.
- New compute jobs are selected in `created_ms ASC` order from the
  shared account-authenticated D1 queue, **first come, first served**;
  per-project quota admission is still strict and source-SHA-immutable.
  GPU reservations happen **only when a job with `profile='t4'`
  actually enters dispatch**. There is no permanent six-hour buffer
  for the Postmaster scheduler or a special CORTEX priority class.
- `profile='cpu'` must set `planned_gpu_seconds=0`; it does not
  draw from the Kaggle 30h GPU allowance. The observed 26 Cloudflare
  `cpu` jobs together reserved **0 GPU seconds**.
- **Preserve historical external submissions**: the separate shared
  `postmaster-v10-kaggle-launches.kaggle_launches` ledger records one
  earlier original v10 6h T4 `SUBMITTED` slot and a different 6h T4
  `UNCERTAIN` slot, in addition to two actual previously submitted
  900s CORTEX T4 jobs. These are NOT 6h future capacity set-asides;
  their source and uncertainty must remain auditable and the provider
  must be reconciled before any irreversible release. Do not equate
  `planned_gpu_seconds` with Kaggle's billed **actual use** or delete
  uncertain GPU submissions without proof they did not run.
- Future GPU work can use short, bounded dual-T4 `profile='t4'`
  submissions after review. A new approved project must have an explicit
  `max_kaggle_gpu_seconds>0`, and for each job
  `planned_gpu_seconds=timeout_seconds`. Shared RUN_DB atomic
  reservations enforce the 108000s ceiling across both schedulers;
  no automatic duplicate/retry is permitted on provider uncertainty.

This policy replaces the old doc's assumption that the account's
legacy Postmaster autorun is still enabled. No other Worker secrets,
Modal spending configuration, GPU hardware source or CPU proof
admission contract was changed by this operational update.

## 2026-12-08 — live Worker v73 source-pinned original dual-T4 neural admission

**Deployed at 100%**, version `0b2cfe17-5500-4aa7-bca3-55a17d2d78c1`
(version number **73**), deployment `395b09db-0ee5-4272-8146-f0dddbb27739`.
Cloudflare API verified that all **10 original source modules compile**,
all **22 version bindings** are present, the existing
`KaggleAlarmClock` SQLite Durable Object export is preserved,
`KAGGLE_AUTORUN_ENABLED=0`, and the account D1 shared budget retains
`max_kaggle_gpu_seconds=108000`, `legacy_reserved_gpu_seconds=0`.
**No GitHub Actions** or Modal were used to deploy v73. The old v72 can
be restored by a new 100% Cloudflare deployment if necessary.

The original GitHub-App-reviewed full CORTEX 2D bundle now admits
`profile='t4'` only for
`ci/kaggle/cortex_native_public_code_cpu_worker_runner.py` with an
approved exact commit and a project GPU allowance, strict
`planned_gpu_seconds=timeout_seconds`, and a maximum **1800 seconds**.
The generic 2D original runner remains **CPU-only**, external network
remains disabled and D1's shared 30-hour atomic quota is still enforced.
The read-only Kaggle artifact verifier now checks an **independent**
root-level `source-physical-T4x2-evidence.json` in addition to the
historical 50-case original upstream-source CPU receipt; it verifies
both SHA256 canonical hashes, physical pair of SM75 Tesla T4, true NCCL
allreduce of MTP neural gradients, original code-source rank separation,
4-step vs 2+2 **new process** exact AdamW/model checkpoint recovery with
disk SHA256, cached FIM greedy parity and learned MTP future draft token
parity. Only D1 `GPU_PROOF_VERIFIED` warrants hardware PASS; Kaggle
`SUBMITTED`/`RUNNING`/`COMPLETE` alone does not.

- Independently **CPU_PROOF_VERIFIED** lazy-import source snapshot
  `2faee0714feb4ed84ba19c25d56ca07b9aaccdba`, job
  `cortex-t4x2-cpu-2faee0714feb`, 0 GPU seconds.
- Final original dual-T4 neural source snapshot
  `4e3b95795a5cc01cd68a38d6ded33a84d05bc2da`, job
  `cortex-t4x2-nccl-4e3b95795a5c`, registered with 1800s GPU bound.
  The original GPU job had been **QUEUED** under old v72 due to a strict
  CPU-only hardware admission gate, **0 GPU seconds reserved**. v73
  removes this one source-specific obstruction; provider submission and
  actual PyTorch CUDA proof must be checked separately.
- [CORTEX physical CUDA Tiny source/experiment dossier](https://github.com/the-code-learner/CORTEX/blob/research/t4x2-original-cuda-preflight-lazy-20261208/docs/CORTEX_TWO_REAL_T4_NEURAL_MTP_SOURCE_GATE_20261208.md)

## 2026-12-08 — live Worker v75: read-only Kaggle T4 proof under null provider status

Deployed Cloudflare Worker **v75** at **100%**: version
`5ad20a4a-94c5-4567-bdc3-e0ada090549d`, deployment
`8932057e-d0ba-420d-bc22-eb69bb3525d4`. Its complete **10
original JavaScript modules** were uploaded via Cloudflare API, not
GitHub Actions. Cloudflare independently confirmed **22/22 preserved
bindings**, existing `KaggleAlarmClock` SQLite DO, the full original
GitHub App / Modal / Kaggle connections, and **legacy 6-hour
`KAGGLE_AUTORUN_ENABLED=0`**. Global GPU budget remains 108000s,
legacy reserved buffer 0.

The Kaggle session-status endpoint has returned **JSON null**, recorded
as `MISSING_STATUS_KEYS_` with provider phase `UNKNOWN`, for source
job `cortex-t4x2-nccl-4e3b95795a5c`. Do **not** call this error,
provider running, provider complete, or CUDA pass; it is an
*unresolved provider status* while the notebook source submission has
a durable Kaggle receipt. Worker v74 introduced a **read-only proof
fallback** for the approved original public-code `t4` runner: if
status remains unknown after five minutes, the collector can inspect
only the two specific Kaggle result filenames and accepts proof solely
when both SHA256 digests, exact 40hex CORTEX source, genuine two T4
NCCL ranks, original MTP/free FIM and strict native optimizer cold
resume pass. A validated GPU receipt can atomically mark the job
complete even when provider status is absent. Worker v75 additionally
polls active original T4 source jobs once per minute with a
**45-minute source-age cap**, rather than waiting five minutes each
iteration; this does not launch a new notebook or reserve more GPU.

Never bypass GPU evidence checks by assuming `SUBMITTED` or
a missing session status means completion, and never retry or
reissue the same possibly-submitted source job. The historical CPU
`2faee0714feb` 50-case source is independently `CPU_PROOF_VERIFIED`
but is not the final physical GPU proof.

## 2026-12-08 — v78 explicit source roots, original FSDP2 causal forward ABI

**Deployed at 100%**, Worker **v78**, version
`6826dde7-b624-4a36-b21f-370d62b71c45`, deployment
`8d309bff-cc41-4c06-95ff-4a2a69748c62`, built with the
**10 reviewed JavaScript modules** from this source branch; all
**22 secret/resource bindings**, `KaggleAlarmClock` SQLite DO and
`KAGGLE_AUTORUN_ENABLED=0` verified by Cloudflare after deployment.
No Actions, Modal or new T4 kernel was launched as part of this
in-place Worker update.

Original source graph `github-app-source.mjs` now includes the
**two corrected source modules** only on individually approved
40hex CORTEX immutable commits. Specifically the original dual-T4
program `training/cortex_t4x2_original_source_cuda_gate.py` is rooted
at `4e3b95795a5cc01cd68a38d6ded33a84d05bc2da`,
`42ee23bbc149f27eb79b5093203725fe574924d3` and
`ceda59c26fdb5de6f03fa68748f5e4d5c5f7cad4`;
the original 2-rank FSDP2 DP2 CPU/GPU experiment module
`training/native_tiny_gpu_fsdp2_dp2_source_gate.py` is rooted **only**
for the latter two reviewed commits. Original 50test snapshots and
plain 2D CPU runner remain unaffected. The GitHub App still verifies
exact per-file SHA-1 against one immutable original source commit and
never gives Kaggle credentials or network access.

The immutable source `42ee23bbc149f27eb79b5093203725fe574924d3`
contained an actual mismatch between the FIM-sample's
`segment_ids` and the **original**
`MHCResearchHybridTiny.forward(input_ids, labels, *, cache,
return_cache, return_hidden)` callable ABI: native mHC Tiny does
not take `segment_ids`. This was fixed in the separate **new**
immutable source `ceda59c26fdb5de6f03fa68748f5e4d5c5f7cad4`:
check segment tensor shape as data provenance, and only pass the
supported original neural kwargs. The previous provider job is
preserved unchanged and not re-issued. The corrected SHA has new
Kaggle **CPU-only** job `cortex-fsdp2-ci-ceda59c26fdb`, 3600s
CPU wall bound and **0 GPU seconds**; that job must obtain an actual
D1 `CPU_PROOF_VERIFIED` original 50case + 2rank DP2 native DCP cold
receipt before claiming success. No physical 2-T4 DP2 FSDP2 hardware
run has yet passed this corrected source.

## 2026-12-08 — Worker v83 MTP cache source proof priority and FSDP2 log recovery

**Current production Cloudflare Worker: v83, 100%**, version ID
`985ccb74-1f79-4a50-ae94-48c7f923e8da`, deployment
`4f798959-d4ed-41eb-8a6c-510d7dfbe7f2`. Uploaded 10 full
modules and checked all **22 inherited bindings**, existing
`KaggleAlarmClock` SQLite DO and disabled legacy 6-hour autorun.
No GitHub Actions, Modal or new T4 kernel was launched.

**Why v83**: the prior original source CI proof query read up to two
eligible rows **oldest first**, so old `FAILED` notebooks with absent
log files and a fixed one-time recovery date could starve new genuine
50-PyTorch-test Kaggle `COMPLETE` notebooks. The corrected SQL was
actually executed as a read-only D1 query before deployment and returned
the newest real completed MTP job first and the most recent eligible
failed source diagnostic second. It prioritizes `COMPLETE` with no
proof, then `COMPLETE/WAITING_OUTPUT`, then source-bound active T4,
then older provider-failed log diagnostics; acceptance and SHA checks
are unchanged. A source `COMPLETE` remains **not** a PASS until D1
`CPU_PROOF_VERIFIED` with accepted canonical SHA256.

The Kaggle notebook failure fallback now checks only
`ListKernelSessionOutput.log` (the same authenticated property used
by the official Kaggle SDK) when expected output files are absent.
Diagnostics are bounded and redacted. Four historical failed source
jobs were registered for a one-time bounded diagnostic repair without
submitting any replacement; if Kaggle returns neither a log nor files,
there can still be **no defensible Python exception attribution**.

**Newest immutable CORTEX MTP research source snapshots:**

- `f7ced5ff65c59a3e3e83ab141113365489feae9b`: branch
  `research/native-mtp-cached-verified-block-fim-20261208`; new
  original mHC/KDA/TopK causal **cached multi-token speculation** with
  strict rollback on rejected learned future MTP proposals, full-prefix
  audit, original 50 real-source PyTorch tests. Job
  `cortex-mtp-cache-ci-f7ced5ff65c5`, Kaggle CPU, 0 GPU.
  The provider returned `COMPLETE` at 1796740744513; at documentation
  time independent proof had not yet been accepted.
- `44ed449f76311ec2f61cf3138f84b1f07a9ac90f`: branch
  `research/native-mtp-cached-real-code-heldout-latency-20261208`;
  extends existing two-seed eight-step real Git-upstream Python FIM
  MTP training to **actual trained MTP future-head** acceptance/rejection,
  original KDA/TopK incremental versus cached/full-prefix exact output
  and observed CPU latency; all in the source-verified 50case regression.
  CPU-only Kaggle job `cortex-mtp-real-ci-44ed449f7631`, 0 GPU,
  submitted to the private D1 queue and initially `QUEUED`, not PASS.

Physical 2xT4 job `cortex-t4x2-nccl-4e3b95795a5c` still has a
provider unknown/submitted state after 60 bounded read attempts and
proof `PROOF_UNVERIFIED`; do not launch a duplicate GPU snapshot
under ambiguous provider status. Global GPU budget remains 108000s
and fixed legacy 6h buffer remains zero.

## 2026-12-08 — Worker v84: original Kaggle PyTorch proof SQL regression root cause

**Actual root cause of absent new CORTEX MTP proof rows found and
reproduced**: `kaggle-ci-worker-evidence.mjs` had a missing closing
parenthesis in its D1 evidence-collector SELECT after the bounded
failed-notebook diagnostic recovery change. Extracting the **exact
concatenated SQL from the actual GitHub JavaScript source**, then
submitting that exact read-only query to the real D1 database, returned
`HTTP 400 SQLITE_ERROR near ORDER (offset 1261)`. The job-state
poller remained healthy, so Kaggle CPU notebooks could be marked
`COMPLETE` while the independent proof collector never created a
proof row. This is a Worker **SQL/query** defect, not evidence that
MTP neural tests failed or passed.

Fixed by restoring the fourth parenthesis in the nested
`EXISTS(...)`/failed-diagnostic predicates, and **executing the newly
concatenated exact source SQL** against the same Cloudflare D1 database
before deployment. The corrected query returned the two latest
completed, previously unattested original MTP CPU Kaggle jobs:
`cortex-mtp-real-ci-44ed449f7631` and
`cortex-mtp-cache-ci-f7ced5ff65c5`, with valid source SHA and profile.
No database updates, GPU reservations or notebook re-submissions were
performed by this verification.

Current deployed Worker **v84, 100%**, version ID
`433b201e-e68b-43fc-b7d8-2b68c82d5412`, deployment
`d2f213fd-0b93-4788-a136-a20fdfdcd169`. Cloudflare independently
confirmed compilation and all **22 inherited bindings**, existing
SQLite Durable Object export, Kaggle/GitHub App/Modal secrets and
`KAGGLE_AUTORUN_ENABLED=0`. Once the normal durable alarm polls the
corrected code, only a real `CPU_PROOF_VERIFIED` with SHA256 and all
50 true PyTorch source tests can warrant PASS. A `COMPLETE` status
alone remains unverified. A third CPU-only source snapshot with
accepted-branch-only future MTP cache reconstruction was registered:
`cortex-mtp-repair-ci-f366e8fe5d7e`, exact SHA
`f366e8fe5d7efcfc39592e87d9b37e8d47706cad`, no GPU quota.

No GitHub Actions used or dispatched. Do NOT duplicate the previously
ambiguous original physical dual-T4 notebook; it is still independently
`PROOF_UNVERIFIED` after 60 bounded read-only provider checks.
