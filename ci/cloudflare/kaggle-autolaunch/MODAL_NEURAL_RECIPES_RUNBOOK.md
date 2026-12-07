# CORTEX original neural CUDA recipe runner on Modal

**Evidence boundary: 2026-12-07 15:27 UTC.** The app is deployed and protected; the first neural test is queued, **not yet executed** at this timestamp. This is separate from already physically verified T4, T4×2 and L4 hardware memory canaries.

## Private immutable source and trust

- App `cortex24b-neural2` on Modal secondary workspace `andanotheroneandanotherone`, environment `main`.
- Protected endpoint `https://andanotheroneandanotherone--cortex24b-neural2-bridge.us-east.modal.run` (Modal Proxy Auth; Cloudflare encrypted _2 token pair; no public submit endpoint).
- Immutable CORTEX source `0ddc9707c615d18f8155e567e3dd319facec40b0` on private branch `ci/modal-neural-tests-20261207` (based on advanced research source).
- Deployment-only [GitHub Action 47853108560](https://github.com/the-code-learner/CORTEX/actions/runs/47853108560) verified CPU-only source tests, installed PyTorch CUDA and deployed without invoking GPUs.
- Modal source `ci/modal/cortex_modal_neural_bridge.py`, static tests `ci/modal/test_neural_bridge_static.py`; only fixed allowlisted pytest nodes, not arbitrary scripts, shell requests or user-provided Python.
- The Cloudflare Worker v44 was staged with `COMPUTE_MODAL_NEURAL_ENABLED=0`: verifies exact SHA + Proxy Auth + app identity before GPU admission. D1 stores no secrets.

## Allowed exact neural CUDA tests

| Recipe ID | Immutable original pytest node | Hardware |
| --- | --- | --- |
| `mhc_kda_topk_ep2_cpu_adamw` | `tests/test_mhc_ep2_device_oracle.py::test_real_two_physical_t4_cuda_nccl_ep_cpu_offload_vs_dense_oracle` | two T4 |
| `kda_fsdp2_resume_fp32` | `tests/test_kda_fsdp2_cuda.py::test_real_two_gpu_nccl_kda_shards_and_resume` | two T4 or L4 |
| `hybrid_tiny_fsdp2_shards` | `tests/test_hybrid_fsdp2_cuda.py::test_real_two_gpu_fsdp2_meta_shards_and_peak_vram` | two T4 or L4 |

The first recipe invokes actual original mHC3/KDA/TopK EP2 PyTorch code with NCCL two-rank ownership, exact original source train/heldout split, forward/global gradient and optimizer parity, CPU AdamW master/moment transfers, cache equivalence, per-rank VRAM and a real heldout loss. A test requires actual physical CUDA; CPU mocks do not qualify.

The source is packaged into a GPU image; no private GitHub credentials or raw Python are sent with the runtime request. No 24B full model training is claimed.

## USD reservations and global GPU concurrency

New tables `compute_modal_neural_apps` and `compute_modal_neural_jobs` live in Cloudflare `JOBS_DB`. Reproducible idempotent migration: [compute_modal_neural_schema.sql](compute_modal_neural_schema.sql).

The **hardware** and **neural** queues atomically check BOTH sets of in-flight/UNCERTAIN GPU jobs to enforce **one global GPU job**. Both share USD reservations in the same workspace UTC billing cycle. Timeout 120–600s, T4/L4 two devices, <=200 cents software reservation per job. Conservative rate = 150% estimated GPU+CPU/memory cost plus 10-cent buffer and rounding. Workspace meter + all committed GPU reservations cannot exceed 2300 cents of the reported 3000-cent monthly free-credit amount, leaving a 700-cent buffer. Provider billing must be fresh (<=6h), zero billed cost, verified protected app, exact source SHA. Missing data fails closed. A provider `UNCERTAIN` state **retains its reservation and blocks another job**.

First row created in a disabled state:

```text
job_id=cortex-neural-original-ep2-20261207a
recipe_id=mhc_kda_topk_ep2_cpu_adamw
gpu_type=T4
gpu_count=2
timeout_seconds=600
source_sha=0ddc9707c615d18f8155e567e3dd319facec40b0
state=QUEUED
```

An authenticated private Durable Object alarm polls and may submit **only after** app and billing gates pass and `COMPUTE_MODAL_NEURAL_ENABLED` is separately set to `1`. GitHub Actions are used only for deployment, never training. A provider receipt means `SUBMITTED`, not `COMPLETE`. Physical neural result requires full source/rank/gradient/optimizer report and Python-generated JSON SHA256, independently verified in Cloudflare.

## Read-only operator queries

```sql
SELECT alias,app_url,approved_sha,enabled,verified,last_probe_ms,error_code
FROM compute_modal_neural_apps ORDER BY alias;
SELECT job_id,state,source_sha,recipe_id,gpu_type,gpu_count,
 timeout_seconds,workspace_alias,reserve_cost_cents,receipt_url,
 error_code,evidence_sha256,attempt_ms,finished_ms
FROM compute_modal_neural_jobs ORDER BY created_ms DESC LIMIT 10;
```

Tests of the Cloudflare module `modal-neural-compute.test.mjs` passed **9/9 synthetic negative/positive source, quota and result-admission cases** on 2026-12-07. This is NOT a physical GPU run.

## Follow-on engineering

Once the first original mHC/KDA/TopK EP2 CPU AdamW neural recipe is physically validated, extend the private recipe allowlist for FSDP2/meta-init and exact distributed checkpoint/restart. None of these short acceptance tests is equivalent to a fully trained 24.03B model.
