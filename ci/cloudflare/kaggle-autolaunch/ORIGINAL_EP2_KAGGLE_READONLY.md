# CORTEX original Tiny EP2 Kaggle 2×T4 offload — read-only physical proof monitor

**2026-12-07:** The source-pinned notebook was submitted ONCE on 2026-12-06. This monitor cannot submit, rerun or allocate GPU.

## Fixed identities

- Private Kaggle notebook: `itsameeee/cortex-ep2-t4x2-cpu-offload-47692803180-1`
- Original CORTEX source SHA: `3d499885ace4243f7b6d1188998c52cbadbb22de`
- Expected result: `cortex-native-ep2-t4x2-offload-result.json`
- D1 row ID: `original-ep2-cpu-offload-47692803180-1`
- D1: `JOBS_DB.compute_external_kaggle_proofs`
- Code module: `kaggle-original-ep2-readonly.mjs`, function `pollExistingKaggleEp2()`
- [Original CORTEX research runbook](https://github.com/the-code-learner/CORTEX/blob/research/av-exact-sync-audio-video-cpu-20261206/docs/CORTEX_24B_REAL_KAGGLE_TWO_T4_ORIGINAL_NEURAL_TINY_EP2_CPU_ADAMW_RUNBOOK_20261206.md)

## Read-only runtime

The existing `KaggleAlarmClock` Durable Object invokes this monitor alongside the existing Kaggle queue and Modal CPU poll. It only acts on the exact approved D1 row and runs a compare-and-set claim (at most once per 15 minutes). Provider read uses existing encrypted `KAGGLE_API_TOKEN` scoped to `KAGGLE_USERNAME=itsameeee`.

- It issues **only status and output-list reads** of the existing Kaggle notebook. Never `SaveKernel`, kernel push, training retry or GitHub Actions.
- A QUEUED/PREPARING/PENDING/RUNNING provider status stays **unverified**. ERROR/CANCELLED becomes PROVIDER_ERROR.
- A COMPLETE provider status is **not** a GPU proof. A unique exact result filename must be present in the authenticated output listing.
- Only allowlisted HTTPS output-storage hosts may be downloaded, with **no Kaggle bearer header** and no redirects. Raw report size ≤64KiB.
- Verify report source SHA; distinct original EP2 and CPU-offload schemas including top-level offload flag; two CUDA/NCCL ranks with 16 disjoint experts each; mHC3/KDA/TopK; full forward, gradients, AdamW, caching, disjoint train/heldout digests and physical memory/optimizer transfer telemetry.
- Only all checks passing may persist `GPU_PROOF_VERIFIED` with a server-derived SHA-256 and source report JSON. Otherwise record an explicit bounded error or `PROVIDER_COMPLETE_UNVERIFIED`.
- All pending and failure cases are non-duplicating; the provider notebook is never re-executed by this monitor.

Read-only Cloudflare MCP D1 operator query:

```sql
SELECT proof_id, state, provider_phase, last_checked_ms, error_code,
       evidence_sha256,
       CASE WHEN evidence_json IS NULL THEN 0
            ELSE length(evidence_json) END AS evidence_bytes
FROM compute_external_kaggle_proofs
WHERE proof_id='original-ep2-cpu-offload-47692803180-1';
```

## Proof boundaries

This is **original Tiny** mHC/KDA/TopK EP2 with CPU AdamW master/moment offload, not 24.03B EP8 training, not four-GPU FSDP2, not convergence or model quality.

The source validator passed **9/9 offline synthetic threat-model tests** on 2026-12-07 (source/rank/GPU/optimizer tampering, auth, provider status strictness, storage redirects, D1 atomic write). A suite pass is **not** a real physical Kaggle result. At registration the D1 `WAITING` value meant the monitor was not yet called, not a provider phase.

## Real provider COMPLETE and exact Kaggle output storage — 2026-12-07

The first LIVE read-only provider status was **COMPLETE** for the *already submitted* notebook, but the result URL host did not match the initial strict allowlist. That read was recorded `state=UNKNOWN`, `error_code=unapproved-provider-output-url`, not physical GPU PASS; no file bytes were read and no second GPU job was submitted.

Worker v38 safely captured **only** the returned output hostname `www.kaggleusercontent.com` and scheme `https`, never the signed URL path/query. Kaggle itself uses this dedicated notebook-output origin; the owner verified it using public Kaggle references. Worker **v39** `0d32dc3c-1b0b-4d47-aa28-25deef665f44` now allows this **exact** HTTPS hostname in its output-only no-bearer, no-redirect path, alongside its earlier exact host allowlist. The 11/11 offline security suite verifies successful Kaggle-hosted JSON parsing and ensures proxy/Kaggle secrets never reach the output storage.

The D1 retry gate was cleared only for this known negative read-only provider output; the existing Durable Object will run the same exact previously submitted kernel's provider output check on its next alarm. If valid CUDA/optimizer evidence is not returned, the registry remains unverified. **Do not declare a physical GPU PASS from the provider's COMPLETE state alone.**
