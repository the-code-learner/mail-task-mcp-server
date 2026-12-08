# CORTEX original Tiny FIM: immutable snapshot → Kaggle CPU CI → proof

## Purpose

Replace repeated manual GitHub Actions for the **new source-pinned CORTEX
FIM free-generation** gate. The authorized `cloudflareAPI` connector uses
account-authenticated D1 to register an immutable commit SHA; existing private
GitHub App source transfer, Cloudflare Durable Object dispatch, Kaggle CPU
execution and independent Cloudflare provider-output verification do the rest.

**No GitHub Actions, workflow_dispatch, notebook resubmission, public HTTP
routes, private-token exports, or automatic GPU allocation.**

## Versioned recipe

- Original CORTEX source branch:
  `research/native-fim-free-completion-gate-20261207` (or its reviewed
  successor), **but jobs ALWAYS pin the actual full 40-character commit**.
- Path: `ci/kaggle/cortex_native_public_code_cpu_worker_runner.py`.
- New schema:
  `cortex-worker-original-four-upstream-repos-native-4and8rank-FIM-neardup-free-v4`.
- Source-root whitelist, verified GitHub blob SHA-1 for each file, four true
  immutable upstream source/LICENSE pairs, multi-file PyTorch module closure
  and strict 1.8MB/120-file bounds remain enforced in the Worker.
- New unconditionally required source roots for post-v3 snapshots:
  `tests/test_original_public_code_neardup_audit.py`,
  `training/code_corpus_neardup_audit.py`,
  `training/native_tiny_fim_completion_eval.py`, and
  `tests/test_native_tiny_fim_completion_eval.py`.
  Earlier three explicitly recognized historical source SHAs retain their
  original test counts and evidence schemas; do **not** rewrite proof rows.
- 50 actual pytest cases expected on Kaggle CPU for the updated recipe,
  including 19 FIM generation tests, 4/8 process native neural proof,
  authentic upstream Git source audit, 2-seed real heldout Tiny training,
  full model/optimizer cold resume and generated FIM bytes versus unknown
  target. No 24B convergence/coding success claims.
- The Worker proof validator requires both `matched_fim_runs` with integer
  exact-completion counts 0–2, matching heldout SHA-256, canonical report
  self-hash, and a provider file SHA-256 before granting
  `CPU_PROOF_VERIFIED`.

## Idempotent snapshot transition (authorized operator)

1. Read the HEAD SHA with the connected GitHub app, compare it to the last
   D1 `approved_sha` and inspect the changed files. **Do not use a mutable
   branch name as the job source identifier.** Never modify the registered
   SHA of a project that still has QUEUED/SUBMITTED/RUNNING/UNCERTAIN jobs.
2. After reviewing the source, choose a **new immutable project_id** for the
   SHA. Use `cortex-fi-<first 10–12 SHA characters>` and the unique job_id
   `cortex-fi-ci-<first 10–12 SHA characters>`. Check both IDs for existing
   rows first; a repeated invocation with same IDs must be a no-op, not
   another provider request.
3. Insert the project and job in the dedicated `JOBS_DB` through the
   account-authenticated Cloudflare D1 API. Register new projects with
   `allow_internet=0`, `allow_modal=0`, `max_modal_jobs=0`,
   `max_kaggle_gpu_seconds=0`. Job `provider='kaggle'`,
   `profile='cpu'`, `planned_gpu_seconds=0`, timeout 3600s. Use bound
   query parameters, exact full SHA and `Date.now()` milliseconds. Keep
   existing global GPU and Modal budgets untouched.
4. The already-running Durable Object automatically dispatches admitted
   jobs and polls Kaggle. Leave jobs with an uncertain provider receipt
   untouched and **never submit a duplicate notebook**.
5. The separate read-only evidence verifier accepts only the new recipe's
   fixed schema/source SHA/Git blob+license identities and independently
   checks result hashes. `compute_jobs.state='COMPLETE'` alone is not
   sufficient: report PASS only with
   `compute_kaggle_ci_proofs.state='CPU_PROOF_VERIFIED'`.

Template D1 queries to run via `cloudflareAPI.execute` (account-authenticated,
not exposed via public HTTP):

```sql
SELECT project_id,approved_sha,enabled FROM compute_projects
WHERE project_id=?;
SELECT job_id,state,approved_sha,receipt_url,attempt_ms,finished_ms,error_code
FROM compute_jobs WHERE job_id=?;
SELECT job_id,state,evidence_sha256,error_code,attempt_count,last_checked_ms
FROM compute_kaggle_ci_proofs WHERE job_id=?;
```

Project registration template: `INSERT INTO compute_projects
(project_id,github_repo,approved_sha,enabled,allow_internet,
max_kaggle_gpu_seconds,allow_modal,max_modal_jobs,created_ms)
VALUES (?,'the-code-learner/CORTEX',?,1,0,0,0,0,?)`.

Job registration template: `INSERT INTO compute_jobs
(job_id,project_id,approved_sha,source_path,provider,profile,
timeout_seconds,planned_gpu_seconds,created_ms,not_before_ms)
VALUES (?,?,?,
'ci/kaggle/cortex_native_public_code_cpu_worker_runner.py',
'kaggle','cpu',3600,0,?,?)`.

Never issue write queries without first inspecting the exact immutable SHA
and checking for collisions. Existing `CPU_PROOF_VERIFIED` historical
results are immutable reference baselines; do not repeat them unless a new
source change invalidates their coverage.

## Deployment without Actions

A source/module change to the Cloudflare orchestrator itself requires a
reviewed exact Postmaster feature-branch SHA, account-authenticated
Cloudflare Workers script-content upload (`.../scripts/.../content`),
and a before/after audit of unchanged encrypted binding names, D1 IDs,
Durable Object class, schedules and deployed version. The content-only
endpoint avoids touching the Worker settings or secrets. Deploy no code
from branch HEAD without a verified immutable Git SHA, and fail closed
if another agent has changed the deployed Worker meanwhile.

**Snapshot refresh is a D1 registration operation, NOT a Cloudflare redeploy.**
The v4 future-recipe source closure uses file names and strict immutable
source SHA checks rather than a hardcoded single SHA, so new CORTEX commits
can be tested automatically under the same Worker implementation.

## Limitations

This automation is a **CI plumbing** mechanism. The FIM ablation's code
completion metric is tiny and heldout-source-specific; it does not prove that
CORTEX writes functional source code or that MTP improves accuracy/speed.
Large datasets, 24B model pretraining and physical distributed GPU neural
restarts require distinct source-based approvals and verified hardware gates.

## First real no-Actions snapshot dispatch — 2026-12-07

- Exact immutable CORTEX source SHA:
  `ca80e4cbb435937805b9a678b0b40dd6c62b0923`.
- Registered D1 project `cortex-fi-ca80e4cbb435`, enabled with zero
  GPU seconds, no internet and Modal disabled. Job
  `cortex-fi-ci-ca80e4cbb435` uses Kaggle CPU and 3600s timeout.
- Cloudflare first accepted/actually submitted the job to the Kaggle notebook
  [mcp-cortex-fi-ci-ca80e4cbb435](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-ca80e4cbb435).
  Its source was fetched by the account's private GitHub App using the new
  four-upstream-source native 2D bundle recipe (not publicly downloadable).
  **Provider SUBMITTED is not CPU_PROOF_VERIFIED.** Check the D1 proof row
  before declaring a PyTorch test pass.
- Actual live Worker content uploaded directly by the authorized Cloudflare
  API, with unchanged 22 existing bindings and zero GitHub Actions:
  * version `083b3a8e-2fb7-4618-add7-90d795926adb`: new v4 FIM source/proof
    and historic v3 compatibility;
  * version `fd0c0265-861d-48ef-8271-4dda10b7208d`: bounded 60s
    CI CPU proof polling only when a recent eligible Kaggle job is active;
    otherwise preserve five-minute low-cost idle cadence.
- Historical v3 verified proof remains accepted. Independent offline V8
  verifier regression accepted the new v4 schema and rejected eight hostile
  proof mutations: ten of ten checks passed. The future/old-schema Node
  test source is in `kaggle-ci-v4-offline.test.mjs`, to be run with
  `node --test` on a non-GitHub-Actions CPU runner as part of normal CI.

Do **not** deploy a new version or register a fresh job solely because a
provider is still running. Once this pinned snapshot is `CPU_PROOF_VERIFIED`,
reuse it as the reference until actual source changes require a new SHA.

## First real v4 acceptance and second immutable cached-decode snapshot

- Original source `ca80e4cbb435937805b9a678b0b40dd6c62b0923`:
  `cortex-fi-ci-ca80e4cbb435` reached **COMPLETE** and independent
  `CPU_PROOF_VERIFIED` with exact 50 real PyTorch/real-source/4+8-rank
  tests. Provider JSON evidence SHA-256
  `a29ef3ae569378f5c1907b2224dc13546cf52fca48dc7bef8c598265556ed13d`.
  The two source-independent 8-step original Tiny FIM results had **0 of 2
  exact free-generation holes per seed** for BOTH baseline and auxiliary MTP;
  tiny/untrained inference quality remains unproven despite successful
  engineering gates. There was no GPU reservation or GitHub Actions run.
- Newly prepared cached-decoder source snapshot
  `c3250f77d5f3bab5edf2b2f61eccf2018c41cff4`, exact research branch
  `research/native-fim-cache-decode-20261207`:
  project `cortex-fi-c3250f77d5f3` and job
  `cortex-fi-ci-c3250f77d5f3` were registered idempotently for Kaggle
  CPU, same v4 runner, expected 50 pytest cases, zero GPU seconds and no
  Modal access. This new code requires original full-prefix vs incremental
  Hybrid/mHC autoregressive-cache parity and actual cached FIM completion
  in the real-source two-seed ablation. **Status on registration: QUEUED**;
  never treat as an independently verified result until its unique proof
  is `CPU_PROOF_VERIFIED`.
- **No new Worker deployment was required for the second snapshot.** The
  generic source-locked v4 recipe ships the same fixed audited root files
  at the newly registered GitHub commit SHA and validates each Git blob. This
  demonstrates the operational purpose of snapshot decoupling.

## Per-token causal-cache parity source — third pinned job

New CORTEX exact SHA `b23bfdffa2cb40a49b0e91cdc5f29fbfff6af652`,
branch `research/native-fim-cache-parity-20261207`, adds a strict host-only
causal full-prefix reference check **on each generated token**, not merely
aggregated FIM exact-completion counts. The new `verify_cache_parity=True`
mode records an aggregate FP32 maximum logit drift, checks finite full and
cached logits and rejects a different greedy next token. It never uses the
heldout target as a forward input. The original PyTorch Hybrid and mHC3
models, plus two source-real FIM ablations, must satisfy this gate.

The 19-case direct FIM module has a cache-aware deterministic oracle and an
explicit adversarial divergent-cache rejection. **18/18** standalone CPU
anti-leakage/cache-oracle cases passed locally on `torch 2.10.0+cpu`; the
one original Hybrid/mHC integration case was deliberately not included in
that lightweight local harness. It remains mandatory in the separate full
source-bound Kaggle 50-case suite.

Kaggle project `cortex-fi-b23bfdffa2cb`, job
`cortex-fi-ci-b23bfdffa2cb`, CPU only, zero GPU seconds, no internet/no
Modal, registered with a one-minute initial not-before guard so the previous
`c3250f77d5f3...` source run can advance. The Worker requires **no new
module upload or secret change**. Neither QUEUED nor SUBMITTED nor COMPLETE
alone is PASS: only the independent matching
`compute_kaggle_ci_proofs.state=CPU_PROOF_VERIFIED` is acceptance. Do not
resubmit a provider-unknown job or modify the approved SHA of an active
snapshot.

## Source-pinned neural results and disk-streaming fourth snapshot

- **Verified** original cached decoder source
  `c3250f77d5f3bab5edf2b2f61eccf2018c41cff4`: 50 real Kaggle CPU tests,
  receipt `compute_kaggle_ci_proofs.state=CPU_PROOF_VERIFIED`, SHA-256
  `5d7a8a2589d2015b05284d4c964ffe9a948aa537bd48e0cbcd220a24d5f77d55`.
  This covers actual mHC/KDA/TopK PyTorch cached generation and two real
  upstream-repository heldout 8-step source FIM seeds. It does NOT prove
  per-emission full-prefix cache parity, which is an additional newer gate.
- Third per-token cache gate source `b23bfdffa2cb40a49b0e91cdc5f29fbfff6af652`,
  Kaggle job `cortex-fi-ci-b23bfdffa2cb`, was running at this update.
  Do not promote its source-level new parity claims until proven independently.
- **New P0-B disk-backed read-verified code corpus source**
  `f1ebc8545eb757aaf1ad4e9c08a02c05b6537792`, research branch
  `research/native-verified-streaming-corpus-20261207`:
  new `training/verified_code_streaming.py` stores only SHA-256 file-chunk
  indices and reads source windows by POSIX `pread`, preserving historical
  repository-split/manifest IDs and exact seeded FIM/LM coordinates.
  The existing Kaggle 50-case public-code suite now checks in-memory/disk
  sample parity, mutation failure and real source Tiny train+MTP+AdamW
  optimizer cold resume with streaming seed 2028. New D1 project
  `cortex-fi-f1ebc8545eb7`, job `cortex-fi-ci-f1ebc8545eb7` queued
  with zero GPU seconds, source-only GitHub SHA, delayed initial admission
  to limit overlap. **The new source does not have a proof yet.**
- No new Cloudflare Worker deploy, encrypted binding modification, public
  endpoint, Modal spend or GitHub Actions was necessary for either new
  source-only snapshot. For exact details and limits see
  [disk corpus research dossier](https://github.com/the-code-learner/CORTEX/blob/research/native-verified-streaming-corpus-20261207/docs/CORTEX_NATIVE_VERIFIED_DISK_STREAMING_CORPUS_20261207.md).

## Source snapshot supplant safety — bounded RAM before Kaggle admission

During review of the new streaming source, an API misuse case was identified:
a future caller could ask for a very large disk window even with bounded
*on-disk metadata*. The loader was tightened before the new source was
permitted into Kaggle with `MAX_WINDOW_BYTES=1<<20` and
`MAX_BATCH_SOURCE_BYTES=8<<20`. Both limits are now covered by adversarial
assertions in an existing source-bound test case. This is a new commit SHA,
**not** an in-place mutation of an approved source.

The first draft source `f1ebc8545eb757aaf1ad4e9c08a02c05b6537792`
was already in D1 as job `cortex-fi-ci-f1ebc8545eb7`, but was
**QUEUED with no provider attempt/receipt**. Its project
`cortex-fi-f1ebc8545eb7` was set `enabled=0` via authenticated D1
*before provider admission*; no Kaggle job was created for that source.
The superseding, protected full Git SHA is
`ba998d2dd426cc7f9838c940b8512e21f1f37618` with its unique D1
project `cortex-fi-ba998d2dd426` and CPU-only job
`cortex-fi-ci-ba998d2dd426`, temporarily scheduled no earlier than
one minute after registration. Status at registration: **QUEUED**, not
verified. Both jobs reserve **zero GPU seconds**. The private snapshot
transfer keeps the exact same Worker v4 binary and secrets.

This replacement applies ONLY to an unsubmitted job. An UNKNOWN,
SUBMITTED, RUNNING or provider-UNCERTAIN job must NEVER be rewritten,
released, or resubmitted to claim that it used a newer SHA. Old receipts
stay permanently tied to the SHA they actually executed.

## Per-token original mHC/KDA/TopK cache proof — fully accepted

The third original CORTEX source snapshot `b23bfdffa2cb40a49b0e91cdc5f29fbfff6af652`,
Kaggle job `cortex-fi-ci-b23bfdffa2cb`, has now independently reached
**`CPU_PROOF_VERIFIED`** with all **50** source-locked PyTorch/real-upstream
neural cases passing. SHA-256 evidence:
`ce7164aa54aeffd29fcc97c476c5d3bfc1030274ef9e79c0df284c7668283115`.
The canonical receipt explicitly records
`real_heldout_per_token_full_prefix_cache_parity_verified=true` and both
original independent seed reports carry
`per_token_full_prefix_cache_parity=true` on genuine heldout repository
bytes. This proves per-token greedy equivalence **only for the tested Tiny
configurations**; it is not measured latency or full 24B trained quality.

[Original accepted Kaggle notebook](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-b23bfdffa2cb).
The fourth source-lock disk-streaming test is still independent and needs
its own final `CPU_PROOF_VERIFIED` row, even though its source is based on
the now-verified third snapshot.

## Source streaming and full native four/eight-rank training gate

The revised, bounded disk source `ba998d2dd426cc7f9838c940b8512e21f1f37618`
was submitted by the existing Worker to the private Kaggle CPU notebook
[mcp-cortex-fi-ci-ba998d2dd426](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-ba998d2dd426).
Submission does not yet prove the new SHA-chunk disk/manifest/streaming
Tiny source tests or matched cold restart; see its independent D1 proof.

A *further* source revision on branch
`research/native-2d-fsdp2-streaming-source-20261207` now integrates the
same SHA-verified disk windows with the original
`training/mhc_dp2ep2_native_checkpoint.py` true distributed trainer.
Its existing source-original 4rank DP2EP2 shared FSDP2 E32 test performs
uninterrupted RAM training versus 2-step disk-backed checkpoint plus
fresh-rank 2-step disk restart. The independent 8rank DP1EP8 E32 test
also does 3-step RAM versus 1+2-step disk cold optimizer/model restart.
Both must refuse changed real Git upstream code before DCP deserialization
and attain exact original model/optimizer and heldout SHA/CE equality.
The original DCP fingerprint intentionally excludes loader implementation
but includes immutable source bytes, so cross-reader cold resumption cannot
mask data changes. The fixed 50-test Kaggle recipe will require both
source-attested result fields before output.

**Do not register the native distributed source snapshot as verified solely
because earlier CPU Tiny source tests passed.** The next immutable SHA is
reviewed independently and requires a separate Kaggle CPU receipt. Neither
new work triggers GitHub Actions, a Modal allocation nor GPU reservations.

## Fourth 50-case proof PASS; fifth true native 4+8-rank neural CI registered

- Source **`ba998d2dd426cc7f9838c940b8512e21f1f37618`**
  (`cortex-fi-ci-ba998d2dd426`) reached Kaggle provider `COMPLETE` and
  **independent `CPU_PROOF_VERIFIED`**: all 50 original PyTorch+real Git
  code tests passed, including source SHA-chunk disk streaming, deterministic
  RAM/disk FIM sampling parity, in-place source-tamper rejection, native
  three-stream training seed 2028 and strict original AdamW cold resume.
  Canonical evidence SHA-256:
  `7e7c4b208298236f3921a633cdfd3a55b740dcc5d951bc838d3512e23c9c9064`.
  [Provider notebook](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-ba998d2dd426).
- The prior superseded unsubmitted draft project
  `cortex-fi-f1ebc8545eb7` is DISABLED and its never-admitted job was
  additionally parked at `not_before_ms=4070908800000` so it does not
  repeatedly fill the Worker queue. No Kaggle submission or GPU cost.
- **New true original native 2D experiment** reviewed SHA
  `eb5d00d1ae57b057bd4fbd2edf887a851d33027d`, research branch
  `research/native-2d-fsdp2-streaming-source-20261207`, is now registered
  as project `cortex-fi-eb5d00d1ae57`, CPU-only job
  `cortex-fi-ci-eb5d00d1ae57`. The unique new immutable source extends
  the disk loader to the ORIGINAL 139 KB distributed neural trainer and
  checks a true 4-rank DP2EP2 shared FSDP2 E32 **RAM-trained native DCP**
  restarted on verified disk source in fresh ranks, plus an 8-rank DP1EP8
  E32 RAM-origin checkpoint restored on verified disk, both with full
  optimizer and heldout SHA/CE exactness. Source-file mutation must be
  rejected before DCP deserialization. Current state at registration:
  **QUEUED, UNVERIFIED**, no GPU reservation. The Worker v4 remains unchanged.

This fifth neural proof is stronger than the previously verified tiny
single-process disk loader; do not call it successful until its own exact
`compute_kaggle_ci_proofs.state=CPU_PROOF_VERIFIED` and evidence hash exist.

## First real native distributed RAM→disk DCP job: provider submitted

Exact original source `eb5d00d1ae57b057bd4fbd2edf887a851d33027d`,
job `cortex-fi-ci-eb5d00d1ae57`, reached **SUBMITTED** (not PASS) and
Kaggle returned the private [notebook receipt](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-eb5d00d1ae57).
The 50-case approved source recipe includes both distinct real 4rank DP2EP2
and 8rank DP1EP8 tests of fresh-rank resume after **switching data loading
from verified RAM to SHA-verified disk**. The report's `real_original_4rank_ram_to_verified_disk_DCP_cold_resume_exact`
and `real_original_8rank_ram_to_verified_disk_DCP_cold_resume_exact`
are guarded by the original neural tests; Cloudflare still requires the
independent source SHA + exact 50-test + canonical proof receipt before
promoting results. The Postmaster Worker binary/22 bindings remain
unchanged. No GitHub Actions, Modal or CUDA allocation.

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

## Eighth source-attested global-disjoint real FIM neural Kaggle job — 2026-12-08

D1 project `cortex-fi-40bc4a4826f4`, exact original source SHA
`40bc4a4826f4bdf9d194a5ba0c8a4ca7fcda4ea7`, job
`cortex-fi-ci-40bc4a4826f4`, CPU profile, source-only GitHub App bundle,
**0 planned/reserved GPU seconds**, Modal disabled, no public network.
Kaggle provider has accepted the immutable source and returned
[notebook receipt](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-40bc4a4826f4).
State at latest read: **RUNNING** with no CI error, not yet proof verified.

New scope: true original mHC3/KDA/compressed-TopK Tiny 261-symbol causal
FIM baseline versus parallel-MTP train/heldout ablation on actual
`pytest`/`requests` train, independent `flask`/`httpx` heldout.
An ADDITIONAL real eight-step seed2027 source-disjoint FIM neural
AdamW run uses SHA-chunk disk windows, source-SHA-keyed disjoint raw
train positions, exact model/optimizer cold continuation, and unchanged
heldout CE/free greedy FIM coordinates. The original seed2027 RAM and
seed2028 disk runs remain mandatory. The same 50-case pytest runner
now validates numeric baseline and MTP heldout CE and new sampler SHA.
A second independent source mode deliberately changes train window
coordinates while preserving model initialization; this is a measured
ablation, not an a priori claim of MTP or model quality gain.

The follow-up branch
`research/native-2d-disjoint-checkpoint-source-20261208` further
stages this globally unique source train schedule inside the original
4-rank DP2EP2 and 8-rank DP1EP8 FSDP2 E32 neural trainer itself,
with the sampler SHA in the *checkpoint fingerprint*. Separate real
four/eight OS-process source training, native model/optimizer cold
resume across RAM→disk, and wrong-sampling-mode DCP refusal are now
tested in the same source-locked 50-case Kaggle recipe, but the newer
branch must receive a NEW immutable source SHA and separate proof.
**Do not prematurely queue it solely on provider SUBMITTED/RUNNING**:
inspect the eighth source's independent proof and diagnose first.

The existing Worker binary and all bindings remain unchanged. No
GitHub Actions workflow was triggered or spent by this work.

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

## Native 2D exact source original disjoint DCP submitted; future trained MTP draft gate

The ninth exact source, SHA `9af3d933ad784f4d9985761130d80228334572e2`,
job `cortex-fi-ci-9af3d933ad78`, reached **SUBMITTED** on Kaggle CPU;
[actual provider receipt](https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-9af3d933ad78).
This is not `CPU_PROOF_VERIFIED` until the full 50 original tests
and canonical evidence SHA are independently checked. The CPU job
performs additional actual four/eight OS-rank source-SHA nonoverlapping
training, native shared FSDP2/EP AdamW owner cold DCP continuation,
wrong-sampler fingerprint rejection, bounded full 24B Git source
pre-GPU reading, and source-matched FIM split RNG. No physical GPUs
or GitHub Actions were used.

A following CORTEX research branch
`research/native-mtp-verified-speculative-real-fim-20261208` now adds
actual trained parallel MTP **future-token speculative drafts** on
heldout authentic Git-source FIM prompts. It verifies all generated
output tokens against the original independent causal KDA/TopK/mHC
cache and records real accepted/proposed draft counts, full-prefix
verifier forward calls, and output SHA. It deliberately does NOT
claim runtime acceleration or a sequential DeepSeek MTP variant.
The existing 50-case Kaggle source recipe will require exact new-source
acceptance, after a fresh Git SHA review and successful prior ninth
provider proof. Do not register an unsupported mutable branch name,
re-use the ninth provider receipt or trigger GitHub Actions.

## Ninth original native source job FAILED — source-scope defect isolated (2026-12-08)

Exact immutable ninth source `9af3d933ad784f4d9985761130d80228334572e2`,
job `cortex-fi-ci-9af3d933ad78`, provider notebook
`https://www.kaggle.com/code/itsameeee/mcp-cortex-fi-ci-9af3d933ad78`:
**provider terminal ERROR**, D1 state `FAILED`, proof
`PROVIDER_FAILED`, error code `provider-terminal-failure`,
`compute_kaggle_ci_diagnostics.state=NO_TEST_LOG_IN_OUTPUT`.
No authoritative Kaggle Python traceback was available to the Worker;
never call this proof a PASS or invent a provider error message.

Independent source inspection revealed a concrete likely root cause:
`training/mhc_dp2ep2_native_checkpoint.py` accidentally put
`if schedule_receipt is not None: fingerprint[...]` inside the
`_build_model` FSDP2 sharding helper (around line 178), where
`schedule_receipt` and `fingerprint` are NOT defined, rather than
inside `run()` after the source manifest and fingerprint are built.
This was a misplaced string-based source edit, capable of raising an
early `NameError` on all real original distributed model builds.

In the NEW distinct CORTEX branch
`research/native-mtp-verified-speculative-real-fim-20261208` the
errant block was removed from the sharding helper and inserted in
`run()` after SHA-verified source admission and before DCP load.
An AST-based assertion was added to the existing original upstream
source test to reject any run-only `schedule_receipt`/`fingerprint`
references in native `_build_model`/`_shard_model` helpers while
requiring the source schedule fingerprint in `run()`.
The branch additionally tests trained real-source MTP future draft
acceptance versus an independent original incremental causal cache.
**No independent proof exists for this corrective snapshot yet.**

Never re-submit the FAILED ninth job or change its pinned Git SHA.
Register the corrected Git HEAD as a NEW D1 project/CPU-only job after
review; only its own successful 50-test independent source receipt
would establish the correction. No GitHub Actions, Modal or GPU billing.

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
