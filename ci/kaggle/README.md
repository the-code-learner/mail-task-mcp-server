# Postmaster MCP v10 — Kaggle CPU/T4 compute offload

**Goal: preserve GitHub Actions minutes until 31 December 2026.**

The original development security PR #209 triggered **14 simultaneous GitHub workflows** for one changed Rust worker. Do not use another PR push merely to execute duplicate Rust builds. This directory creates **private, explicitly launched Kaggle script kernels**; it DOES NOT add any GitHub Actions trigger or automatic Kaggle schedule.

Kaggle CLI: https://github.com/Kaggle/kaggle-cli/blob/main/docs/kernels.md

## CPU: real Rust, Python and Wasmtime tests (the useful profile)

Prepare the **exact approved commit SHA** and branch:

```bash
python ci/kaggle/prepare.py --owner YOUR_KAGGLE_USERNAME --mode cpu \
  --branch ci/v10-kaggle-cpu-t4-offload-manual-only \
  --sha REPLACE_WITH_LATEST_EXACT_BRANCH_SHA

# Safe save: DOES NOT run a Kaggle session
kaggle kernels push -p ci/kaggle/generated/cpu --no-run

# Explicitly consumes KAGGLE CPU, NOT GitHub Actions minutes
kaggle kernels push -p ci/kaggle/generated/cpu

kaggle kernels status YOUR_KAGGLE_USERNAME/postmaster-v10-cpu-security
kaggle kernels output YOUR_KAGGLE_USERNAME/postmaster-v10-cpu-security -p ci/kaggle/output
```

The generated notebook downloads only the **public** GitHub source and checks the exact pinned commit before executing it. Each Python unittest suite now records the number of cases **actually executed** and **skipped**. A suite with zero executed cases is an error even if unittest exits 0. A partial suite produces `PASSED_WITH_SKIPS` and is never presented as full Linux sandbox acceptance. Kaggle kernel capability checks are visible alongside each suite's status. The Kaggle preparation scripts are tested **offline** before Cargo or any security suite starts. CPU coverage now includes original signed Rust Wasmtime installation, actual multi-step signed owner access, supervised upgrades, the new complete-sandbox admission checks and whole-snapshot remote witness regression. Linux Landlock ABI is probed from the Kaggle kernel: ABI >=3 makes the real denial test mandatory; unsupported or blocked kernels are reported explicitly and do not count as isolation acceptance. Rust compile + unit tests happen **once**, followed by multiple original signed Wasmtime/kernel seccomp/Landlock/mTLS/permission witness Python suites in the same CPU runtime. If the Kaggle container starts as UID 0, security probes explicitly demote to a nonroot UID. A kernel lacking required permissions may skip optional Landlock or user-namespace acceptance; such a skip is **not proof** of deployment isolation. The JSON result names the executor and records every step.

Allow Kaggle Internet only for downloading the public repo and development dependencies; never upload Postmaster email archives, production tokens, private keys, signed user JWTs or live SQLite databases to Kaggle. All test certificates and fixture DBs are ephemeral.

## GPU T4 ×2: only real CUDA-compatible workloads

The explicit local helper `python ci/kaggle/launch_both.py --owner YOUR_KAGGLE_USERNAME --sha "$(git rev-parse HEAD)" --run` submits both CPU and T4 profiles after their private metadata is generated. To spend more of the available GPU quota productively, add `--t4-hours 4` (0..6 hours): this requests a bounded dual-T4 CUDA differential soak, sampling the **original Core validation logic** against vectorized GPU digest classifications. It produces periodic `postmaster-v10-t4-soak-checkpoint.json` evidence; an interrupted run is never marked complete. The default 0 hours runs only the short baseline fuzz. Without `--run`, it submits versions with `--no-run`, consuming no Kaggle compute. Source branch must still resolve to the exact SHA; update to the latest reviewed SHA before a new run.

```bash
python ci/kaggle/prepare.py --owner YOUR_KAGGLE_USERNAME --mode t4 \
  --branch ci/v10-kaggle-cpu-t4-offload-manual-only \
  --sha REPLACE_WITH_LATEST_EXACT_BRANCH_SHA
kaggle kernels push -p ci/kaggle/generated/t4 --no-run
# Performs real dual-T4 witness digest mutation fuzzing:
kaggle kernels push -p ci/kaggle/generated/t4 --accelerator NvidiaTeslaT4
```

**GPU-specific real workload:** `ci/kaggle/gpu_fuzz.py` now uses **both T4 CUDA devices** for randomized full 64-hex digest generation and then checks **200,000 genuine original Core witness states** plus **over 600,000 mutated invalid witness payloads** through the unmodified Python `_state` and `_decode_json` validators. It writes `postmaster-v10-t4-fuzz-result.json` and refuses to mark a GPU job passed unless both devices and all checks complete. This tests the real v10 witness parsing boundary but does **not** replace actual signed Rust/Wasmtime execution, sandbox isolation or remote anti-rollback acceptance; keep those on Kaggle CPU. Rust and SQLite themselves are not GPU-accelerated.

## No silent remote execution or GitHub minutes

- Both generated kernels use `is_private=true`; source SHA pinned and verified.
- `prepare.py` creates local files only. It never authenticates, calls Kaggle, starts sessions or pushes to GitHub.
- `kaggle kernels push` starts a session by default. `--no-run` explicitly prevents it.
- Do not put Kaggle API credentials in code or in GitHub commits. Configure the official CLI using your Kaggle account's API authentication **on a trusted machine**.
- The Kaggle API CLI and account are **not connected to this ChatGPT session**. No Kaggle job has been launched; do not claim remote test success until a real Kaggle run reports it.
- Kaggle resources themselves have availability and usage limits. Execute one grouped CPU job per milestone and reserve GPU sessions for actual CUDA tests.
- Kaggle execution is development testing, **not** a substitute for final acceptance tests on the intended nonroot Linux/Portainer host with cgroup, namespace and Landlock support.
- No GitHub workflow dispatch, PR push, automatic schedule, production YAML change or hidden cloud cost is part of this offload.

As soon as a Kaggle run has an authenticated result, a maintainer can attach the `postmaster-v10-cpu-result.json` artifact to the draft PR discussion. The source commit and status are included; do not mark CI green from a GPU smoke alone.

## Immutable CPU validation through the authenticated compute Worker

The entrypoint `ci/kaggle/v10_continuous_cpu.py` is an immutable-source Jupyter notebook cell that receives the Cloudflare D1-approved full Git SHA and repo in a preceding non-secret code cell. It fetches the reviewed `kernel-template.py` from that exact commit, verifies all four placeholders once and clones the pinned Postmaster branch, refusing unexpected HEAD. New security suites and Linux hostile-probe checks run in the Kaggle CPU matrix; missing delegated cgroup records as SKIPPED, not production acceptance.
