# Postmaster MCP v10 — Kaggle CPU/T4 compute offload

**Goal: preserve GitHub Actions minutes until 31 December 2026.**

The original development security PR #209 triggered **14 simultaneous GitHub workflows** for one changed Rust worker. Do not use another PR push merely to execute duplicate Rust builds. This directory creates **private, explicitly launched Kaggle script kernels**; it DOES NOT add any GitHub Actions trigger or automatic Kaggle schedule.

Kaggle CLI: https://github.com/Kaggle/kaggle-cli/blob/main/docs/kernels.md

## CPU: real Rust, Python and Wasmtime tests (the useful profile)

Prepare the **exact approved commit SHA** and branch:

```bash
python ci/kaggle/prepare.py --owner YOUR_KAGGLE_USERNAME --mode cpu \
  --branch security/v10-signed-runner-clone-seccomp-hardening \
  --sha 0442da985c7577506afdc8ee2bf385e3a7b77eb3

# Safe save: DOES NOT run a Kaggle session
kaggle kernels push -p ci/kaggle/generated/cpu --no-run

# Explicitly consumes KAGGLE CPU, NOT GitHub Actions minutes
kaggle kernels push -p ci/kaggle/generated/cpu

kaggle kernels status YOUR_KAGGLE_USERNAME/postmaster-v10-cpu-security
kaggle kernels output YOUR_KAGGLE_USERNAME/postmaster-v10-cpu-security -p ci/kaggle/output
```

The generated notebook downloads only the **public** GitHub source and checks the exact pinned commit before executing it. Rust compile + unit tests happen **once**, followed by multiple original signed Wasmtime/kernel seccomp/Landlock/mTLS/permission witness Python suites in the same CPU runtime. If the Kaggle container starts as UID 0, security probes explicitly demote to a nonroot UID. A kernel lacking required permissions may skip optional Landlock or user-namespace acceptance; such a skip is **not proof** of deployment isolation. The JSON result names the executor and records every step.

Allow Kaggle Internet only for downloading the public repo and development dependencies; never upload Postmaster email archives, production tokens, private keys, signed user JWTs or live SQLite databases to Kaggle. All test certificates and fixture DBs are ephemeral.

## GPU T4 ×2: only real CUDA-compatible workloads

```bash
python ci/kaggle/prepare.py --owner YOUR_KAGGLE_USERNAME --mode t4 \
  --branch security/v10-signed-runner-clone-seccomp-hardening \
  --sha 0442da985c7577506afdc8ee2bf385e3a7b77eb3
kaggle kernels push -p ci/kaggle/generated/t4 --no-run
# RUN ONLY after a Postmaster CUDA workload exists:
kaggle kernels push -p ci/kaggle/generated/t4 --accelerator NvidiaTeslaT4
```

**Important:** Wasmtime, SQLite, signature verification, seccomp and ordinary Rust builds are CPU workloads. A T4 GPU **does not speed them up** and consumes a separate Kaggle GPU quota. The optional profile verifies CUDA and will report `GPU_SMOKE_ONLY`, **not** `PASSED`, if `tests/test_v10_cuda_acceleration.py` is absent. Do not spend GPU quota just to reproduce CPU tests.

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
