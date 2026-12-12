# v10 OSS — opt-in full strict real Linux signed WIT end-to-end

This is an operator-controlled test of the original strict isolation
profile from PR #217, combined negative probes from #220, and the original
Core signed package and WIT service permission chain. It is not production.

## Preparation on a compatible separate Linux test host

Provision a NONROOT Core user and a predelegated writable cgroup v2 root
with memory, pids and cpu controllers enabled in subtree_control.
Allow unprivileged user/network/IPC/UTS namespace creation and ensure
Landlock ABI >= 3; do not install on the live Portainer host for a test.
Build the existing signed Rust Runner binary using the Rust toolchain.

Use these three exact host test settings:
- POSTMASTER_V10_RUNNER_BIN: absolute path to the compiled Rust Runner.
- POSTMASTER_V10_TEST_DELEGATED_CGROUP: owned delegated cgroup v2 root.
- POSTMASTER_V10_TEST_STRICT_E2E=1: explicit operator opt-in.

Command: PYTHONPATH=src python -m unittest discover -s tests
         -p 'test_v10_signed_strict_full_chain_e2e.py' -v

The test provisions only a temporary private Core directory and a fresh
ephemeral Ed25519 signing key. It uses the predelegated cgroup without
mounting, chowning or requesting privileges. It starts the real signed
Wasmtime Component Model, checks kernel cgroup budgets and all four
namespace identities, Landlock strict startup and seccomp/NoNewPrivs,
denies contact service before grants, authorizes two separately scoped
Core grants, runs real WIT imports and checks the original proposal.
Finally it kills and retires exactly the Runner's private cgroup.

If the operator opts in but prerequisites are unavailable or any kernel
evidence fails, the test FAILS rather than skipping or downgrading. When
not opted in, ordinary hosted GitHub CI only syntax-compiles this test
and reports it skipped. Thus a green hosted CI run is NOT proof that
the full rootless strict profile ran on an actual Portainer deployment.

Issue #136 remains open for fully independent hostile-plugin and deployed
container network/filesystem isolation proof. No v9 runtime/Portainer
YAML, release, proprietary SaaS or external GPU services are modified.