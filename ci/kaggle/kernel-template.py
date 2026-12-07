"""Postmaster v10 explicit, privately published Kaggle compute runner.

Generated with prepare.py. Never embeds API credentials and never triggers
Github Actions. Work runs on Kaggle only after explicit kernels push.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

SOURCE_SHA = "__SOURCE_SHA__"
SOURCE_BRANCH = "__SOURCE_BRANCH__"
MODE = "__MODE__"
T4_SOAK_SECONDS = int("__T4_SOAK_SECONDS__")
REPOSITORY = "https://github.com/the-code-learner/mail-task-mcp-server.git"
OUTPUT = Path("/kaggle/working") if Path("/kaggle/working").is_dir() else Path(tempfile.mkdtemp())
CHECKOUT = OUTPUT / "postmaster-v10-pinned-src"
RESULT = OUTPUT / ("postmaster-v10-" + MODE + "-result.json")
LOG = OUTPUT / ("postmaster-v10-" + MODE + ".log")
START = time.monotonic()
STEPS = []
MAX_JOB_SECONDS = (3600 if MODE == "cpu" else
                   max(900, T4_SOAK_SECONDS + 1200))


def remaining():
    left = MAX_JOB_SECONDS - (time.monotonic() - START)
    if left < 60:
        raise RuntimeError("Kaggle run budget exhausted before starting another step")
    return int(left)


def parse_unittest_summary(text: str):
    """Extract actual executed/skipped tests, not merely subprocess exit 0.

    An all-skipped suite is NOT successful coverage, even if unittest prints
    OK. Output without a final unittest summary is not accepted either.
    """
    runs = re.findall(r"^Ran ([0-9]+) tests? in", text, re.M)
    oks = re.findall(r"^OK(?: \(([^\n)]*)\))?\s*$", text, re.M)
    if not runs or not oks:
        return None
    total = int(runs[-1])
    skip = re.search(r"(?:^|,\s*)skipped=([0-9]+)", oks[-1])
    skipped = int(skip.group(1)) if skip else 0
    if skipped > total:
        return None
    return {"total": total, "skipped": skipped,
            "actually_ran": total - skipped}


def command(name, argv, *, cwd=None, env=None, nonroot=False, maximum=None):
    """Bounded subprocess, no shell interpolation, result persisted to disk."""
    timeout = min(remaining(), maximum or MAX_JOB_SECONDS)
    start = time.monotonic()
    print("[Kaggle / " + MODE + "] " + name, flush=True)
    target_env = os.environ.copy()
    if env:
        target_env.update(env)
    demote = None
    if nonroot and hasattr(os, "geteuid") and os.geteuid() == 0:
        # The real signed Rust Runner refuses UID 0. Kaggle containers can
        # run the script as root; run security probes as an unprivileged user.
        # This changes the test subprocess UID, not the host/container user.
        nobody = OUTPUT / ".unused"  # not accessed by the sandboxed child
        del nobody
        home = Path("/tmp/postmaster-v10-kaggle-nonroot")
        home.mkdir(mode=0o700, exist_ok=True)
        os.chown(home, 65534, 65534)
        home.chmod(0o700)
        target_env["HOME"] = str(home)
        target_env["TMPDIR"] = "/tmp"

        def demote():
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)

    old_log_bytes = LOG.stat().st_size if LOG.exists() else 0
    with LOG.open("a", encoding="utf-8") as stream:
        stream.write("\n=== " + name + " ===\n")
        stream.flush()
        try:
            completed = subprocess.run(
                argv, cwd=cwd, env=target_env, stdout=stream,
                stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                timeout=timeout, check=False,
                preexec_fn=demote,
            )
            code = completed.returncode
        except subprocess.TimeoutExpired:
            code = -100
    elapsed = round(time.monotonic() - start, 2)
    entry = {"name": name, "exit_code": code, "elapsed_s": elapsed}
    if "unittest" in argv and "-m" in argv:
        # Keep every report tied to this exact CLI invocation, not to an
        # earlier step's log. Only the bounded tail is inspected.
        end = LOG.stat().st_size
        with LOG.open("rb") as stream:
            stream.seek(max(old_log_bytes, end - 262144))
            tail = stream.read().decode("utf-8", errors="replace")
        counts = parse_unittest_summary(tail)
        entry["unittest"] = counts or {"status": "NO_VERIFIED_SUMMARY"}
        if code == 0 and (counts is None or counts["actually_ran"] <= 0):
            code = -101  # prevent false green from all-skipped suites
            entry["exit_code"] = code
    STEPS.append(entry)
    print("  exit=" + str(code) + " duration=" + str(elapsed) + "s", flush=True)
    if "unittest" in entry:
        print("  unittest:", entry["unittest"], flush=True)
    if code != 0:
        tail = LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-75:]
        print("\n".join(tail), flush=True)
        raise RuntimeError(name + " failed or exceeded its time budget")


def original_source():
    if not re.fullmatch(r"[0-9a-f]{40}", SOURCE_SHA):
        raise RuntimeError("source Git SHA must be pinned exactly")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9/_-]{3,110}", SOURCE_BRANCH):
        raise RuntimeError("invalid pinned GitHub branch")
    if CHECKOUT.exists():
        raise RuntimeError("refusing to reuse a previous Kaggle source checkout")
    command(
        "Clone only the public Postmaster v10 candidate branch",
        ["git", "clone", "--depth", "1", "--single-branch",
         "--branch", SOURCE_BRANCH, REPOSITORY, str(CHECKOUT)],
        maximum=180,
    )
    actual = subprocess.check_output(
        ["git", "-C", str(CHECKOUT), "rev-parse", "HEAD"],
        text=True, timeout=10,
    ).strip()
    if actual != SOURCE_SHA:
        raise RuntimeError(
            "remote branch changed; stale or unapproved SHA refused"
        )
    print("Approved source SHA: " + actual, flush=True)


def rust_environment():
    env = {
        "CARGO_BUILD_JOBS": "2",
        "CARGO_INCREMENTAL": "0",
        "RUSTFLAGS": "-C debuginfo=0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(CHECKOUT / "src"),
        "POSTMASTER_V10_RUNNER_BIN": str(
            CHECKOUT / "plugin-runner/target/debug/postmaster-plugin-runner"
        ),
    }
    cargo = shutil.which("cargo")
    if cargo is None:
        # Official installer, explicit bounded command; no GitHub API tokens.
        # Kaggle Internet must be enabled to download Rust.
        command(
            "Fetch official rustup bootstrap",
            ["curl", "--fail", "--location", "--silent", "--show-error",
             "--max-time", "75", "https://sh.rustup.rs",
             "--output", str(OUTPUT / "rustup-bootstrap.sh")],
            maximum=95,
        )
        command(
            "Install official rustup minimal toolchain",
            ["sh", str(OUTPUT / "rustup-bootstrap.sh"), "-y",
             "--profile", "minimal", "--default-toolchain", "stable",
             "--no-modify-path"],
            maximum=300,
        )
        cargo = str(Path.home() / ".cargo/bin/cargo")
    if not Path(cargo).is_file():
        resolved = shutil.which(cargo)
        if resolved is None:
            raise RuntimeError("Kaggle CPU has no usable Rust cargo toolchain")
        cargo = resolved
    return env, cargo


def record_kernel_landlock_capability(env):
    """Do not report skipped Landlock tests as verified confinement."""
    abi = -1
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            abi = int(libc.syscall(
                444, ctypes.c_void_p(0),
                ctypes.c_size_t(0), ctypes.c_uint(1),
            ))
        except (OSError, ValueError, TypeError):
            abi = -1
    supported = abi >= 3
    if supported:
        env["POSTMASTER_V10_TEST_LANDLOCK"] = "1"
    STEPS.append({
        "name": "Linux kernel Landlock ABI >= 3",
        "status": "KERNEL_TEST_REQUIRED" if supported else "UNAVAILABLE_OR_BLOCKED",
        "reported_abi": abi,
        "production_attestation": False,
    })
    print("Kernel Landlock ABI:", abi,
          "| mandatory test:", supported, flush=True)


def cpu_tests():
    env, cargo = rust_environment()
    record_kernel_landlock_capability(env)
    command(
        "Offline Kaggle private kernel metadata, CLI and no-run safety tests",
        [sys.executable, "-m", "unittest", "discover",
         "-s", "ci/kaggle", "-p", "test_*.py", "-v"],
        cwd=CHECKOUT, env=env, maximum=60,
    )
    command(
        "Install test-only Python Ed25519 cryptography",
        [sys.executable, "-m", "pip", "install", "--quiet",
         "cryptography>=45,<51"],
        maximum=250,
    )
    command(
        "Compile Rust and run Component Model unit tests once",
        [cargo, "test", "--manifest-path",
         "plugin-runner/Cargo.toml", "--all-targets"],
        cwd=CHECKOUT, env=env, maximum=1800,
    )
    command(
        "Build the real signed Rust/Wasmtime Runner once",
        [cargo, "build", "--manifest-path", "plugin-runner/Cargo.toml"],
        cwd=CHECKOUT, env=env, maximum=800,
    )
    # One compilation feeds all original security suites; no 14 separate
    # GitHub workflow jobs and no duplicated full Rust builds.
    tests = [
        "test_v10_signed_worker_seccomp.py",
        "test_v10_signed_worker_landlock.py",
        "test_v10_signed_worker_network_namespace.py",
        "test_v10_strict_signed_runner_profile.py",
        "test_v10_strict_hostile_kernel_acceptance.py",
        "test_v10_signed_external_wasm_installer.py",
        "test_v10_signed_upgrade_supervised_runner.py",
        "test_v10_signed_access_owner_wasmtime_full_chain.py",
        "test_v10_broker_external_snapshot_witness.py",
        "test_v10_remote_mtls_broker_witness.py",
        "test_v10_readonly_witness_recovery_preview.py",
        "test_v10_remote_mtls_wasmtime_e2e.py",
    ]
    for test in tests:
        command(
            "Single CPU security suite " + test,
            [sys.executable, "-W", "error::ResourceWarning",
             "-m", "unittest", "discover", "-s", "tests",
             "-p", test, "-v"],
            cwd=CHECKOUT, env=env, nonroot=True, maximum=480,
        )


def t4_tests():
    # GPU is RESERVED for CUDA-aware tests; it does not speed up Wasmtime
    # compilation, SQLite or Python permission/inventory tests.
    command(
        "Verify actual Kaggle NVIDIA T4 allocation",
        ["nvidia-smi", "--query-gpu=name,memory.total",
         "--format=csv,noheader"],
        maximum=30,
    )
    try:
        import torch
        if not torch.cuda.is_available():
            raise RuntimeError("Kaggle T4 was configured but CUDA unavailable")
        names = [
            torch.cuda.get_device_name(i)
            for i in range(torch.cuda.device_count())
        ]
        if not any("T4" in name for name in names):
            raise RuntimeError("expected T4 accelerator not detected")
        # A tiny deterministic accelerator smoke (NOT a Postmaster test).
        a = torch.arange(2048, device="cuda", dtype=torch.float32)
        b = a.square().sum().item()
        assert b > 0
        print("CUDA verified: " + ", ".join(names), flush=True)
    except ImportError as exc:
        raise RuntimeError("Kaggle T4 requires its preinstalled torch") from exc
    gpu_file = CHECKOUT / "ci/kaggle/gpu_fuzz.py"
    if not gpu_file.is_file():
        raise RuntimeError("pinned Postmaster source lacks GPU fuzz workload")
    env = {"PYTHONPATH": str(CHECKOUT / "src"),
           "POSTMASTER_V10_GPU_FUZZ_SAMPLES": "200000",
           "POSTMASTER_V10_GPU_FUZZ_SOAK_SECONDS": str(T4_SOAK_SECONDS)}
    command(
        "Both NVIDIA T4s generate digest mutations, original Core validates",
        [sys.executable, str(gpu_file)],
        cwd=CHECKOUT, env=env,
        maximum=(T4_SOAK_SECONDS + 900 if T4_SOAK_SECONDS else 600),
    )
    result_path = OUTPUT / "postmaster-v10-t4-fuzz-result.json"
    if not result_path.is_file():
        raise RuntimeError("GPU workload produced no verified result")
    verification = json.loads(result_path.read_text(encoding="utf-8"))
    if (verification.get("status") != "PASSED"
        or verification.get("valid_cases") != 200000
        or verification.get("rejected_mutations", 0) < 600000
        or len(verification.get("gpu_names", [])) != 2
        or verification.get("soak_target_seconds") != T4_SOAK_SECONDS
        or (T4_SOAK_SECONDS > 0 and
            (verification.get("soak_elapsed_seconds", 0)
             < T4_SOAK_SECONDS
             or verification.get("vectorized_rows", 0) < 65536
             or verification.get("original_core_cross_checks", 0) < 256))):
        raise RuntimeError("incomplete dual T4 security-boundary fuzzing")


def main():
    status = "FAILED"
    error = None
    try:
        if MODE not in ("cpu", "t4"):
            raise RuntimeError("invalid generated Kaggle compute profile")
        original_source()
        if MODE == "cpu":
            cpu_tests()
        else:
            t4_tests()
        status = "PASSED"
        if MODE == "cpu" and any(
            step.get("unittest", {}).get("skipped", 0) > 0
            for step in STEPS
        ):
            status = "PASSED_WITH_SKIPS"
    except BaseException as exc:
        error = type(exc).__name__ + ": " + str(exc)
        print(error, flush=True)
    finally:
        RESULT.write_text(json.dumps({
            "project": "postmaster-mcp-v10",
            "source_sha": SOURCE_SHA,
            "source_branch": SOURCE_BRANCH,
            "executor": "kaggle",
            "profile": MODE,
            "status": status,
            "error": error,
            "elapsed_s": round(time.monotonic() - START, 2),
            "steps": STEPS,
            "tests_executed": sum(
                step.get("unittest", {}).get("actually_ran", 0)
                for step in STEPS
            ),
            "tests_skipped": sum(
                step.get("unittest", {}).get("skipped", 0)
                for step in STEPS
            ),
            "github_actions_minutes_used": 0,
            "production_acceptance": False,
        }, indent=2, sort_keys=True), encoding="utf-8")
        print("Result written to " + str(RESULT), flush=True)
    if status == "FAILED":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
