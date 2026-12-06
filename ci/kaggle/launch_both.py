"""Launch BOTH private Kaggle CPU and T4 kernels with zero GitHub Actions.

Requires an authenticated Kaggle CLI on the operator's own trusted machine.
Default stages both versions WITHOUT consuming any Kaggle compute.
Pass --run explicitly to start CPU and dual-T4 sessions.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess

from prepare import prepare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True, help="your Kaggle username (not an API key)")
    parser.add_argument("--sha", required=True, help="40-character exact public branch SHA")
    parser.add_argument(
        "--branch", default="ci/v10-kaggle-cpu-t4-offload-manual-only",
        help="exact public source branch to verify against --sha",
    )
    parser.add_argument(
        "--t4-hours", type=int, default=0, choices=range(7),
        help="optional dual-T4 differential fuzz soak duration, 0 to 6 hours",
    )
    parser.add_argument(
        "--run", action="store_true", default=False,
        help="EXPLICITLY start both Kaggle jobs and consume CPU/GPU quota",
    )
    args = parser.parse_args()
    kaggle = shutil.which("kaggle")
    if kaggle is None:
        parser.error(
            "official Kaggle CLI unavailable: install it and authenticate "
            "on a trusted machine; never paste credentials into source code"
        )
    for mode in ("cpu", "t4"):
        folder = prepare(
            owner=args.owner, branch=args.branch, sha=args.sha, mode=mode,
            t4_soak_seconds=args.t4_hours*3600 if mode=="t4" else 0,
        )
        command = [kaggle, "kernels", "push", "-p", str(folder)]
        if mode == "cpu":
            command += ["--timeout", "3600"]
        else:
            command += [
                "--timeout", str(900 if args.t4_hours == 0
                                 else args.t4_hours * 3600 + 1200),
                "--accelerator", "NvidiaTeslaT4",
            ]
        if not args.run:
            command.append("--no-run")
        print(
            ("STARTING " if args.run else "STAGING ONLY ") +
            mode.upper() + " private Kaggle kernel",
            flush=True,
        )
        subprocess.run(
            command, cwd=Path(__file__).resolve().parents[2],
            check=True, timeout=180,
        )
    print(
        "Both versions were submitted to Kaggle." if args.run else
        "Both kernel versions saved; no Kaggle job was started.",
        flush=True,
    )
    print(
        "CPU: kaggle kernels status " +
        args.owner + "/postmaster-v10-cpu-security",
        flush=True,
    )
    print(
        "T4: kaggle kernels status " +
        args.owner + "/postmaster-v10-t4-compute",
        flush=True,
    )


if __name__ == "__main__":
    main()
