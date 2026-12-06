"""Generate PRIVATE Kaggle CPU/T4 kernels without starting any runtime.

No GitHub Actions workflow, API token, notebook execution or Kaggle publish
occurs when this script runs. Any missing SHA/owner is an explicit error.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "kernel-template.py"
IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{1,39}\Z")
BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9/_-]{3,110}\Z")


def prepare(*, owner: str, branch: str, sha: str, mode: str,
            t4_soak_seconds: int = 0) -> Path:
    if not IDENTITY.fullmatch(owner):
        raise ValueError("Kaggle account slug must be explicit and valid")
    if (not BRANCH.fullmatch(branch) or branch.startswith("/")
        or ".." in branch or "//" in branch):
        raise ValueError("explicit safe public GitHub branch required")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("exact 40-hex source commit required")
    if mode not in ("cpu", "t4"):
        raise ValueError("choose CPU or T4 explicitly")
    if (type(t4_soak_seconds) is not int
        or not 0 <= t4_soak_seconds <= 6 * 3600
        or t4_soak_seconds % 3600 != 0
        or (mode != "t4" and t4_soak_seconds != 0)):
        raise ValueError("explicit bounded GPU soak hours required")
    generated = HERE / "generated" / mode
    generated.mkdir(parents=True, exist_ok=True)
    slug = "postmaster-v10-cpu-security" if mode == "cpu" else "postmaster-v10-t4-compute"
    source = TEMPLATE.read_text(encoding="utf-8")
    source = (
        source.replace("__SOURCE_SHA__", sha)
        .replace("__SOURCE_BRANCH__", branch)
        .replace("__MODE__", mode)
        .replace("__T4_SOAK_SECONDS__", str(t4_soak_seconds))
    )
    (generated / "kernel.py").write_text(source, encoding="utf-8")
    metadata = {
        "id": owner + "/" + slug,
        "title": "Postmaster v10 CPU security" if mode == "cpu"
                 else "Postmaster v10 T4 compute",
        "code_file": "kernel.py",
        "language": "python",
        "kernel_type": "script",
        "is_private": True,
        "enable_gpu": mode == "t4",
        "enable_internet": True,
        "dataset_sources": [],
        "competition_sources": [],
        "kernel_sources": [],
        "model_sources": [],
    }
    # machine_shape is not a blank string on CPU-only kernels; omit the
    # accelerator key entirely unless a real Kaggle T4 was selected.
    if mode == "t4":
        metadata["machine_shape"] = "NvidiaTeslaT4"
    (generated / "kernel-metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return generated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True, help="your Kaggle username; never an API key")
    parser.add_argument("--branch", required=True, help="public Postmaster v10 GitHub branch")
    parser.add_argument("--sha", required=True, help="exact 40-character approved commit")
    parser.add_argument("--mode", choices=("cpu", "t4"), required=True)
    args = parser.parse_args()
    directory = prepare(owner=args.owner, branch=args.branch,
                        sha=args.sha, mode=args.mode)
    print("Private kernel staged, NOT executed:", directory)
    print("Safe upload only: kaggle kernels push -p " + str(directory) + " --no-run")
    print("EXPLICIT run when authorized: kaggle kernels push -p " + str(directory))
    if args.mode == "t4":
        print("T4 uses Kaggle GPU quota; do not run without an actual CUDA workload.")


if __name__ == "__main__":
    main()
