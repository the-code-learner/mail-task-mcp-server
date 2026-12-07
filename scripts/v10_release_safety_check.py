#!/usr/bin/env python3
"""Read-only, fail-closed Postmaster v10 OCI release preflight.

Production release is NEVER authorized by source-level tests alone.
This tool distinguishes development-only image safety from production
acceptance, and refuses --require-release until evidence gates are wired.
No GitHub API calls, deployments, publish, credentials or provider requests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


ORIGINAL_V9_PRIMARY_GIT_BLOB = "f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9"


def git_blob_id(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()


def inspect(root: Path) -> dict:
    root = root.resolve(strict=True)
    paths = {
        "legacy": root / "postmaster-mcp.yml",
        "dockerfile": root / "docker/Dockerfile.v10.candidate",
        "compose": root / "docker/v10-candidate.compose.yaml",
        "requirements": root / "requirements.txt",
        "runner": root / "plugin-runner/src/main.rs",
        "adversarial": root / "plugin-runner/src/adversarial_v10.rs",
        "host_test": root / "tests/test_v10_strict_hostile_kernel_acceptance.py",
    }
    missing = [key for key, path in paths.items() if not path.is_file()]
    if missing:
        return {"stage": "NOT_RELEASABLE", "missing_files": missing,
                "candidate_source_safety": False, "release_ready": False,
                "checks": {}}
    raw = paths["legacy"].read_bytes()
    docker = paths["dockerfile"].read_text(encoding="utf-8")
    compose = paths["compose"].read_text(encoding="utf-8")
    req = paths["requirements"].read_text(encoding="utf-8")
    runner = paths["runner"].read_text(encoding="utf-8")
    adversarial = paths["adversarial"].read_text(encoding="utf-8")

    candidate = {
        "legacy_v9_primary_unchanged":
            git_blob_id(raw) == ORIGINAL_V9_PRIMARY_GIT_BLOB,
        "explicit_nonproduction_profile":
            "profiles: [v10-candidate-only]" in compose
            and "status: development-only-not-releasable" in compose,
        "nonroot_readonly_synthetic_candidate":
            "USER 10001:10001" in docker
            and "read_only: true" in compose
            and "cap_drop: [ALL]" in compose
            and "ENABLE_SEND: 'false'" in compose
            and "127.0.0.1:18887:8000" in compose
            and "example.invalid" in compose
            and "mcp_data:" not in compose
            and "/var/run/docker.sock" not in compose,
        "real_hostile_kernel_probe_available":
            "mod adversarial_v10;" in runner
            and 'KERNEL_DENIALS_CONFIRMED' in adversarial
            and "--strict-adversarial-kernel-probe" in runner,
    }
    # Static reading of source cannot prove any of the following. Their
    # status must remain FALSE until independent live, signed acceptance
    # evidence is explicitly verified by a future release controller.
    production = {
        "pinned_python_base_oci_digest":
            bool(re.search(r"^FROM\s+\S+@sha256:[a-f0-9]{64}\s*$",
                           docker, re.MULTILINE)),
        "python_transitive_dependencies_hash_locked":
            "--require-hashes" in docker
            and "--hash=sha256:" in req,
        "v10_native_core_runtime_in_image":
            'CMD ["python", "-m", "postmaster.runtime"]' not in docker,
        "published_signed_separate_v10_oci_feed": False,
        "signed_sbom_and_provenance_verified": False,
        "independent_v9_release_feed_compatibility_verified": False,
        "actual_portainer_hostile_plugin_isolation_verified": False,
        "v9_data_migration_copy_and_rollback_proven": False,
        "resource_owner_acl_and_plugin_review_in_final_webui": False,
        "standalone_whatsapp_plugin_interoperability_proven": False,
    }
    safe = all(candidate.values())
    ready = safe and all(production.values())
    return {
        "stage": "RELEASE_CANDIDATE" if ready else "NOT_RELEASABLE",
        "candidate_source_safety": safe,
        "release_ready": ready,
        "checks": {"development_candidate": candidate,
                   "production_release": production},
        "evidence_note": (
            "Static candidate checks are not a live Docker or kernel test. "
            "Host acceptance and signed release supply-chain evidence "
            "are required before publication."
        ),
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--require-release", action="store_true",
                   help="fail if any production gate is unverified")
    args = p.parse_args()
    report = inspect(args.root)
    print(json.dumps(report,indent=2,sort_keys=True))
    if args.require_release and not report["release_ready"]:
        return 2
    if not report["candidate_source_safety"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
