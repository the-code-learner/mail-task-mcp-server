#!/usr/bin/env python3
"""Identify v9 persistent volumes from Docker .Mounts-only JSON (no secrets).

Create input with: docker inspect --format '{{json .Mounts}}' postmaster-mcp
NEVER export full docker inspect: it includes container environment secrets.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
import sys
from typing import Any

# Docker-managed files are not application storage. All other additional
# mounts can hide settings, credentials, blobs or state outside known roots.
# They REQUIRE operator reconciliation; their source/destination paths are
# never emitted into a GitHub/agent-facing report.
DOCKER_RUNTIME_BIND_PATHS = frozenset({
    "/etc/hosts", "/etc/hostname", "/etc/resolv.conf",
})

EXPECTED = {
    "/data": "mcp_data",
    "/opt/postmaster": "mcp_code",
    "/opt/venv": "mcp_venv",
}
# Docker named volume names, not operator filesystem paths. A source
# extracted from an untrusted full inspect/CLI document cannot be turned
# into a path, an empty Docker volume or an ambiguous reusable selector.
_VOLUME_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}\\Z")


class VolumeDiscoveryError(RuntimeError):
    pass


def discover(mounts: Any) -> dict[str, Any]:
    if not isinstance(mounts, list):
        raise VolumeDiscoveryError("expected only Docker Mounts JSON array")
    by_destination: dict[str, dict] = {}
    for item in mounts:
        if not isinstance(item, dict):
            raise VolumeDiscoveryError("invalid mount item")
        dest = item.get("Destination")
        if not isinstance(dest, str):
            raise VolumeDiscoveryError("invalid mount destination")
        if dest in by_destination:
            raise VolumeDiscoveryError("duplicate mount destination")
        by_destination[dest] = item
    for dest, mount in by_destination.items():
        if not dest.startswith("/") or "//" in dest or "/../" in dest or "/./" in dest:
            raise VolumeDiscoveryError("noncanonical mounted destination")
        if dest in DOCKER_RUNTIME_BIND_PATHS and mount.get("Type") != "bind":
            raise VolumeDiscoveryError("unexpected runtime system-file mount")
    # Fail closed for any mount not accounted for by the original v9
    # state roots. Custom Portainer bind mounts and submounts are data too!
    unreviewed = [
        dest for dest in by_destination
        if dest not in EXPECTED and dest not in DOCKER_RUNTIME_BIND_PATHS
    ]
    nested = [
        dest for dest in unreviewed
        if any(dest.startswith(root + "/") for root in EXPECTED)
    ]
    result: dict[str, Any] = {}
    for dest, key in EXPECTED.items():
        mount = by_destination.get(dest)
        if mount is None:
            result[key] = {"found": False, "reason": "missing_mount"}
            continue
        kind = mount.get("Type")
        name = mount.get("Name") if kind == "volume" else None
        # A bind source path may be private. Do NOT print it.
        if (
            kind == "volume"
            and type(name) is str and _VOLUME_NAME.fullmatch(name)
            and type(mount.get("RW")) is bool
        ):
            result[key] = {"found": True, "type": "volume",
                           "actual_volume_name": name,
                           "destination": dest,
                           "read_only": mount["RW"] is False}
        else:
            result[key] = {"found": False, "type": str(kind),
                           "destination": dest,
                           "reason": "not_named_volume_or_missing_name"}
    names = [
        result[key].get("actual_volume_name")
        for key in ("mcp_data", "mcp_code", "mcp_venv")
        if result[key].get("found")
    ]
    reused_names = len(names) != len(set(names))
    ready = (result["mcp_data"]["found"] and result["mcp_code"]["found"]
             and not unreviewed and not reused_names)
    return {
        "ok": bool(ready),
        "unreviewed_additional_mount_count": len(unreviewed),
        "nested_state_mount_count": len(nested),
        "ambiguous_reused_volume_identity": reused_names,
        "needs_explicit_custom_mount_and_secret_reconciliation": bool(unreviewed),
        "status": "inspect_only_no_volume_changed",
        "volumes": result,
        "migration_allowed": False,
        "requires_offline_backup_restore_test_and_explicit_approval": True,
    }


def _mounted_volumes(mounts: Any) -> dict[str, dict]:
    """Validated original container mounts without exposing source paths."""
    if not isinstance(mounts, list):
        raise VolumeDiscoveryError("expected Docker Mounts JSON array")
    result: dict[str, dict] = {}
    for row in mounts:
        if not isinstance(row, dict):
            raise VolumeDiscoveryError("invalid candidate Docker Mounts entry")
        dest = row.get("Destination")
        if (type(dest) is not str or not dest.startswith("/")
            or dest in result or "//" in dest or "/../" in dest or "/./" in dest):
            raise VolumeDiscoveryError("ambiguous candidate container destination")
        result[dest] = row
    return result


def compare_v9_v10_mounts(v9_mounts: Any, v10_mounts: Any) -> dict[str, Any]:
    """Prove candidate /data is NOT the old volume; neither may be reused.

    A new v10 image has just a private persistent /data mount; it MUST NOT
    continue mounting old /opt/postmaster or a second app data root.
    An old v9 stack with additional mounts must be inventoried separately.
    """
    old = discover(v9_mounts)
    candidate = _mounted_volumes(v10_mounts)
    data = candidate.get("/data")
    candidate_name = (
        data.get("Name") if isinstance(data, dict) and data.get("Type") == "volume"
        else None
    )
    if (
        type(candidate_name) is not str
        or not _VOLUME_NAME.fullmatch(candidate_name)
        or type(data.get("RW")) is not bool
        or data["RW"] is not True
    ):
        raise VolumeDiscoveryError(
            "new original Core /data must be a named writable private volume"
        )
    extra = [
        dest for dest in candidate
        if dest != "/data" and dest not in DOCKER_RUNTIME_BIND_PATHS
    ]
    for system in DOCKER_RUNTIME_BIND_PATHS & candidate.keys():
        if candidate[system].get("Type") != "bind":
            raise VolumeDiscoveryError("unrecognized new runtime mount")
    old_names = {
        record.get("actual_volume_name")
        for record in old["volumes"].values() if record.get("found")
    }
    distinct = bool(
        candidate_name and candidate_name not in old_names
    )
    if not old["ok"] or not distinct or extra:
        raise VolumeDiscoveryError(
            "unreviewed legacy mounts or unsafe v10 volume identity"
        )
    return {
        "ok": True,
        "mode": "first-v10-cutover-mount-preflight",
        "original_v9_data_and_code_mounts_accounted_for": True,
        "separate_new_v10_data_volume_proven": True,
        "new_v10_data_volume_writable_mount_proven": True,
        "additional_candidate_application_mounts": 0,
        "old_volumes_preserved_without_reuse": True,
        "live_cutover_authorized": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounts-json", type=Path, required=True,
                        help="file containing ONLY original Docker Mounts JSON")
    parser.add_argument(
        "--candidate-v10-mounts-json", type=Path,
        help="optional candidate v10 Mounts-only JSON for strict no-reuse comparison",
    )
    args = parser.parse_args(argv)
    try:
        # Docker inspection is read-only and performed outside this script.
        payload = args.mounts_json.read_text(encoding="utf-8")
        if len(payload) > 1024 * 1024:
            raise VolumeDiscoveryError("unexpectedly large mount document")
        old = json.loads(payload)
        if args.candidate_v10_mounts_json is None:
            report = discover(old)
        else:
            candidate_raw = args.candidate_v10_mounts_json.read_text(encoding="utf-8")
            if len(candidate_raw) > 1024 * 1024:
                raise VolumeDiscoveryError("unexpectedly large candidate mounts")
            report = compare_v9_v10_mounts(old, json.loads(candidate_raw))
        print(json.dumps(report, sort_keys=True))
        return 0 if report["ok"] else 2
    except (OSError, ValueError, VolumeDiscoveryError):
        print(json.dumps({"ok": False, "reason": "invalid_or_unavailable_mounts_only_json"}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
