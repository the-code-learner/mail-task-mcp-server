#!/usr/bin/env python3
"""Identify v9 persistent volumes from Docker .Mounts-only JSON (no secrets).

Create input with: docker inspect --format '{{json .Mounts}}' postmaster-mcp
NEVER export full docker inspect: it includes container environment secrets.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

EXPECTED = {
    "/data": "mcp_data",
    "/opt/postmaster": "mcp_code",
    "/opt/venv": "mcp_venv",
}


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
    result: dict[str, Any] = {}
    for dest, key in EXPECTED.items():
        mount = by_destination.get(dest)
        if mount is None:
            result[key] = {"found": False, "reason": "missing_mount"}
            continue
        kind = mount.get("Type")
        name = mount.get("Name") if kind == "volume" else None
        # A bind source path may be private. Do NOT print it.
        if kind == "volume" and isinstance(name, str) and name:
            result[key] = {"found": True, "type": "volume",
                           "actual_volume_name": name,
                           "destination": dest,
                           "read_only": not bool(mount.get("RW", True))}
        else:
            result[key] = {"found": False, "type": str(kind),
                           "destination": dest,
                           "reason": "not_named_volume_or_missing_name"}
    ready = result["mcp_data"]["found"] and result["mcp_code"]["found"]
    return {
        "ok": bool(ready),
        "status": "inspect_only_no_volume_changed",
        "volumes": result,
        "migration_allowed": False,
        "requires_offline_backup_restore_test_and_explicit_approval": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounts-json", type=Path, required=True,
                        help="file containing ONLY docker inspect --format '{{json .Mounts}}' output")
    args = parser.parse_args(argv)
    try:
        # Docker inspection is read-only and performed outside this script.
        payload = args.mounts_json.read_text(encoding="utf-8")
        if len(payload) > 1024 * 1024:
            raise VolumeDiscoveryError("unexpectedly large mount document")
        report = discover(json.loads(payload))
        print(json.dumps(report, sort_keys=True))
        return 0 if report["ok"] else 2
    except (OSError, ValueError, VolumeDiscoveryError):
        print(json.dumps({"ok": False, "reason": "invalid_or_unavailable_mounts_only_json"}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
