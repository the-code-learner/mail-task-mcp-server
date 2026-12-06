"""Host-owned, non-authorizing Linux /proc proof for a strict v10 Runner.

Only checks kernel-reported state of an already authenticated child PID.
No unsigned probe response or guest-controlled evidence is accepted. This
is not an attestation of filesystem Landlock or cgroup mount reliability.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys

from .plugin_signed_wasm_package_v10 import SignedWasmPackageDenied


_NUMBER = re.compile(r"[0-9]+\Z")


def validate_kernel_status_by_host(
    status: str, *, expected_pid: int, expected_uid: int,
) -> None:
    """Strict parse, fail closed on missing, duplicate or misleading fields."""
    if (
        type(status) is not str or len(status) > 65536
        or type(expected_pid) is not int or expected_pid <= 1
        or type(expected_uid) is not int or expected_uid <= 0
    ):
        raise SignedWasmPackageDenied("invalid signed Runner kernel evidence")
    wanted = {"Pid", "Uid", "NoNewPrivs", "Seccomp", "Seccomp_filters"}
    found = {}
    for line in status.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key in wanted:
            if key in found:
                raise SignedWasmPackageDenied("duplicate kernel sandbox evidence")
            found[key] = value.strip().split()
    if set(found) != wanted:
        raise SignedWasmPackageDenied("incomplete signed Runner sandbox evidence")
    try:
        if any(not _NUMBER.fullmatch(cell) for values in found.values() for cell in values):
            raise ValueError("noncanonical proc status value")
        if (
            found["Pid"] != [str(expected_pid)]
            or found["Uid"] != [str(expected_uid)] * 4
            or found["NoNewPrivs"] != ["1"]
            or found["Seccomp"] != ["2"]
            or len(found["Seccomp_filters"]) != 1
            or int(found["Seccomp_filters"][0]) < 1
        ):
            raise ValueError("untrusted signed kernel isolation state")
    except (ValueError, TypeError) as exc:
        raise SignedWasmPackageDenied(
            "required nonroot kernel seccomp/no_new_privs evidence unavailable"
        ) from exc


def check_running_worker_by_host(*, child_pid: int, expected_uid: int) -> None:
    """Read exact PID /proc status, bounding size, while Core owns Popen."""
    if sys.platform != "linux" or not hasattr(os, "getuid"):
        raise SignedWasmPackageDenied("Linux strict Runner evidence required")
    if type(child_pid) is not int or child_pid <= 1 or type(expected_uid) is not int:
        raise SignedWasmPackageDenied("invalid signed Runner child identity")
    target = Path(f"/proc/{child_pid}/status")
    try:
        with target.open("r", encoding="ascii") as stream:
            data = stream.read(65537)
    except (OSError, UnicodeError) as exc:
        raise SignedWasmPackageDenied("cannot read kernel sandbox status") from exc
    validate_kernel_status_by_host(
        data, expected_pid=child_pid, expected_uid=expected_uid,
    )


__all__ = ["validate_kernel_status_by_host", "check_running_worker_by_host"]
