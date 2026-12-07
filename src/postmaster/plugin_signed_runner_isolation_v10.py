"""Kernel-inspected strict original v10 OSS signed Runner isolation evidence.

Trusted Core-only admission; never callable by guest WIT. Linux /proc
independently reports process UID, PPid, seccomp, NNP and private namespaces,
and the exact delegated cgroup membership and budget. This is not a full
attestation of Landlock rulesets nor proof of production-ready isolation.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat

from .plugin_linux_cgroup_v10 import CoreCgroupBudget
from .plugin_signed_wasm_package_v10 import SignedWasmPackageDenied


@dataclass(frozen=True, repr=False)
class StrictRunnerKernelEvidence:
    runner_pid: int
    original_core_pid: int
    seccomp_mode: int
    no_new_privs: int
    separate_namespaces: tuple[str, ...]
    cgroup_name: str


def _positive_number(raw: str, field: str) -> int:
    if not raw or not raw.isascii() or not raw.isdecimal():
        raise SignedWasmPackageDenied("invalid kernel Runner " + field)
    value = int(raw)
    if value < 0 or str(value) != raw:
        raise SignedWasmPackageDenied("noncanonical kernel Runner " + field)
    return value


def validate_proc_status(
    raw: str, *, expected_parent: int, expected_uid: int,
    expected_gid: int,
) -> None:
    """Parse kernel status strictly, rejecting duplicates and partial data."""
    if type(raw) is not str or len(raw) > 65536:
        raise SignedWasmPackageDenied("invalid signed Runner /proc status")
    needed = {"PPid", "Uid", "Gid", "Seccomp", "NoNewPrivs"}
    seen: dict[str, list[str]] = {}
    for line in raw.splitlines():
        field, sep, payload = line.partition(":")
        if sep and field in needed:
            if field in seen:
                raise SignedWasmPackageDenied("ambiguous duplicate kernel Runner status")
            seen[field] = payload.strip().split()
    if seen.keys() != needed:
        raise SignedWasmPackageDenied("incomplete signed Runner kernel security status")
    if len(seen["PPid"]) != 1 or _positive_number(seen["PPid"][0], "PPid") != expected_parent:
        raise SignedWasmPackageDenied("signed Runner original Core PPid changed")
    for field, expected in (("Uid", expected_uid), ("Gid", expected_gid)):
        if len(seen[field]) != 4 or any(
            _positive_number(value, field) != expected for value in seen[field]
        ):
            raise SignedWasmPackageDenied("signed Runner kernel identity mismatch")
    if (len(seen["Seccomp"]) != 1
        or _positive_number(seen["Seccomp"][0], "Seccomp") != 2):
        raise SignedWasmPackageDenied("signed Runner seccomp BPF is not enforced")
    if (len(seen["NoNewPrivs"]) != 1
        or _positive_number(seen["NoNewPrivs"][0], "NoNewPrivs") != 1):
        raise SignedWasmPackageDenied("signed Runner no-new-privileges not enforced")


def validate_unified_cgroup_membership(
    raw: str, *, directory_name: str, child_pid: int,
) -> None:
    if not re.fullmatch(r"signed-[a-f0-9]{24}", directory_name):
        raise SignedWasmPackageDenied("noncanonical Runner cgroup name")
    if type(raw) is not str or len(raw) > 32768:
        raise SignedWasmPackageDenied("invalid kernel Runner unified cgroup membership")
    matches = [
        line[3:] for line in raw.splitlines() if line.startswith("0::")
    ]
    if len(matches) != 1:
        raise SignedWasmPackageDenied("signed Runner not attached to unified cgroup v2")
    path = matches[0]
    if not path.startswith("/") or path.split("/")[-1] != directory_name:
        raise SignedWasmPackageDenied("signed Runner escaped exact assigned cgroup")
    if type(child_pid) is not int or child_pid <= 1:
        raise SignedWasmPackageDenied("invalid signed Runner process identity")


def attest_strict_worker_kernel_by_host(
    *, child_pid: int, core_pid: int, core_uid: int, core_gid: int,
    cgroup_directory: Path | None, cgroup_budget: CoreCgroupBudget,
) -> StrictRunnerKernelEvidence:
    """Fail closed before activation; input solely from trusted Core."""
    if (os.name != "posix" or not Path("/proc/self/status").is_file()
        or type(child_pid) is not int or child_pid <= 1
        or type(core_pid) is not int or core_pid <= 1
        or type(core_uid) is not int or core_uid <= 0
        or type(core_gid) is not int or core_gid < 0
        or not isinstance(cgroup_directory, Path)
        or not isinstance(cgroup_budget, CoreCgroupBudget)):
        raise SignedWasmPackageDenied("strict signed Runner kernel evidence unavailable")
    try:
        proc = Path("/proc") / str(child_pid)
        validate_proc_status(
            (proc / "status").read_text(),
            expected_parent=core_pid, expected_uid=core_uid,
            expected_gid=core_gid,
        )
        separated = []
        for namespace in ("user", "net", "ipc", "uts"):
            worker = (proc / "ns" / namespace).stat()
            host = (Path("/proc/self/ns") / namespace).stat()
            if (worker.st_dev, worker.st_ino) == (host.st_dev, host.st_ino):
                raise SignedWasmPackageDenied(
                    "strict signed Runner namespace not separated: " + namespace
                )
            separated.append(namespace)
        directory = cgroup_directory
        meta = directory.lstat()
        if (not stat.S_ISDIR(meta.st_mode)
            or meta.st_uid != core_uid
            or not re.fullmatch(r"signed-[a-f0-9]{24}", directory.name)):
            raise SignedWasmPackageDenied("strict signed Runner cgroup ownership mismatch")
        validate_unified_cgroup_membership(
            (proc / "cgroup").read_text(), directory_name=directory.name,
            child_pid=child_pid,
        )
        if str(child_pid) not in (directory / "cgroup.procs").read_text().split():
            raise SignedWasmPackageDenied("strict Runner missing from assigned cgroup.procs")
        if ((directory / "memory.max").read_text().strip() != str(cgroup_budget.memory_max_bytes)
            or (directory / "pids.max").read_text().strip() != str(cgroup_budget.pids_max)
            or (directory / "cpu.max").read_text().strip()
            != f"{cgroup_budget.cpu_quota_us} {cgroup_budget.cpu_period_us}"):
            raise SignedWasmPackageDenied("strict Runner kernel resource budget changed")
        validate_proc_status(
            (proc / "status").read_text(), expected_parent=core_pid,
            expected_uid=core_uid, expected_gid=core_gid,
        )
        return StrictRunnerKernelEvidence(
            runner_pid=child_pid, original_core_pid=core_pid,
            seccomp_mode=2, no_new_privs=1,
            separate_namespaces=tuple(separated),
            cgroup_name=directory.name,
        )
    except (OSError, ValueError, UnicodeError) as exc:
        raise SignedWasmPackageDenied(
            "strict signed Runner kernel isolation inspection unavailable"
        ) from exc


__all__ = [
    "StrictRunnerKernelEvidence", "attest_strict_worker_kernel_by_host",
    "validate_proc_status", "validate_unified_cgroup_membership",
]
