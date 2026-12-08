"""Native original v10 host-only strict signed Runner kernel readiness evidence.

No plugin activation, no installation or grants, no network/SMTP, no
Docker access, no Portainer, no writes to the original Core or cgroup tree.

Unlike synthetic policy mocks, the optional development-only probe runs
the EXACT signed Rust Runner binary in a separate disposable subprocess
with unprivileged user+net+ipc+uts namespace syscalls and exact nonroot
UID/GID maps. The process exits and no namespace survives. The parent
only READS actual /proc, /sys/fs/cgroup and binary bytes.

An actual nonroot delegated cgroup v2 with memory/cpu/pids subtree is
required for the separate real Core cgroup admission gate. Merely seeing
Docker's private cgroupns + global memory/PID quota is not delegation.
This is PRE-ADMISSION diagnostic evidence only. A successful report is
NOT proof of independent Landlock/guest seccomp/process identity or a
complete Portainer deployment, and NEVER turns on plugin execution.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Any

from .plugin_linux_cgroup_v10 import (
    CoreLinuxCgroupV2Admission,
)
from .plugin_signed_wasm_package_v10 import SignedWasmPackageDenied


_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_STATUS=65536
_MAX_JSON=4096
_REQUIRED_PROBE={
    "requested","user_namespace_isolated","network_isolated",
    "ipc_namespace_isolated","uts_namespace_isolated",
    "uid_gid_mapping_checked","seccomp_mode",
}
_REQUIRED_STATUS={"Uid","Gid","CapEff","NoNewPrivs","Seccomp"}


class OriginalV10KernelPreflightDenied(PermissionError):
    """Missing real nonroot kernel capability or altered probe evidence."""


def _unique_pairs(pairs:list[tuple[str,object]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            raise OriginalV10KernelPreflightDenied("duplicate signed Runner probe field")
        result[key]=value
    return result


def _secure_core_status(raw:str,*,uid:int,gid:int)->bool:
    """Only real kernel /proc/self/status; never environment-supplied identity."""
    if type(raw) is not str or len(raw)>_MAX_STATUS or uid<=0 or gid<0:
        return False
    result={}
    for line in raw.splitlines():
        field,sep,value=line.partition(":")
        if sep and field in _REQUIRED_STATUS:
            if field in result:
                return False
            result[field]=value.strip().split()
    if set(result)!=_REQUIRED_STATUS:
        return False
    try:
        # The effective/saved/filesystem identity cannot be elevated to
        # root (or other service UID) on the trusted original Core parent.
        for key,expected in (("Uid",uid),("Gid",gid)):
            if (len(result[key])!=4
                or any(not v.isascii() or not v.isdecimal()
                       or str(int(v))!=v or int(v)!=expected
                       for v in result[key])):
                return False
        return (
            result["CapEff"]==["0000000000000000"]
            and result["NoNewPrivs"]==["1"]
            and result["Seccomp"]==["2"]
        )
    except (ValueError,TypeError):
        return False


def _verify_runner_file(path:Path,pin:str)->None:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or type(pin) is not str or _SHA.fullmatch(pin) is None
        or os.name!="posix" or os.getuid()==0
    ):
        raise OriginalV10KernelPreflightDenied(
            "absolute externally pinned original nonroot Rust Runner required"
        )
    for node in (path,*path.parents):
        if node.is_symlink():
            raise OriginalV10KernelPreflightDenied(
                "signed Runner binary path contains symlink"
            )
    try:
        fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            before=os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink!=1
                or before.st_uid not in (0,os.getuid())
                or stat.S_IMODE(before.st_mode)&0o022
                or not before.st_mode&stat.S_IXUSR
                or not 1<=before.st_size<=512*1024*1024
            ):
                raise OriginalV10KernelPreflightDenied(
                    "original signed Runner binary mode/owner invalid"
                )
            digest=hashlib.sha256()
            remaining=before.st_size
            while remaining:
                chunk=os.read(fd,min(1024*1024,remaining))
                if not chunk:
                    raise OriginalV10KernelPreflightDenied(
                        "truncated original signed Runner executable"
                    )
                remaining-=len(chunk)
                digest.update(chunk)
            after=os.fstat(fd)
            if (
                tuple((before.st_dev,before.st_ino,before.st_size,
                       before.st_mtime_ns,before.st_ctime_ns))
                !=tuple((after.st_dev,after.st_ino,after.st_size,
                         after.st_mtime_ns,after.st_ctime_ns))
                or not hmac.compare_digest(digest.hexdigest(),pin)
            ):
                raise OriginalV10KernelPreflightDenied(
                    "signed Runner executable not equal to pinned original digest"
                )
        finally:
            os.close(fd)
    except OSError as exc:
        raise OriginalV10KernelPreflightDenied(
            "original Rust Runner binary not readable"
        ) from exc


def _verify_rust_namespace_probe(
    *,returncode:int,stdout:str,
)->bool:
    """True only for exact self-reported real Rust user/net/ipc/uts proof.

    The genuine original executable identity and digest are checked
    separately before this result can ever be considered. A fake JSON
    string alone grants zero authority.
    """
    if (type(returncode) is not int or returncode!=0
        or type(stdout) is not str or not 2<=len(stdout)<=_MAX_JSON):
        return False
    try:
        response=json.loads(stdout,object_pairs_hook=_unique_pairs)
        return (
            type(response) is dict
            and set(response)==_REQUIRED_PROBE
            and all(response[key] is True for key in (
                "requested","user_namespace_isolated","network_isolated",
                "ipc_namespace_isolated","uts_namespace_isolated",
                "uid_gid_mapping_checked",
            ))
            and type(response["seccomp_mode"]) is int
            and response["seccomp_mode"]==2
        )
    except (ValueError,TypeError,OriginalV10KernelPreflightDenied):
        return False


def _probe_exact_real_rust_binary(
    runner:Path,*,timeout_s:int=7,
)->bool:
    """No guest/package bytes, no Core secrets, only one sandboxed OS child.

    Rust exercises actual Linux unshare(2), writes only its own namespace
    uid/gid maps and cannot alter the original parent/host namespaces.
    A failure is an expected DENIAL and cannot be replaced with mock
    sysctl observations or a successful no-namespace Rust invocation.
    """
    if type(timeout_s) is not int or not 2<=timeout_s<=20:
        raise OriginalV10KernelPreflightDenied("bounded isolation probe required")
    try:
        result=subprocess.run(
            [str(runner),"--namespace-isolation-probe"],
            env={
                "POSTMASTER_V10_DEV_ONLY":"1",
                "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE":"1",
                "LANG":"C",
                "PATH":"/usr/bin:/bin",
            },
            cwd="/",check=False,close_fds=True,
            capture_output=True,text=True,timeout=timeout_s,
        )
        return _verify_rust_namespace_probe(
            returncode=result.returncode,stdout=result.stdout,
        )
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return False


def _cgroup_delegated_by_real_kernel(path:Path)->bool:
    # Delegation check itself uses Linux kernel /proc/self/mountinfo and
    # actual cgroup2 controllers/ownership; never a Compose YAML value.
    try:
        CoreLinuxCgroupV2Admission(delegated_root=path)._verify_root()
        return True
    except (SignedWasmPackageDenied,OSError,ValueError,TypeError):
        return False


def verify_development_kernel_evidence(
    *,original_core_status:str,original_uid:int,original_gid:int,
    runner_binary_pinned:bool,cgroup_delegated:bool,
    rust_namespace_probe_ok:bool,
)->dict[str,Any]:
    """Pure report policy for negative tests; cannot start a real worker."""
    checks={
        "actual_original_nonroot_core_seccomp_nnp_zero_caps":_secure_core_status(
            original_core_status,uid=original_uid,gid=original_gid,
        ),
        "original_rust_runner_exact_binary_sha_pinned":
            runner_binary_pinned is True,
        "actual_original_core_cgroup2_memory_cpu_pids_delegated":
            cgroup_delegated is True,
        "actual_rust_worker_unshare_user_net_ipc_uts_and_idmap":
            rust_namespace_probe_ok is True,
    }
    missing=sorted(k for k,v in checks.items() if not v)
    return {
        "ok":not missing,
        "format":1,
        "semantics":"original-v10-development-real-kernel-prebyte-gate-v1",
        "kernel_prerequisites_measured":True,
        "development_only":True,
        "all_strict_prebyte_prerequisites":not missing,
        "checks":checks,
        "missing_prerequisites":missing,
        "original_core_state_mutated":False,
        "signed_zip_bytes_sent_to_rust":False,
        "wasm_guest_executed":False,
        "actual_independent_plugin_cgroup_and_landlock_worker_attested":False,
        "native_untrusted_plugin_execution_admitted":False,
        "portainer_deployment_ready":False,
        "production_release_authorized":False,
    }


def inspect_original_core_kernel_by_host(
    *,runner:Path,expected_runner_sha256:str,
    delegated_root:Path,
)->dict[str,Any]:
    """Intended for disposable CI container; never modifies live Portainer."""
    pinned=False
    try:
        _verify_runner_file(runner,expected_runner_sha256)
        pinned=True
    except OriginalV10KernelPreflightDenied:
        pass
    try:
        raw=Path("/proc/self/status").read_text(encoding="ascii")
    except (OSError,UnicodeError):
        raw=""
    core_ok=_secure_core_status(raw,uid=os.getuid(),gid=os.getgid())
    delegated=_cgroup_delegated_by_real_kernel(delegated_root)
    # Never execute an unpinned Rust binary or probe on an insecure Core.
    rust_ok=(
        _probe_exact_real_rust_binary(runner)
        if pinned and core_ok else False
    )
    return verify_development_kernel_evidence(
        original_core_status=raw,
        original_uid=os.getuid(),original_gid=os.getgid(),
        runner_binary_pinned=pinned,
        cgroup_delegated=delegated,
        rust_namespace_probe_ok=rust_ok,
    )


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development-only-strict-preflight",action="store_true")
    parser.add_argument("--runner-binary",required=True,type=Path)
    parser.add_argument("--expected-runner-sha256",required=True)
    parser.add_argument("--delegated-cgroup-root",required=True,type=Path)
    args=parser.parse_args(argv)
    if args.development_only_strict_preflight is not True:
        raise SystemExit("strict original kernel preflight requires explicit development-only mode")
    response=inspect_original_core_kernel_by_host(
        runner=args.runner_binary,
        expected_runner_sha256=args.expected_runner_sha256,
        delegated_root=args.delegated_cgroup_root,
    )
    print(json.dumps(response,sort_keys=True,separators=(",",":")))
    return 0 if response["all_strict_prebyte_prerequisites"] else 2


if __name__=="__main__":
    raise SystemExit(main())


__all__=[
    "OriginalV10KernelPreflightDenied",
    "_secure_core_status","_verify_runner_file",
    "_verify_rust_namespace_probe","_cgroup_delegated_by_real_kernel",
    "verify_development_kernel_evidence",
    "inspect_original_core_kernel_by_host",
]
