#!/usr/bin/env python3
"""Real nonroot Linux kernel probes for a disposable GitHub-hosted CI VM.

Do not infer Landlock or user namespace availability from a version string.
Enable optional Python kernel tests ONLY if the actual signed Rust Runner
confirms restrictions in a disposable subprocess. Not production attestation.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


DEV_ENV={"POSTMASTER_V10_DEV_ONLY":"1","LANG":"C.UTF-8"}


def probe(argv: list[str], env: dict[str,str], expected: dict) -> bool:
    try:
        completed=subprocess.run(
            argv,env=env,stdin=subprocess.DEVNULL,
            capture_output=True,check=False,timeout=22,
        )
        if completed.returncode != 0 or len(completed.stdout) > 4096:
            return False
        lines=completed.stdout.splitlines()
        if len(lines)!=1:
            return False
        data=json.loads(lines[0])
        return isinstance(data,dict) and all(
            type(data.get(k)) is type(v) and data[k]==v
            for k,v in expected.items()
        )
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired):
        return False


def inspect(runner: Path) -> dict:
    if (sys.platform!="linux" or not runner.is_file()
        or not runner.is_absolute() or not hasattr(os,"getuid")
        or os.getuid()==0):
        raise RuntimeError("compiled nonroot Linux signed Runner binary required")
    namespace=probe(
        [str(runner),"--namespace-isolation-probe"],
        DEV_ENV|{"POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE":"1"},
        {"requested":True,"network_isolated":True,"seccomp_mode":2},
    )
    with tempfile.TemporaryDirectory(prefix="v10-kernel-feature-") as dirname:
        home=Path(dirname)
        ipc=home/"ipc"
        ipc.mkdir(mode=0o700)
        secret=home/"synthetic-nonproduction-data"
        secret.write_bytes(b"synthetic-only")
        landlock=probe(
            [str(runner),"--landlock-filesystem-probe",str(ipc),str(secret)],
            DEV_ENV|{"POSTMASTER_V10_REQUIRE_LANDLOCK":"1"},
            {"landlock_requested":True,"outside_read_denied":True,
             "unix_socket_allowed":True,"seccomp_mode":2},
        )
    return {"rootless_usernetns_kernel_verified":namespace,
            "landlock_real_denial_kernel_verified":landlock,
            "delegated_cgroup_v2_kernel_verified":False,
            "production_sandbox_attested":False}


def main() -> int:
    arg=argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--runner",type=Path,required=True)
    arg.add_argument("--github-env",type=Path)
    opt=arg.parse_args()
    state=inspect(opt.runner.absolute())
    print(json.dumps(state,sort_keys=True),flush=True)
    if opt.github_env:
        with opt.github_env.open("a",encoding="ascii") as output:
            if state["rootless_usernetns_kernel_verified"]:
                output.write("POSTMASTER_V10_TEST_USERNS=1\n")
            if state["landlock_real_denial_kernel_verified"]:
                output.write("POSTMASTER_V10_TEST_LANDLOCK=1\n")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
