#!/usr/bin/env python3
"""Verify the EXACT compiled signed Rust Runner inside an ephemeral OCI image.

The OCI image contains only the reviewed binary; no Postmaster settings,
production volumes, Docker socket, host grants, GitHub token or plugin ZIP.
It runs with the Docker network disabled, all capabilities dropped,
nonroot UID, no-new-privileges and a read-only root filesystem.
This is a defense-in-depth smoke, NOT final v10 Portainer isolation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


EXPECTED = {
    "seccomp_mode": 2,
    "ipv4_socket_denied": True,
    "unix_socket_allowed": True,
    "execve_denied": True,
    "process_clone_denied": True,
    "clone3_unavailable": True,
}


def command(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        args, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False, timeout=timeout,
    )


def sandbox(image: str, *argv: str) -> list[str]:
    return [
        "docker", "run", "--rm", "--network", "none",
        "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", "10001:10001",
        "--pids-limit", "64", "--memory", "1024m",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
        "--env", "POSTMASTER_V10_DEV_ONLY=1",
        image, *argv,
    ]


def run(runner: Path, dockerfile: Path) -> dict:
    if not runner.is_file() or not dockerfile.is_file():
        raise ValueError("the reviewed Rust binary and OCI Dockerfile must exist")
    src=dockerfile.read_text(encoding="utf-8")
    required=(
        "FROM ubuntu:24.04",
        "COPY --chmod=0555 runner /usr/local/bin/postmaster-plugin-runner",
        "USER 10001:10001",
        'ENTRYPOINT ["/usr/local/bin/postmaster-plugin-runner"]',
    )
    if any(item not in src for item in required):
        raise ValueError("unapproved Runner OCI smoke Dockerfile")
    with tempfile.TemporaryDirectory(prefix="v10-runner-oci-") as dirname:
        folder=Path(dirname)
        shutil.copyfile(runner,folder/"runner")
        (folder/"runner").chmod(0o555)
        image="postmaster-v10-runner-local-"+folder.name.split("-")[-1].lower()
        try:
            build=command([
                "docker","build","--pull","--network","none",
                "--tag",image,"--file",str(dockerfile),str(folder)
            ],timeout=300)
            if build.returncode:
                raise RuntimeError("disposable Runner OCI image build failed")
            verify=command(sandbox(image,"--seccomp-policy-probe"),timeout=45)
            if verify.returncode:
                raise RuntimeError(
                    "real nonroot OCI seccomp probe rejected by Docker/Linux kernel"
                )
            if len(verify.stdout)>4096 or len(verify.stdout.splitlines())!=1:
                raise RuntimeError("noncanonical real Runner seccomp receipt")
            try:
                security=json.loads(verify.stdout)
            except ValueError as exc:
                raise RuntimeError("real Runner seccomp receipt invalid JSON") from exc
            if type(security) is not dict or security != EXPECTED:
                raise RuntimeError("Runner OCI seccomp proof did not meet exact policy")
            basic=command(sandbox(image,"--self-test"),timeout=60)
            if basic.returncode or (
                basic.stdout.strip() !=
                b"Postmaster Rust/Wasmtime foundation: typed WIT self-test succeeded"
            ):
                raise RuntimeError("typed Wasmtime component failed in nonroot OCI")
            default=command(sandbox(image),timeout=15)
            if default.returncode==0:
                raise RuntimeError("unsigned production Runner started without explicit command")
            return {
                "nonroot_container": True,
                "network_disabled": True,
                "read_only_root": True,
                "capabilities_dropped": True,
                "linux_seccomp": security,
                "real_wasmtime_wit_smoke": True,
                "implicit_runner_startup_refused": True,
                "production_plugin_acceptance": False,
                "github_actions_artifact_uploaded": False,
            }
        finally:
            command(["docker","image","rm","--force",image],timeout=45)


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner",type=Path,required=True)
    parser.add_argument("--dockerfile",type=Path,required=True)
    opt=parser.parse_args()
    try:
        result=run(opt.runner.resolve(strict=True),
                   opt.dockerfile.resolve(strict=True))
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
        # Never echo shell output, environment, filesystem data or credentials.
        print(json.dumps({"ok":False,"error_type":type(exc).__name__,
                          "error":str(exc)[:180]}),file=sys.stderr)
        return 2
    print(json.dumps({"ok":True,**result},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
