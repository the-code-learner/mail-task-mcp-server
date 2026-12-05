#!/usr/bin/env python3
"""Host-unchanged nested OCI runtime compatibility matrix (CI ONLY).

Exercises real nested container launches when possible. This probe NEVER:
 - changes sysctls, kernel modules, Docker/Portainer daemon configuration;
 - uses --privileged, --runtime=sysbox-runc unless already registered;
 - mounts the host Docker socket or any Postmaster data;
 - reads any repository secret or production account.

A completed CI job means a verdict was MEASURED, not that nesting worked.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

ALPINE = "docker.io/library/alpine:3.20"
INNER_SENTINEL = (
    "printf test-only >/tmp/pm-ci-isolation-marker && "
    "test ! -e /var/run/docker.sock && test ! -e /data && "
    "test ! -e /host && test -r /etc/os-release"
)
INNER_VERIFY = (
    "test ! -e /tmp/pm-ci-isolation-marker && "
    "test ! -e /var/run/docker.sock && test ! -e /data && "
    "test ! -e /host && test -r /etc/os-release"
)
SOCKET = "unix:///run/user/1000/docker.sock"

def command(argv: list[str], timeout: int = 70) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

def diagnostic_lines(output: str) -> None:
    """Only print safe, bounded runtime failure diagnostics from CI fixtures."""
    triggers = ("error", "failed", "denied", "permitted", "rootlesskit",
                "cannot clone", "unshare", "mount:", "namespace", "writable")
    allowed = []
    for line in output.splitlines():
        if any(word in line.lower() for word in triggers):
            # No real secrets are passed to this workflow, but avoid echoing
            # any URI/password text emitted by a third-party image anyway.
            if any(word in line.lower() for word in ("password", "token=", "authorization:")):
                continue
            allowed.append(line[:220])
    for item in allowed[-6:]:
        print("CI_RUNTIME_DIAGNOSTIC:", item, flush=True)


def diagnostic(output: str) -> str:
    """Bounded, standardized error categories; no untrusted verbose logs."""
    s = output.lower()
    for pattern, reason in [
        ("operation not permitted", "kernel_denied_operation"),
        ("permission denied", "permission_denied"),
        ("cannot clone", "nested_namespace_clone_denied"),
        ("unshare", "user_namespace_unshare_denied_or_unavailable"),
        ("seccomp", "seccomp_policy_restriction"),
        ("apparmor", "apparmor_policy_restriction"),
        ("cgroup", "cgroup_nested_configuration_issue"),
        ("fuse", "fuse_or_filesystem_unavailable"),
        ("user namespaces are not enabled", "user_namespaces_unavailable"),
        ("unknown or invalid runtime name", "sysbox_runtime_not_registered"),
        ("unknown runtime specified", "sysbox_runtime_not_registered"),
        ("no such file or directory", "required_runtime_component_missing"),
        ("toomanyrequests", "registry_rate_limited"),
        ("429 too many requests", "registry_rate_limited"),
        ("unauthorized", "registry_auth_not_available"),
        ("network is unreachable", "registry_network_unavailable"),
        ("could not resolve", "registry_dns_unavailable"),
        ("timeout", "operation_timed_out"),
    ]:
        if pattern in s:
            return reason
    return "probe_did_not_complete_nested_launch"

def docker_info() -> dict:
    run = command(["docker", "info", "--format", "{{json .Runtimes}}"], 20)
    if run.returncode:
        raise RuntimeError("Docker runner daemon unavailable")
    return json.loads(run.stdout.strip())

def result(engine: str, profile: str, status: str, reason: str) -> dict:
    return {
        "engine": engine,
        "profile": profile,
        "status": status,
        "reason": reason,
        "nested_containers_verified": status == "nested_verified",
        "privileged_used": False,
        "host_docker_socket_mounted": False,
        "host_sysctl_or_runtime_changed": False,
        "production_data_or_secrets_used": False,
    }

def check_nested_docker(name: str) -> tuple[str, str]:
    # The outer daemon is reachable ONLY through its container-local Unix socket.
    # Do NOT use Docker's --rm for this disposable probe: if startup fails,
    # retained stdout/stderr is essential for distinguishing configuration
    # mistakes from actual kernel/LSM security denials. Cleanup is in finally.
    ready = False
    last = ""
    for _ in range(24):
        poll = command(
            ["docker", "exec", name, "docker", "-H", SOCKET, "info",
             "--format", "{{json .SecurityOptions}}"], 8
        )
        if poll.returncode == 0:
            ready = True
            break
        last = poll.stdout + poll.stderr
        alive = command(["docker", "inspect", "-f", "{{.State.Running}}", name], 7)
        if alive.returncode or alive.stdout.strip() != "true":
            break
        time.sleep(0.75)
    if not ready:
        logs = command(["docker", "logs", "--tail", "35", name], 8)
        diagnostic_lines(logs.stdout + logs.stderr)
        return "daemon_unavailable", diagnostic(last + logs.stdout + logs.stderr)

    # Run two distinct nested containers to test no shared writable /tmp marker
    # and absence of an inherited core volume and Docker host socket.
    inner = ["docker", "exec", name, "docker", "-H", SOCKET, "run",
             "--rm", "--network", "none", ALPINE, "sh", "-c"]
    for script in (INNER_SENTINEL, INNER_VERIFY):
        attempt = command(inner + [script], 100)
        if attempt.returncode != 0:
            diagnostic_lines(attempt.stdout + attempt.stderr)
            return "nested_launch_failed", diagnostic(attempt.stdout + attempt.stderr)
    return "nested_verified", "two_inner_containers_separate_and_no_host_mounts"

def probe_docker_rootless(profile: str) -> dict:
    name = "pm-v10-nest-docker-" + profile
    options = [
        "--name", name, "--detach", "--network", "bridge",
        "--pids-limit", "256", "--memory", "1024m", "--cpus", "1",
        "--env", "DOCKER_TLS_CERTDIR=",
        "--env", "DOCKER_HOST=" + SOCKET,
    ]
    if profile == "hardened":
        options += [
            "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,mode=1777,size=64m",
            "--tmpfs", "/run:rw,mode=0700,uid=1000,gid=1000,size=64m",
            "--tmpfs", "/home/rootless:rw,mode=0700,uid=1000,gid=1000,size=512m",
        ]
    try:
        try:
            launch = command(
                ["docker", "run", *options, "docker:29-dind-rootless",
                 # Explicit dockerd bypasses image entrypoint's default TCP
                 # listener on 2375/2376. Only a private Unix socket is used.
                 "dockerd", "--host=" + SOCKET, "--storage-driver=vfs"], 45
            )
            if launch.returncode:
                diagnostic_lines(launch.stdout + launch.stderr)
                return result("docker-rootless", profile, "outer_launch_failed",
                              diagnostic(launch.stdout + launch.stderr))
            status, reason = check_nested_docker(name)
            return result("docker-rootless", profile, status, reason)
        except subprocess.TimeoutExpired:
            return result("docker-rootless", profile, "timed_out", "deadline_exceeded")
    finally:
        command(["docker", "rm", "-f", name], 15)

def podman_base(profile: str) -> list[str]:
    options = [
        "docker", "run", "--rm", "--name", "pm-v10-nest-podman-" + profile,
        "--user", "10002:10002", "--network", "bridge",
        "--pids-limit", "256", "--memory", "1024m", "--cpus", "1",
        "--env", "HOME=/home/pmprobe",
        "--env", "XDG_RUNTIME_DIR=/run/user/10002",
    ]
    if profile == "hardened":
        options += [
            "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,mode=1777,size=64m",
            "--tmpfs", "/run/user/10002:rw,mode=0700,uid=10002,gid=10002,size=64m",
            "--tmpfs", "/home/pmprobe:rw,mode=0700,uid=10002,gid=10002,size=512m",
        ]
    return options + ["--entrypoint", "/bin/sh", "postmaster-nested-podman:ci"]

def probe_podman_rootless(profile: str) -> dict:
    name = "pm-v10-nest-podman-" + profile
    base = podman_base(profile)
    try:
        # A single outer container invokes two inner workers sequentially.
        # This proves their ephemeral filesystems are separate on one
        # shared Podman storage namespace, rather than across new outers.
        podman_prefix = [
            "podman", "--storage-driver=vfs",
            "--root=/home/pmprobe/.local/share/containers/storage",
            "--runroot=/run/user/10002/containers",
            "run", "--rm", "--network", "none", ALPINE, "sh", "-c"
        ]
        checks = [shlex.join(podman_prefix + [script])
                  for script in (INNER_SENTINEL, INNER_VERIFY)]
        attempt = command([*base, "-lc", " && ".join(checks)], 220)
        if attempt.returncode:
            diagnostic_lines(attempt.stdout + attempt.stderr)
            return result("podman-rootless", profile, "nested_launch_failed",
                          diagnostic(attempt.stdout + attempt.stderr))
        return result("podman-rootless", profile, "nested_verified",
                      "two_inner_containers_in_same_outer_and_no_host_mounts")
    except subprocess.TimeoutExpired:
        return result("podman-rootless", profile, "timed_out", "deadline_exceeded")
    finally:
        command(["docker", "rm", "-f", name], 15)

def probe_sysbox() -> dict:
    runtimes = docker_info()
    if "sysbox-runc" not in runtimes:
        # Test that Sysbox is unavailable on an unchanged, ordinary runner.
        # Do not install host packages or edit daemon.json to make it work.
        attempt = command(
            ["docker", "run", "--rm", "--runtime=sysbox-runc",
             "--network", "none", "alpine:3.20", "true"], 40
        )
        return result(
            "sysbox", "unchanged-host",
            "host_runtime_missing" if attempt.returncode else "unexpected_runtime_present",
            "requires_host_runtime_install_and_docker_registration"
        )
    # If already installed by the provider, test an actual system container.
    name = "pm-v10-nest-sysbox"
    try:
        run = command(
            ["docker", "run", "-d", "--rm", "--name", name,
             "--runtime=sysbox-runc",
             "--network", "bridge", "--pids-limit", "256",
             "--memory", "1024m", "--cpus", "1",
             "nestybox/ubuntu-focal-systemd-docker"], 120
        )
        if run.returncode:
            return result("sysbox", "unchanged-host", "outer_launch_failed",
                          diagnostic(run.stdout + run.stderr))
        for _ in range(24):
            info = command(["docker", "exec", name, "docker", "info"], 8)
            if info.returncode == 0:
                break
            time.sleep(1)
        else:
            return result("sysbox", "unchanged-host", "daemon_unavailable",
                          diagnostic(info.stdout + info.stderr))
        for script in (INNER_SENTINEL, INNER_VERIFY):
            inner = command(
                ["docker", "exec", name, "docker", "run", "--rm",
                 "--network", "none", "alpine:3.20", "sh", "-c", script], 100
            )
            if inner.returncode:
                return result("sysbox", "unchanged-host", "nested_launch_failed",
                              diagnostic(inner.stdout + inner.stderr))
        return result("sysbox", "unchanged-host", "nested_verified",
                      "provider_preinstalled_sysbox_and_two_inner_containers")
    except subprocess.TimeoutExpired:
        return result("sysbox", "unchanged-host", "timed_out", "deadline_exceeded")
    finally:
        command(["docker", "rm", "-f", name], 15)

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", choices=["docker-rootless", "podman-rootless", "sysbox"],
                        required=True)
    parser.add_argument("--profile", choices=["baseline", "hardened", "unchanged-host"],
                        required=True)
    args = parser.parse_args()
    if args.engine == "sysbox" and args.profile != "unchanged-host":
        parser.error("Sysbox is host-runtime detection; no privilege escalation allowed")
    if args.engine != "sysbox" and args.profile == "unchanged-host":
        parser.error("nested engines require one of two unprivileged profiles")
    docker_info()
    if args.engine == "docker-rootless":
        verdict = probe_docker_rootless(args.profile)
    elif args.engine == "podman-rootless":
        verdict = probe_podman_rootless(args.profile)
    else:
        verdict = probe_sysbox()
    print(json.dumps(verdict, sort_keys=True))
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as fh:
            fh.write("### Nested runtime compatibility — " + args.engine + " / " + args.profile + "\n\n")
            fh.write("| Test | Value |\n|---|---|\n")
            for key, value in verdict.items():
                fh.write("| " + key + " | `" + str(value) + "` |\n")
            fh.write("\n**Important:** a passing GitHub Actions job means only that "
                     "this compatibility probe completed; it does not mean nested "
                     "containers ran successfully. Use \`nested_containers_verified\`.\n")
    # Expected incompatibility is not a harness failure; the JSON verdict is
    # authoritative, and must not be presented as a successful nested runtime.

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Harness/CI errors are failures; compatibility failures are verdicts.
        print(json.dumps({"harness_ok": False, "error_type": type(exc).__name__}))
        raise SystemExit(2)
