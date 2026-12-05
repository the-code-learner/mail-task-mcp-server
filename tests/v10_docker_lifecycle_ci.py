#!/usr/bin/env python3
"""CI-only host process controller integration with real Docker daemon."""
import argparse
import json
import sys
import subprocess
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from postmaster.plugin_docker_lifecycle_v10 import DockerWorkerController, WorkerLaunch
from postmaster.plugin_permissions_v10 import PluginIdentity
from postmaster.plugin_supervisor_registry_v10 import WorkerSupervisorRegistry


def assert_container_boundaries(name: str, expected_uid: int) -> None:
    result = subprocess.run(
        ["docker", "inspect", name, "--format", "{{json .}}"],
        capture_output=True, text=True, timeout=10, check=True
    )
    obj = json.loads(result.stdout)
    host = obj["HostConfig"]
    config = obj["Config"]
    assert host["NetworkMode"] == "none", "plugin unexpectedly networked"
    assert host["ReadonlyRootfs"] is True, "plugin rootfs unexpectedly writable"
    assert host["Privileged"] is False, "privileged plugin forbidden"
    assert host["CapDrop"] == ["ALL"], "Linux capabilities not dropped"
    assert "no-new-privileges" in host["SecurityOpt"], "privilege escalation not blocked"
    assert host["Memory"] == 128 * 1024 * 1024, "RAM quota absent"
    assert host["PidsLimit"] == 64, "PID quota absent"
    assert config["User"] == f"{expected_uid}:{expected_uid}", "worker UID mismatch"
    assert not host.get("Binds"), "host bind mounts forbidden"
    assert not host.get("Mounts"), "Docker mounts forbidden"
    assert not obj.get("Mounts"), "unexpected host/container mount"
    assert host.get("PidMode") != "host"
    assert host.get("IpcMode") != "host"
    tmpfs = host.get("Tmpfs") or {}
    assert set(tmpfs) == {"/tmp"}, "unexpected writable path"
    assert str(expected_uid) in tmpfs["/tmp"], "plugin tmpfs not private"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image-id", required=True)
    args = parser.parse_args()
    registry = WorkerSupervisorRegistry()
    controller = DockerWorkerController(registry)
    a = WorkerLaunch("pm-v10-ci-alpha", 10002,
                     PluginIdentity("com.postmaster.alpha", "a" * 64), args.image_id)
    b = WorkerLaunch("pm-v10-ci-beta", 10003,
                     PluginIdentity("com.postmaster.beta", "b" * 64), args.image_id)
    try:
        controller.start(a)
        assert_container_boundaries(a.name, 10002)
        controller.start(b)
        assert_container_boundaries(b.name, 10003)
        assert registry.resolve_peer(10002) == a.identity
        assert registry.resolve_peer(10003) == b.identity
        controller.stop_and_retire(b.name)
        assert registry.resolve_peer(10003) is None
        assert registry.resolve_peer(10002) == a.identity
        controller.stop_and_retire(a.name)
        assert controller.managed_names() == ()
        # A terminated UID can now be reused ONLY after verified Docker exit.
        c = WorkerLaunch("pm-v10-ci-alpha-new", 10002,
                         PluginIdentity("com.postmaster.alpha", "c" * 64), args.image_id)
        controller.start(c)
        assert_container_boundaries(c.name, 10002)
        assert registry.resolve_peer(10002) == c.identity
        controller.stop_and_retire(c.name)
        print(json.dumps({"ok": True, "docker_processes_started": 3,
                          "verified_process_exits": 3,
                          "different_worker_uids": 2,
                          "verified_replacement_generation": True,
                          "network_used": False, "data_mounted": False}, sort_keys=True))
    finally:
        # Fail closed even on CI exceptions. This is a throwaway runner.
        import subprocess
        for name in controller.managed_names():
            subprocess.run(["docker", "stop", "--time", "2", name],
                           capture_output=True, timeout=10)
            subprocess.run(["docker", "rm", "-f", name],
                           capture_output=True, timeout=10)


if __name__ == "__main__":
    main()
