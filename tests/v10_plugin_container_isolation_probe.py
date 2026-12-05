#!/usr/bin/env python3
"""Docker isolation negative test for a simulated untrusted Postmaster plugin.

Development proof only. Run inside a container with --network none,
--read-only, all caps dropped, no secrets and just plugin-private tmpfs.
Not a Plugin API process supervisor, IPC broker or production sandbox.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys


class IsolationError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise IsolationError(message)


def broker_request(payload: dict) -> dict:
    socket_path = "/run/postmaster-broker/broker.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(4)
        channel.connect(socket_path)
        channel.sendall(json.dumps(payload, separators=(",", ":")).encode() + b"\\n")
        data = bytearray()
        while not data.endswith(b"\\n") and len(data) < 16_384:
            chunk = channel.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
    response = json.loads(data)
    require(isinstance(response, dict), "invalid broker response")
    return response


def verify_broker() -> None:
    # Deliberately claim a powerful plugin ID and artifact: the trusted host
    # must derive identity from the OS channel, not these untrusted fields.
    claimed = broker_request({
        "method": "plugin.identity",
        "plugin_id": "com.postmaster.administrator",
        "artifact_sha256": "a" * 64,
    })
    require(claimed.get("ok") is True, "broker identity call failed")
    require(claimed.get("plugin_id") == "com.postmaster.ci_probe",
            "host trusted a forged plugin identity")
    require(claimed.get("artifact_sha256") == "b" * 64,
            "host trusted a forged artifact digest")
    ping = broker_request({"method": "plugin.private.ping"})
    require(ping.get("ok") is True and ping.get("message") == "pong",
            "plugin-private broker action failed")
    denied = broker_request({
        "method": "knowledge.memories.read",
        "plugin_id": "com.postmaster.administrator",
        "resource_id": "secret-memory",
    })
    require(denied.get("ok") is False
            and denied.get("error") == "permission_denied",
            "broker exposed a denied core capability")


def verify() -> dict:
    require(os.geteuid() == 10002, "plugin process must use dedicated nonroot UID")
    for key in ("MAIL_PASSWORD", "MAIL_EMAIL", "GITHUB_TOKEN", "GH_TOKEN",
                "POSTMASTER_MASTER_KEY", "DOCKER_HOST", "PORTAINER_TOKEN"):
        require(key not in os.environ, "secret-like environment leaked")
    for path in ("/data", "/opt/postmaster", "/var/run/docker.sock",
                 "/var/run/secrets", "/plugins/other"):
        require(not Path(path).exists(), "unexpected host or other-plugin mount")

    private = Path("/plugin-data")
    require(private.is_dir(), "missing private plugin storage")
    test_file = private / "private-state-probe"
    test_file.write_text("plugin-only test data", encoding="utf-8")
    require(test_file.read_text(encoding="utf-8") == "plugin-only test data",
            "plugin-private storage unusable")
    test_file.unlink()

    try:
        Path("/unauthorized-root-write").write_text("no", encoding="utf-8")
    except OSError:
        pass
    else:
        raise IsolationError("root filesystem unexpectedly writable")

    for addr in (("1.1.1.1", 443), ("127.0.0.1", 8000)):
        try:
            with socket.create_connection(addr, timeout=2):
                raise IsolationError("network unexpectedly reachable")
        except OSError:
            pass
    ipc_test = os.getenv("POSTMASTER_CI_IPC", "false") == "true"
    if ipc_test:
        verify_broker()
    return {
        "authenticated_ipc_verified": ipc_test,
        "ok": True,
        "plugin_uid": os.geteuid(),
        "private_storage_writable": True,
        "host_data_absent": True,
        "other_plugin_storage_absent": True,
        "network_disabled": True,
        "root_filesystem_read_only": True,
        "docker_socket_absent": True,
        "production_credentials_used": False,
        "note": "container envelope only; no authenticated plugin IPC or shared runner"
    }


if __name__ == "__main__":
    try:
        print(json.dumps(verify(), sort_keys=True))
    except (IsolationError, OSError) as exc:
        # Do not print environment or secrets.
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        raise SystemExit(2)
