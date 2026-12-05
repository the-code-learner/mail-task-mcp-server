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
    return {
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
