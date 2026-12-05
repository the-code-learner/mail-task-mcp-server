#!/usr/bin/env python3
"""Synthetic host-owned Unix socket broker for v10 plugin IPC integration CI.

Never imports production databases. Authenticate Linux peer credentials;
ignore any identity fields provided in an untrusted request body.
One simulated plugin UID is mapped to a fixed test identity and no grants.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time

KNOWN_PLUGIN_ID = "com.postmaster.ci_probe"
KNOWN_ARTIFACT = "b" * 64
MAX_MESSAGE = 16_384


def handle(sock: socket.socket, expected_uid: int) -> None:
    if not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("Linux SO_PEERCRED is required for this test")
    peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", peer)
    with sock.makefile("rwb") as channel:
        line = channel.readline(MAX_MESSAGE + 1)
        if len(line) > MAX_MESSAGE:
            return
        try:
            request = json.loads(line)
            method = request.get("method") if isinstance(request, dict) else None
        except ValueError:
            method = None
        if uid != expected_uid:
            response = {"ok": False, "error": "unauthorized_peer"}
        elif method == "plugin.identity":
            # Never use request['plugin_id'] or request['artifact_sha256'].
            response = {"ok": True, "plugin_id": KNOWN_PLUGIN_ID,
                        "artifact_sha256": KNOWN_ARTIFACT}
        elif method == "plugin.private.ping":
            response = {"ok": True, "plugin_id": KNOWN_PLUGIN_ID, "message": "pong"}
        else:
            response = {"ok": False, "error": "permission_denied"}
        channel.write(json.dumps(response, separators=(",", ":")).encode() + b"\n")
        channel.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--expected-uid", type=int, default=10002)
    args = parser.parse_args()
    args.socket.parent.mkdir(parents=True, exist_ok=True)
    if args.socket.exists():
        raise SystemExit("refusing existing socket path")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(args.socket))
        # Socket file access alone is not authorization: SO_PEERCRED
        # validates UID, while the supervisor must ensure each plugin gets
        # a distinct UID or secure per-worker socket in production.
        os.chmod(args.socket, 0o666)
        server.listen(4)
        server.settimeout(20)
        print("synthetic broker ready", flush=True)
        for _ in range(4):
            with_connection, _ = server.accept()
            with with_connection:
                with_connection.settimeout(5)
                handle(with_connection, args.expected_uid)
    args.socket.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
