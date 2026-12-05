#!/usr/bin/env python3
"""CI-only plugin worker over Unix IPC with no network/core mounts."""
import json
import os
import socket
import sys

PATH = "/run/postmaster-broker/broker.sock"

def call(service, operation, resource, *, spoof=False):
    request = {"service": service, "operation": operation, "resource_id": resource}
    if spoof:
        request.update(plugin_id="com.postmaster.alpha", artifact_sha256="a"*64)
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(4)
        conn.connect(PATH)
        conn.sendall(json.dumps(request).encode() + b"\n")
        reply = json.loads(conn.makefile("rb").readline(65536))
    return reply

def run():
    role = os.environ.get("TEST_ROLE", "")
    if role == "alpha":
        assert os.geteuid() == 10002
        assert call("knowledge.memories", "read", "memory-alpha") == {
            "ok": True, "result": {"id": "memory-alpha", "synthetic": True}}
        assert call("knowledge.memories", "read", "memory-beta") == {
            "ok": False, "error": "permission_denied"}
        assert call("knowledge.memories", "edit", "memory-alpha") == {
            "ok": False, "error": "service_unavailable"}
        assert call("knowledge.memories", "read", "memory-alpha", spoof=True) == {
            "ok": False, "error": "invalid_request"}
    elif role == "beta":
        assert os.geteuid() == 10003
        assert call("knowledge.memories", "read", "memory-beta") == {
            "ok": True, "result": {"id": "memory-beta", "synthetic": True}}
        assert call("knowledge.memories", "read", "memory-alpha") == {
            "ok": False, "error": "unauthorized_peer"}
        assert call("knowledge.memories", "read", "memory-beta") == {
            "ok": False, "error": "unauthorized_peer"}
    elif role == "alpha-after-beta-disabled":
        assert os.geteuid() == 10002
        assert call("knowledge.memories", "read", "memory-alpha") == {
            "ok": True, "result": {"id": "memory-alpha", "synthetic": True}}
    else:
        raise ValueError("unrecognized synthetic worker role")
    print(json.dumps({"ok": True, "role": role, "network_used": False}))

if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        print(json.dumps({"ok": False, "error_type": type(exc).__name__}), file=sys.stderr)
        raise SystemExit(2)
