#!/usr/bin/env python3
"""Malicious isolated test worker: exercise the real PermissionBroker via IPC."""
from __future__ import annotations
import json
import socket
import sys

SOCKET = "/run/postmaster-broker/broker.sock"


def call(service: str, operation: str, resource_id: str | None, *, forged=False):
    data = {"service": service, "operation": operation, "resource_id": resource_id}
    if forged:
        data["plugin_id"] = "com.postmaster.administrator"
        data["artifact_sha256"] = "a" * 64
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect(SOCKET)
        conn.sendall(json.dumps(data).encode() + b"\n")
        response = json.loads(conn.makefile("rb").readline(65536))
        assert isinstance(response, dict)
        return response


def main():
    permitted = call("knowledge.memories", "read", "memory-allowed")
    assert permitted == {"ok": True, "result": {
        "id": "memory-allowed", "data": "synthetic-only"
    }}, permitted
    revoked = call("knowledge.memories", "read", "memory-allowed")
    assert revoked == {"ok": False, "error": "permission_denied"}, revoked
    for op, resource in [
        ("read", "memory-unapproved"),
        ("edit", "memory-allowed"),
    ]:
        response = call("knowledge.memories", op, resource)
        assert response == {"ok": False, "error": (
            "permission_denied" if op == "read" else "service_unavailable"
        )}, response
    response = call("network.http", "request", "unapproved-host")
    assert response == {"ok": False, "error": "service_unavailable"}, response
    response = call("knowledge.memories", "read", "memory-allowed", forged=True)
    assert response == {"ok": False, "error": "invalid_request"}, response
    response = call("core.sqlite", "raw_write", "knowledge.db")
    assert response == {"ok": False, "error": "invalid_request"}, response
    print(json.dumps({"ok": True, "real_permission_broker": True,
                      "selected_memory_read": "allowed",
                      "unapproved_memory": "denied",
                      "same_resource_after_revocation": "denied",
                      "memory_edit": "denied",
                      "network": "denied",
                      "identity_forgery": "denied",
                      "raw_sqlite": "denied",
                      "network_used": False}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"ok": False, "error_type": type(exc).__name__}), file=sys.stderr)
        raise SystemExit(2)
