#!/usr/bin/env python3
"""CI-only host process using the ACTUAL v10 PermissionBroker + IPC gateway.

Data fixtures are synthetically generated. The operator grant is a test
fixture, NOT a chat approval/production authorization implementation.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from postmaster.plugin_ipc_gateway_v10 import HostPluginGateway, WorkerRegistration
from postmaster.plugin_permissions_v10 import (
    PermissionBroker, PermissionRequest, PluginIdentity,
)

WORKER = PluginIdentity("com.postmaster.ci-probe", "c" * 64)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--uid", type=int, default=10002)
    args = parser.parse_args()
    broker = PermissionBroker(args.ledger)
    grant_id = broker.grant_by_host(
        WORKER, PermissionRequest("knowledge.memories", "read", "memory-allowed"),
        scope="selected", visibility="none",
        allowed_resources=("memory-allowed",),
        authorized_actor="ci_test_host_fixture", user_confirmed=True
    )

    def scoped_memory_fixture(decision):
        # Even with a valid grant, host service applies its own ACL.
        if decision.resource_id != "memory-allowed" or decision.scope != "selected":
            raise PermissionError("host adapter ACL rejection")
        # Simulate authenticated host-initiated revocation as the first call
        # completes. Subsequent requests must hit the ledger again.
        broker.revoke_by_host(grant_id, authorized_actor="ci_test_host_fixture",
                              user_confirmed=True)
        return {"id": "memory-allowed", "data": "synthetic-only"}

    gateway = HostPluginGateway(
        broker,
        (WorkerRegistration(args.uid, WORKER),),
        {("knowledge.memories", "read"): scoped_memory_fixture},
    )
    print("real broker test gateway starting", flush=True)
    gateway.serve_n(args.socket, connections=8)


if __name__ == "__main__":
    main()
