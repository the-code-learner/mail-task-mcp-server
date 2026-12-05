#!/usr/bin/env python3
"""CI-only host fixture: two real broker permissions, distinct worker identities.

No production data, no actual user approvals, no networking and no
privileged process management. Deliberately deterministic request counts.
"""
from pathlib import Path
import argparse
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from postmaster.plugin_ipc_gateway_v10 import HostPluginGateway, WorkerRegistration
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest, PluginIdentity
from postmaster.plugin_supervisor_registry_v10 import WorkerSupervisorRegistry

ALPHA = PluginIdentity("com.postmaster.alpha", "a" * 64)
BETA = PluginIdentity("com.postmaster.beta", "b" * 64)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--ledger", required=True, type=Path)
    args = parser.parse_args()
    registry = WorkerSupervisorRegistry()
    registry.register_by_host(uid=10002, identity=ALPHA)
    registry.register_by_host(uid=10003, identity=BETA)
    broker = PermissionBroker(args.ledger)
    for identity, resource in ((ALPHA, "memory-alpha"), (BETA, "memory-beta")):
        broker.grant_by_host(
            identity, PermissionRequest("knowledge.memories", "read", resource),
            scope="selected", visibility="none",
            allowed_resources=(resource,),
            authorized_actor="ci_test_host_fixture", user_confirmed=True
        )

    def host_memory_adapter(decision):
        expected = {
            ALPHA.plugin_id: "memory-alpha",
            BETA.plugin_id: "memory-beta",
        }
        if decision.resource_id != expected[decision.plugin_id]:
            raise PermissionError("host adapter rejects cross-plugin data")
        if decision.plugin_id == BETA.plugin_id:
            # Host-driven disable immediately after one authorized response.
            assert registry.disable_by_host(BETA.plugin_id)
        return {"id": decision.resource_id, "synthetic": True}

    gateway = HostPluginGateway(
        broker,
        (WorkerRegistration(10002, ALPHA), WorkerRegistration(10003, BETA)),
        {("knowledge.memories", "read"): host_memory_adapter},
        supervisor=registry
    )
    print("two-worker broker ready", flush=True)
    gateway.serve_n(args.socket, connections=9)

if __name__ == "__main__":
    main()
