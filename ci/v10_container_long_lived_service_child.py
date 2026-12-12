#!/usr/bin/env python3
"""Real SIGTERM lifecycle child: networkless source-pinned nonroot CI only.

Child is the EXACT kernel Core parent of a compiled Rust Wasmtime Runner.
It constructs the genuine original eight-service signed JWT/MCP app from
disposable fixtures, then remains alive until the parent sends SIGTERM.
Never installs an operator stack, SMTP worker or production service.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import socket
import sys

from postmaster.core_v10_service_lifetime import (
    OriginalV10CoreRunnerServiceLifetime,
)
from test_v10_actual_original_core_runner_supervisor import (
    RealOriginalCoreRunnerUnifiedSupervisorTests,
)


async def _serve()->None:
    fixture=RealOriginalCoreRunnerUnifiedSupervisorTests(
        "test_real_signed_original_eight_service_https_mcp_and_rust_wit_together"
    )
    fixture.setUp()
    try:
        service=OriginalV10CoreRunnerServiceLifetime(
            fixture.supervisor(),explicit_development_opt_in=True,
            register_process_signals=True,
        )
        running=asyncio.create_task(service.serve())
        port=await asyncio.wait_for(service.wait_until_ready(),20)
        await fixture.original.actual_https(port)
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.sigterm-source-child.v1",
            "phase":"ready",
            "core_pid":os.getpid(),
            "runner_pid":service._supervisor.child_pid,
            "actual_https_mcp_signed_admission_verified":True,
            "external_network_and_smtp":False,
        },sort_keys=True),flush=True)
        finished=await asyncio.wait_for(running,40)
        await service.wait_until_stopped()
        assert finished["stop_reason"]=="SIGTERM"
        assert finished["rust_runner_kernel_child_reaped"] is True
        assert service._supervisor.child_pid is None
        assert service._supervisor.bound_port is None
        assert fixture.fixture.client.send_calls==0
        assert fixture.fixture.scheduler._thread is None
        assert fixture.fixture.service._thread is None
        fixture.original.assert_original_untouched()
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.sigterm-source-child.v1",
            "phase":"stopped",
            "stop_reason":"SIGTERM",
            "core_mcp_readiness_revoked":True,
            "original_rust_kernel_child_reaped":True,
            "smtp_or_scheduler_send_started":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
    finally:
        fixture.doCleanups()


def main()->int:
    if (
        sys.argv[1:]!=["--ci-original-sigterm-service"]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or not Path("/opt/postmaster/bin/postmaster-plugin-runner").is_file()
        or Path("/data").exists()
        or Path("/var/run/docker.sock").exists()
    ):
        return 2
    try:
        asyncio.run(_serve())
    except BaseException:
        # Never echo fixture secrets, JWT, source state or TLS values.
        return 3
    return 0


if __name__=="__main__":
    raise SystemExit(main())
