#!/usr/bin/env python3
"""Real original Core JWT/SDK 3-tool progressive signed WIT integration in OCI.

Executes exact original source tests against actual MCPServer SDK (not fake).
No signed plugin binary is executed by these 10 entrypoint-protection tests;
the separate 125-case real original signed Rust/Wasmtime suite remains
REQUIRED and still executes in its distinct CI container.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import unittest

_CLASS="test_v10_core_signed_catalog_real_sdk.OriginalSignedProgressiveSDKHTTPTests"
_EXPECTED_CASES=10
_MODE="--ci-signed-catalog-mcp-sdk"


class V10RealProgressiveMCPDenied(RuntimeError):
    pass


def run_original_real_progressive_mcp_sdk()->dict:
    if (
        sys.argv[1:]!=[_MODE]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or not Path("/opt/postmaster/src/postmaster/core_mcp_signed_catalog_sdk_v10.py").is_file()
        or not Path("/opt/postmaster/tests/test_v10_core_signed_catalog_real_sdk.py").is_file()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        raise V10RealProgressiveMCPDenied(
            "original source SDK nonroot offline JWT catalog host unavailable"
        )
    suite=unittest.TestLoader().loadTestsFromName(_CLASS)
    if suite.countTestCases()!=_EXPECTED_CASES:
        raise V10RealProgressiveMCPDenied(
            "original signed progressive MCP SDK source test count changed"
        )
    result=unittest.TextTestRunner(
        stream=sys.stderr,verbosity=1,failfast=True,
    ).run(suite)
    if (
        not result.wasSuccessful()
        or result.testsRun!=_EXPECTED_CASES
        or result.skipped or result.expectedFailures
        or result.unexpectedSuccesses
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        raise V10RealProgressiveMCPDenied(
            "original SDK signed catalog authentication test unproven"
        )
    source=Path("/opt/postmaster/src/postmaster/core_mcp_signed_catalog_sdk_v10.py")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-authenticated-signed-progressive-mcp-sdk.v1",
        "real_original_mcp_sdk_test_cases":result.testsRun,
        "real_original_mcp_sdk_test_skips":len(result.skipped),
        "real_verified_cloudflare_rs256_jwt_each_mcp_tool_call":True,
        "real_sdk_injected_request_local_context_headers":True,
        "original_shared_core_authority_wit_and_access_verified":True,
        "original_revoked_access_session_denied":True,
        "original_sdk_three_stable_progressive_tool_names":True,
        "unreviewed_signed_plugin_not_autoinstalled":True,
        "core_strict_readiness_single_tool_not_widened":True,
        "first_party_python_bridge_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),
        "external_network_enabled":False,
        "actual_original_rust_wasmtime_signed_guest_invocations_in_this_gate":0,
        "actual_smtp_imap_invocations":0,
        "actual_customer_v9_data_loaded":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=["V10RealProgressiveMCPDenied","run_original_real_progressive_mcp_sdk"]
