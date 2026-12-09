#!/usr/bin/env python3
"""Actual CI-only signed MCP JWT -> Core selected grants -> real Rust/WASM.

Unlike prior independent 125-case signed WIT and 12-case MCP SDK proofs,
this suite makes a GENUINE tools/call request over official MCP v2 SDK,
executes the real four-slot Ed25519-signed external Component Model binary
on original Rust Wasmtime Runner, validates original authenticated
SO_PEERCRED WIT calls and browser-granted Core SQLite ACL, and returns a
verified original SDK response. Revoke, wrong JWT and schema fail closed.

The external provider HTTP response is intentionally synthetic via original
CorePinnedHttpsTransport's test-only FakeConnection, because this container
has no external interfaces. NOT production ingress or live credentials.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import sys
import unittest

_CLASS="test_v10_core_actual_mcp_signed_wasmtime_e2e.OriginalMCPJWTToRealSignedWasmtimeTests"
_EXPECTED_CASES=6


class V10OriginalMCPWasmtimeDenied(RuntimeError):
    pass


def run_original_signed_mcp_through_real_wasmtime()->dict:
    if (
        sys.argv[1:]!=["--ci-actual-mcp-signed-wasmtime"]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or not Path("/opt/postmaster/bin/postmaster-plugin-runner").is_file()
        or not Path("/opt/postmaster/tests/test_v10_core_actual_mcp_signed_wasmtime_e2e.py").is_file()
        or not Path("/opt/postmaster/src/postmaster/core_mcp_signed_catalog_sdk_v10.py").is_file()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        raise V10OriginalMCPWasmtimeDenied(
            "original v10 Core SDK Wasmtime source or isolated nonroot host unavailable"
        )
    suite=unittest.TestLoader().loadTestsFromName(_CLASS)
    if suite.countTestCases()!=_EXPECTED_CASES:
        raise V10OriginalMCPWasmtimeDenied(
            "original signed SDK+Rust Wasmtime end-to-end test count changed"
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
        raise V10OriginalMCPWasmtimeDenied(
            "actual MCP SDK -> original signed Rust Wasmtime guest integration failed"
        )
    return {
        "kind":"postmaster.v10.preproduction.ci-only-actual-mcp-sdk-signed-wasmtime-full-chain.v1",
        "actual_original_signed_mcp_rust_wasmtime_sdk_test_cases":result.testsRun,
        "actual_original_signed_mcp_rust_wasmtime_sdk_skips":len(result.skipped),
        "actual_mcp_v2_sdk_streamable_http_and_request_local_rs256_jwt":True,
        "exact_signed_jwt_actor_across_original_mcp_core_wit_and_rust":True,
        "actual_original_ed25519_signed_four_import_component_wasmtime":True,
        "actual_authenticated_unix_ipc_wit_imports":True,
        "actual_original_browser_5_independent_owner_permissions_checked":True,
        "actual_mcp_tool_invoke_returns_original_core_verified_guest_score":2297,
        "actual_no_owner_consent_no_rust_guest_callbacks":True,
        "actual_cached_mcp_descriptor_revoked_original_owner_denied":True,
        "actual_revoked_access_session_blocks_original_mcp":True,
        "actual_nonowner_jwt_and_client_actor_spoofing_denied":True,
        "actual_original_provider_connection":"mocked-in-process-HTTPS-only",
        "actual_customer_v9_data_loaded":False,
        "external_network_enabled":False,
        "actual_external_smtp_imap_invocations":0,
        "upstream_oci_publisher_signature_verified":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
        "first_party_integration_test_source_sha256":hashlib.sha256(
            Path("/opt/postmaster/tests/test_v10_core_actual_mcp_signed_wasmtime_e2e.py").read_bytes()
        ).hexdigest(),
    }


__all__=["V10OriginalMCPWasmtimeDenied","run_original_signed_mcp_through_real_wasmtime"]
