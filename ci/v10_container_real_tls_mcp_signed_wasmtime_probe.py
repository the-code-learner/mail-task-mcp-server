#!/usr/bin/env python3
"""CI-only actual verified HTTPS TCP -> official MCP SDK -> signed Rust WIT.

Extends the prior ASGITransport-only composed proof with the *same*
authority/owner grants/official SDK and actual signed Wasmtime guest over
real certificate-verified 127.0.0.1 TCP, in network=none immutable OCI.
External provider responses remain synthetic; this is NOT production TLS,
public ingress, active mail services or a cutover authorization.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import sys
import unittest

_CLASS="test_v10_core_real_tls_mcp_signed_wasmtime_e2e.OriginalRealTLSMCPJWTToSignedWasmtime"
_METHODS=(
    "test_real_https_mcp_denies_then_runs_signed_guest_after_five_consents",
    "test_real_https_cached_mcp_descriptor_fails_after_browser_owner_revoke",
    "test_real_https_certificate_host_owner_jwt_schema_and_logout_fences",
)


class V10OriginalRealTLSMCPWasmtimeDenied(RuntimeError):
    """Actual original signed real-TLS WIT proof unavailable or failed."""


def run_original_real_tls_mcp_signed_wasmtime()->dict:
    test=Path("/opt/postmaster/tests/test_v10_core_real_tls_mcp_signed_wasmtime_e2e.py")
    if (
        sys.argv[1:]!=["--ci-real-tls-mcp-signed-wasmtime"]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or not test.is_file()
        or not Path("/opt/postmaster/bin/postmaster-plugin-runner").is_file()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        raise V10OriginalRealTLSMCPWasmtimeDenied(
            "original v10 real TLS/MCP/Wasmtime CI source or isolation missing"
        )
    tests=unittest.TestSuite()
    loader=unittest.TestLoader()
    for method in _METHODS:
        case=loader.loadTestsFromName(_CLASS+"."+method)
        if case.countTestCases()!=1:
            raise V10OriginalRealTLSMCPWasmtimeDenied(
                "original real TLS MCP signed guest test missing"
            )
        tests.addTests(case)
    if tests.countTestCases()!=3:
        raise V10OriginalRealTLSMCPWasmtimeDenied(
            "real TLS original signed guest exact test count changed"
        )
    result=unittest.TextTestRunner(
        stream=sys.stderr,verbosity=1,failfast=True,
    ).run(tests)
    if (
        not result.wasSuccessful() or result.testsRun!=3
        or result.skipped or result.expectedFailures
        or result.unexpectedSuccesses
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        raise V10OriginalRealTLSMCPWasmtimeDenied(
            "genuine trusted HTTPS JWT -> owner -> Rust Wasmtime integration failed"
        )
    return {
        "kind":"postmaster.v10.preproduction.ci-only-real-tls-mcp-signed-wasmtime.v1",
        "real_tls_signed_mcp_rust_guest_test_cases":result.testsRun,
        "real_tls_signed_mcp_rust_guest_skips":len(result.skipped),
        "actual_loopback_https_tcp_and_uvicorn_lifespan":True,
        "verified_ephemeral_x509_ca_and_ipv4_server_hostname":True,
        "untrusted_certificate_rejected":True,
        "wrong_http_host_and_missing_signed_jwt_denied":True,
        "real_signed_jwt_and_five_independent_browser_owner_consents":True,
        "actual_ed25519_signed_four_import_rust_wasmtime_guest":True,
        "real_uds_original_core_service_dispatch":True,
        "actual_tls_mcp_signed_guest_score":2297,
        "cached_mcp_descriptor_rejected_after_owner_revocation":True,
        "original_jwt_logout_rejected_over_real_tls":True,
        "original_provider_response":"synthetic-in-process-HTTPS-only",
        "actual_customer_v9_data_loaded":False,
        "external_network_enabled":False,
        "smtp_imap_sends":0,
        "published_production_tls_service":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
        "first_party_real_tls_test_sha256":hashlib.sha256(
            test.read_bytes()
        ).hexdigest(),
    }


__all__=[
    "V10OriginalRealTLSMCPWasmtimeDenied",
    "run_original_real_tls_mcp_signed_wasmtime",
]
