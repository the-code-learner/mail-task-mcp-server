#!/usr/bin/env python3
"""Actual original signed-WASM/Core WIT/owner-grants acceptance in pinned v10 OCI.

Run ONLY via the first-party --ci-signed-plugin-full-chain opt-in mode in
nonroot, read-only, NO-NETWORK Docker. The suite calls the unmodified original
Git implementation and tests. The Rust/Wasmtime runner is the actual
source-locked ELF compiled earlier in the very same CI workflow.

Exactly 125 tests across 17 original first-party source classes/modules:
- Signed Ed25519 publisher verification, revocation, actual Rust guest load
- Whole WIT service bridge with signed owner/actor/tenant resource grants
- Different owner browser approvals; authorization recheck & revocation
- Durable cross-process HMAC-SQLite grant retirement
- Signed real Rust WIT callbacks (2, 3 and 4 imports) and Core Broker
- Real TLS loopback to ephemeral test CA (NO external network/API)
- Access JWT, MCP catalog and resource revision/permission revocation
- Kernel-level original signed Runner seccomp probes (never parent process)

No plugin is loaded as part of production Postmaster, no network external,
no user v9 source, Portainer, SMTP/IMAP or machine configuration.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
from pathlib import Path
import socket
import stat
import sys
import unittest

# Reviewed local classes and exact case counts from original committed repo;
# unlike discover(), imports of third-party classes can't add unseen tests.
# Every class must really be owned by its declared first-party source module.
_ORIGINAL_SIGNED_CASES = (
    ("test_v10_signed_external_wasm_installer","SignedPackageVerificationTests",15),
    ("test_v10_signed_external_wasm_installer","RealSignedWasmInstallerTests",10),
    ("test_v10_signed_owner_wasmtime_e2e","RealSignedOwnerWitEndToEndTests",4),
    ("test_v10_signed_wit_durable_e2e","DurableSignedWitEndToEndTests",4),
    ("test_v10_signed_access_owner_wasmtime_full_chain","SignedJwtOwnerRealWasmtimeFullChainTests",11),
    ("test_v10_signed_wit_real_tls","RealSignedWitLoopbackTlsTests",5),
    ("test_v10_signed_mixed_provider_wit","RealSignedMixedProviderRunnerTest",2),
    ("test_v10_signed_bounded_wit","RealSignedThreeSlotWitTests",2),
    ("test_v10_guest_wit_core_import","RealBrokeredGuestImportWitTests",6),
    ("test_v10_core_reviewed_wit_dispatch","RealSignedFourSlotWitTests",2),
    ("test_v10_signed_wit_owner_consent_web","ResourceOwnerWsgiConsentTests",9),
    ("test_v10_signed_wit_owner_assignment","CoreSignedWitOwnerAssignmentTests",11),
    ("test_v10_signed_wit_owner_grant_flow","SignedResourceOwnerGrantTests",12),
    ("test_v10_signed_wit_permission_review","SignedWitPermissionReviewTests",10),
    ("test_v10_signed_wit_admin_flow","CoreSignedWitAdminReviewTests",10),
    ("test_v10_signed_wit_admin_console","CoreSignedWitAdminConsoleTests",9),
    ("test_v10_signed_worker_seccomp","RealSignedRunnerSeccompTests",3),
)
_EXACT_CASES=125
_ALLOWED_IMPORTS=("postmaster","test_v10_")
_ORIGINAL_RUNNER=Path("/opt/postmaster/bin/postmaster-plugin-runner")


class V10OriginalPluginFullChainDenied(RuntimeError):
    """Fail closed: not a valid or complete original Core/Runner plugin suite."""


def _deny(message:str):
    raise V10OriginalPluginFullChainDenied(message)


def _require_original_ci_runtime()->str:
    if (
        sys.argv[1:]!=["--ci-signed-plugin-full-chain"]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_RUNNER_BIN")!=str(_ORIGINAL_RUNNER)
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or not _ORIGINAL_RUNNER.is_file() or _ORIGINAL_RUNNER.is_symlink()
        or (_ORIGINAL_RUNNER.stat().st_mode & 0o022)!=0
        or not (Path("/opt/postmaster/src/postmaster")
                /"plugin_signed_wasm_installer_v10.py").is_file()
        or not (Path("/opt/postmaster/tests")
                /"test_v10_signed_access_owner_wasmtime_full_chain.py").is_file()
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("source-locked nonroot offline original signed plugin Core/Runner required")
    if any(os.getenv(v) for v in (
        "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
        "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
        "POSTMASTER_V10_TEST_DELEGATED_CGROUP",
    )):
        _deny("live credentials, network or delegated operator cgroup forbidden")
    if os.access("/opt/postmaster/src",os.W_OK):
        _deny("original source would be writable inside signed plugin test")
    digest=hashlib.sha256(_ORIGINAL_RUNNER.read_bytes()).hexdigest()
    if len(digest)!=64:
        _deny("original Rust Runner digest unavailable")
    return digest


def run_original_signed_plugin_full_chain()->dict:
    digest=_require_original_ci_runtime()
    if sum(count for _,_,count in _ORIGINAL_SIGNED_CASES)!=_EXACT_CASES:
        _deny("the complete original reviewed plugin suite changed")
    if len({(m,c) for m,c,_ in _ORIGINAL_SIGNED_CASES})!=len(_ORIGINAL_SIGNED_CASES):
        _deny("duplicate original signed Core/Runner case class")
    loader=unittest.TestLoader()
    suite=unittest.TestSuite()
    selected_cases=[]
    for module_name,class_name,expected_count in _ORIGINAL_SIGNED_CASES:
        module=importlib.import_module(module_name)
        cls=getattr(module,class_name,None)
        if (
            not isinstance(cls,type)
            or not issubclass(cls,unittest.TestCase)
            or cls.__module__!=module_name
            or not module.__file__
            or Path(module.__file__).resolve().parent
               !=Path("/opt/postmaster/tests")
        ):
            _deny("unsigned, imported or foreign original test class")
        cases=loader.loadTestsFromTestCase(cls)
        if cases.countTestCases()!=expected_count:
            _deny("original signed wasm feature regression test count changed")
        # No class may be bypassed with a static skip marker. Runtime skips
        # are also independently forbidden below after actual execution.
        if getattr(cls,"__unittest_skip__",False):
            _deny("original source plugin class disabled through unittest skip")
        selected_cases.append((module_name,class_name,expected_count))
        suite.addTests(cases)
    if suite.countTestCases()!=_EXACT_CASES:
        _deny("missing actual original signed Rust/Core WIT test coverage")
    result=unittest.TextTestRunner(
        stream=sys.stderr,verbosity=1,failfast=True,
    ).run(suite)
    if (
        not result.wasSuccessful()
        or result.testsRun!=_EXACT_CASES
        or result.skipped
        or result.expectedFailures
        or result.unexpectedSuccesses
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("original signed Wasmtime/Core plugin full chain did not pass all tests")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-signed-wasmtime-full-chain.v1",
        "original_case_count":_EXACT_CASES,
        "actual_cases_run":result.testsRun,
        "actual_classes_verified":len(selected_cases),
        "actual_source_modules_verified":len({m for m,_,_ in selected_cases}),
        "actual_cases_skipped":len(result.skipped),
        "real_original_rust_runner_sha256":digest,
        "real_original_ed25519_signed_wasmtime_wit":True,
        "real_four_slot_guest_core_wit_imports":True,
        "real_source_signed_external_package_installer":True,
        "real_owner_browser_grants_and_actor_tenant_scope":True,
        "real_durable_cross_process_grant_revocation":True,
        "real_mcp_catalog_rechecks_revoked_owner":True,
        "real_signed_jwt_admin_owner_access":True,
        "real_pinned_https_synthetic_loopback_tls":True,
        "real_signed_runner_kernel_seccomp_tests":True,
        "external_network_enabled":False,
        "actual_smtp_imap_invocations":0,
        "real_production_plugin_installations":0,
        "full_v10_daemon_operational":False,
        "real_user_data_loaded":False,
        "upstream_oci_publisher_signature_verified":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10OriginalPluginFullChainDenied",
    "_ORIGINAL_SIGNED_CASES",
    "_EXACT_CASES",
    "run_original_signed_plugin_full_chain",
]
