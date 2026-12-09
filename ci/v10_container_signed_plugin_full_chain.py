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
import hmac
import importlib
import io
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import stat
import sys
import time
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


def _require_original_ci_runtime(*,child_index:int | None=None)->str:
    if (
        (sys.argv[1:]!=["--ci-signed-plugin-full-chain"]
         if child_index is None
         else sys.argv[1:]!=["--ci-plugin-case",str(child_index)])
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


def _class_by_source(index:int):
    """Fixed first-party class only; do not honor caller test selectors."""
    if type(index) is not int or not 0<=index<len(_ORIGINAL_SIGNED_CASES):
        _deny("source-locked signed plugin class index unavailable")
    module_name,class_name,expected_count=_ORIGINAL_SIGNED_CASES[index]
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
    loader=unittest.TestLoader()
    cases=loader.loadTestsFromTestCase(cls)
    if cases.countTestCases()!=expected_count:
        _deny("original signed wasm feature regression test count changed")
    if getattr(cls,"__unittest_skip__",False):
        _deny("original source plugin class disabled through unittest skip")
    return cases


def _run_one_original_plugin_case(index:int)->dict:
    # Each original TestCase CLASS must start with an independent Python
    # interpreter. Shared global unittest mocks otherwise survive from a
    # previous source class and can make actual TLS redirect tests falsely
    # succeed under a stale FakeConnection instead of real ssl/HTTP.
    digest=_require_original_ci_runtime(child_index=index)
    parent_pid=os.environ.get("POSTMASTER_V10_PLUGIN_PARENT_PID","")
    expected_digest=os.environ.get("POSTMASTER_V10_PLUGIN_EXPECTED_RUNNER_SHA256","")
    if (
        not parent_pid.isascii() or not parent_pid.isdecimal()
        or int(parent_pid)<=1 or os.getppid()!=int(parent_pid)
        or not expected_digest or len(expected_digest)!=64
        or not hmac.compare_digest(digest,expected_digest)
    ):
        _deny("original signed plugin child has no pinned parent or Rust ELF identity")
    cases=_class_by_source(index)
    _,_,expected_count=_ORIGINAL_SIGNED_CASES[index]
    # Contain potentially sensitive assertions/errors inside the subprocess.
    # Parent sees only an allowlisted numeric result, not a JWT/key dump.
    sink=io.StringIO()
    result=unittest.TextTestRunner(
        stream=sink,verbosity=0,failfast=True,
    ).run(cases)
    if (
        not result.wasSuccessful()
        or result.testsRun!=expected_count
        or result.skipped
        or result.expectedFailures
        or result.unexpectedSuccesses
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("original signed Wasmtime test class refused or incomplete")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-signed-plugin-class.v1",
        "original_class_index":index,
        "actual_cases_run":result.testsRun,
        "actual_cases_skipped":len(result.skipped),
        "actual_cases_failed":len(result.failures)+len(result.errors),
        "original_rust_runner_sha256":digest,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def _run_isolated_class(index:int,digest:str)->int:
    module_name,class_name,count=_ORIGINAL_SIGNED_CASES[index]
    env={
        "PATH":"/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
        "PYTHONPATH":"/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci",
        "POSTMASTER_V10_DEV_ONLY":"1",
        "POSTMASTER_V10_RUNNER_BIN":str(_ORIGINAL_RUNNER),
        "POSTMASTER_V10_PLUGIN_PARENT_PID":str(os.getpid()),
        "POSTMASTER_V10_PLUGIN_EXPECTED_RUNNER_SHA256":digest,
        "PYTHONDONTWRITEBYTECODE":"1",
        "PYTHONUNBUFFERED":"1",
        "HOME":"/tmp",
        "LANG":"C.UTF-8",
    }
    child=subprocess.Popen(
        [sys.executable,str(Path(__file__).resolve()),
         "--ci-plugin-case",str(index)],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        env=env,cwd="/opt/postmaster",
        start_new_session=True,close_fds=True,
    )
    try:
        try:
            stdout,stderr=child.communicate(timeout=90)
        except subprocess.TimeoutExpired as exc:
            raise V10OriginalPluginFullChainDenied(
                "original signed plugin class deadline exceeded: "
                +module_name+"."+class_name
            ) from exc
        if child.returncode!=0:
            # Never include raw unittest stderr/tracebacks containing
            # original passwords, JWTs, host keys, paths or WIT data.
            _deny("original signed plugin class failed: "
                  +module_name+"."+class_name)
        if len(stdout)>4096 or stdout.count(b"\n")!=1:
            _deny("original signed plugin child returned invalid bounded evidence")
        try:
            receipt=json.loads(stdout)
        except (UnicodeError,ValueError) as exc:
            raise V10OriginalPluginFullChainDenied(
                "original plugin child evidence is not JSON"
            ) from exc
        if (
            type(receipt) is not dict
            or receipt.get("kind")!="postmaster.v10.preproduction.ci-only-signed-plugin-class.v1"
            or receipt.get("original_class_index")!=index
            or receipt.get("actual_cases_run")!=count
            or receipt.get("actual_cases_skipped")!=0
            or receipt.get("actual_cases_failed")!=0
            or receipt.get("production_ready") is not False
            or receipt.get("live_cutover_authorized") is not False
            or not hmac.compare_digest(
                receipt.get("original_rust_runner_sha256",""),digest,
            )
        ):
            _deny("original signed guest receipt altered, skipped or not complete")
        print("Original signed source acceptance class "
              +str(index+1)+"/"+str(len(_ORIGINAL_SIGNED_CASES))
              +" passed: "+str(count)+" cases",file=sys.stderr,flush=True)
        return count
    finally:
        # Process groups can outlive their leader. Never rely on poll()==None
        # to decide whether to reap any spawned Rust guest process.
        try:
            os.killpg(child.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
        time.sleep(0.03)
        try:
            os.killpg(child.pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=3)


def run_original_signed_plugin_full_chain()->dict:
    digest=_require_original_ci_runtime()
    if sum(count for _,_,count in _ORIGINAL_SIGNED_CASES)!=_EXACT_CASES:
        _deny("the complete original reviewed plugin suite changed")
    if len({(m,c) for m,c,_ in _ORIGINAL_SIGNED_CASES})!=len(_ORIGINAL_SIGNED_CASES):
        _deny("duplicate original signed Core/Runner case class")
    total=0
    for i in range(len(_ORIGINAL_SIGNED_CASES)):
        total+=_run_isolated_class(i,digest)
    if (
        total!=_EXACT_CASES
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("original signed Wasmtime/Core plugin full chain did not pass all tests")
    return {
        "kind":"postmaster.v10.preproduction.ci-only-signed-wasmtime-full-chain.v1",
        "original_case_count":_EXACT_CASES,
        "actual_cases_run":total,
        "actual_classes_verified":len(_ORIGINAL_SIGNED_CASES),
        "independent_python_processes_verified":len(_ORIGINAL_SIGNED_CASES),
        "actual_source_modules_verified":len({m for m,_,_ in _ORIGINAL_SIGNED_CASES}),
        "actual_cases_skipped":0,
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


if __name__=="__main__":
    try:
        if len(sys.argv)!=3 or sys.argv[1]!="--ci-plugin-case" or not sys.argv[2].isascii() or not sys.argv[2].isdecimal():
            _deny("explicit original CI-only signed plugin child index required")
        idx=int(sys.argv[2])
        if idx<0 or idx>=len(_ORIGINAL_SIGNED_CASES) or str(idx)!=sys.argv[2]:
            _deny("unknown or noncanonical signed plugin test index")
        result=_run_one_original_plugin_case(idx)
        print(json.dumps(result,sort_keys=True,ensure_ascii=True,separators=(",",":")),flush=True)
    except Exception as exc:
        # Never print fixture passwords, JWTs, provider secrets or raw stack.
        print("v10 original signed plugin class denied: "+type(exc).__name__,file=sys.stderr,flush=True)
        sys.exit(71)

