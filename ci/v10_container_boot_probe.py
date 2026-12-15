#!/usr/bin/env python3
"""Nonroot, network-disabled **synthetic** first execution of original v10 Core.

Never a real runtime/daemon. The candidate image's single entrypoint refuses
all start modes except explicit offline CI, verifies the exact locked Python
environment, starts the original v10 FileStore/Access/MCP ASGI lifespan
in-process, and invokes the actually compiled Rust/Wasmtime Runner through
the authenticated local Unix IPC fixture. No HTTP listener, SMTP/IMAP, host
accounts, real user-v9 migrations, Portainer or production readiness.
The separately opt-in synthetic migration mode exercises original store
fixtures in a disposable private container, never any user installation.
"""
from __future__ import annotations

import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import unittest

_SOURCE=Path("/opt/postmaster/ci/SOURCE_COMMIT")
_LOCK=Path("/opt/postmaster/ci/requirements.lock")
_RUNNER=Path("/opt/postmaster/bin/postmaster-plugin-runner")
_LAUNCHER=Path("/opt/postmaster/bin/postmaster-v10-linux-fence")
_TESTS=(
    "test_v10_core_live_readiness.RealCoreReadOnlyAdmissionTests."
    "test_startup_is_real_three_service_receipt_not_promotion",
    "test_v10_core_live_readiness.RealCoreReadOnlyAdmissionTests."
    "test_real_mcp_sdk_initialize_list_and_readonly_actual_file_tool",
    "test_v10_core_live_readiness.RealCoreReadOnlyAdmissionTests."
    "test_mcp_import_delete_prompts_and_unknown_ops_are_refused_pre_sdk",
    "test_v10_runner_real_ipc.RustRunnerRealIPC."
    "test_real_broker_catalog_and_rust_wasmtime_instantiate",
    "test_v10_runner_real_ipc.RustRunnerRealIPC."
    "test_no_grant_never_contacts_runner",
    "test_v10_runner_real_ipc.RustRunnerRealIPC."
    "test_cross_tenant_and_actor_denied_before_runner",
)


def _require(cond:bool,message:str):
    if not cond:
        raise RuntimeError("CI-only v10 runtime refused: "+message)


def _preflight():
    _require(sys.argv[1:] in (["--ci-synthetic-smoke"],["--ci-synthetic-migration"],["--ci-supervised-services"],["--ci-supervised-kernel"],["--ci-signed-plugin-full-chain"],["--ci-persistent-v9-seed"],["--ci-persistent-v10-stage"],["--ci-persistent-v9-reopen"],["--ci-persistent-stage-tamper"],["--ci-persistent-fresh"],["--ci-real-loopback-https"],["--ci-signed-catalog-mcp-sdk"],["--ci-actual-mcp-signed-wasmtime"],["--ci-real-tls-mcp-signed-wasmtime"],["--ci-watchdog-real-https"],["--ci-original-smtp-replay"],["--ci-durable-smtp-tests"],["--ci-smtp-journal-seed"],["--ci-smtp-journal-kill"],["--ci-smtp-journal-reopen"],["--ci-smtp-journal-review"],["--ci-smtp-journal-final"],["--ci-original-scheduled-smtp-worker"],["--ci-authenticated-original-smtp-owner"],["--ci-original-owner-mail-browser"],["--ci-original-owner-mail-preview"],["--ci-original-rollback-kernel-no-mail"],["--ci-original-mail-broker-real-ipc"],["--ci-signed-v10-distribution-feed"],["--ci-signed-oci-archive-pair"],["--ci-migration-os-kill-fence"],["--ci-signed-oci-monotonic-floor"],["--ci-original-core-https-host"],["--ci-original-parent-runner-host"],["--ci-original-core-runner-supervisor"],["--ci-original-core-parent-sigkill"],["--ci-original-offline-transaction"],["--ci-original-transactional-private-config"],["--ci-original-scheduled-mail-no-send-adapter"],["--ci-original-mail-core-wal-adoption"],["--ci-original-complete-offline-install"],["--ci-original-migrated-mail-owner-runtime"]),"unsupported start arguments")
    _require(os.getenv("POSTMASTER_V10_DEV_ONLY")=="1","missing explicit test-only authorization")
    _require(os.name=="posix" and os.geteuid()!=0,"nonroot Linux required")
    _require(sys.version_info[:2]==(3,12),"pinned CPython 3.12 required")
    _require(Path("/etc/os-release").read_text().find("trixie")>=0,"reviewed Debian trixie rootfs missing")
    _require(not Path("/var/run/docker.sock").exists(),"Docker socket must never enter candidate")
    _require(not Path("/data").exists(),"v9/mail data volumes must never enter candidate")
    _require(all(not os.environ.get(key) for key in (
        "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
        "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    )),"mail, Access or deployment secrets are forbidden")
    _require({name for _,name in socket.if_nameindex()}=={"lo"},
             "network-disabled container must expose loopback only")
    for p in (_SOURCE,_LOCK,_RUNNER,_LAUNCHER):
        _require(p.is_file() and not p.is_symlink(),"missing original CI artifact")
    source=_SOURCE.read_text(encoding="ascii").strip()
    _require(re.fullmatch(r"[a-f0-9]{40}",source) is not None,"original Git source SHA absent")
    _require(os.access("/opt/postmaster/src",os.W_OK) is False,
             "mounted source root must be read only")
    _require(metadata.version("mcp")=="2.3.0","original 66-wheel MCP version drift")
    _require(metadata.version("cryptography")=="50.0.2","original Ed25519 dependency drift")
    _require(metadata.version("numpy")=="2.5.5","original native Python wheel drift")
    return source


def _real_wasmtime_selftest():
    proc=subprocess.run(
        [str(_RUNNER),"--self-test"],
        env={"POSTMASTER_V10_DEV_ONLY":"1","HOME":"/tmp","PATH":"/usr/bin:/bin"},
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=75,
        check=False,
    )
    _require(proc.returncode==0,"actual Rust/Wasmtime Component Model self-test failed")
    _require(b"typed WIT self-test succeeded" in proc.stdout,
             "original Wasmtime fixture was not actually invoked")


def _synthetic_core_lifespan_and_runner():
    loader=unittest.TestLoader()
    tests=unittest.TestSuite()
    for name in _TESTS:
        case=loader.loadTestsFromName(name)
        _require(case.countTestCases()==1,"missing original v10 genuine test")
        tests.addTests(case)
    result=unittest.TextTestRunner(verbosity=2).run(tests)
    _require(result.wasSuccessful() and result.testsRun==len(_TESTS),
             "original v10 Core lifespan and Rust IPC integration failed")
    _require("postmaster.runtime" not in sys.modules and
             "postmaster.server" not in sys.modules,
             "legacy v9 runtime must never be imported in isolated Core tests")


def main():
    source=_preflight()
    _real_wasmtime_selftest()
    if sys.argv[1:] == ["--ci-original-migrated-mail-owner-runtime"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual source-bound migrated signed Core runtime must be nonroot")
        _require(os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")=="1",
                 "explicit nondeployable original migrated owner runtime permission required")
        suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_migrated_mail_owner_runtime."
            "RealOriginalMigratedCoreOwnerMailRuntimeTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=False,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=38:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original migrated owner runtime test denial: "+
                  ",".join(failed[:12]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_migrated_mail_owner_runtime.py|scripts/v10_original_migrated_mail_owner_runtime.py|scripts/v10_original_migrated_mail_review_only_reopen.py|scripts/v10_original_smtp_cross_wal_startup_review.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original migrated owner runtime test location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==38
                 and not run.skipped and not run.expectedFailures,
                 "38 original signed source owner real localhost TLS, review-only native cross-WAL SIGKILL and no-replay cases unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-migrated-owner-scheduler.v1",
            "original_git_commit":source,
            "real_original_migrated_owner_runtime_cases":run.testsRun,
            "skips":len(run.skipped),
            "real_full_v9_nine_service_mail_and_code_migrated":True,
            "original_scheduler_private_sqlite_copy_verified":True,
            "original_signed_owner_query_only_cross_wal_recovery_cases":7,
            "original_before_scheduler_claim_SIGKILL_no_automatic_restart":True,
            "native_crash_recovery_does_not_instantiate_scheduler":True,
            "original_rs256_jwt_owner_asgi_post_verified":True,
            "original_owner_approval_and_revoke_same_wal":True,
            "original_scheduled_mail_sends_once_after_exact_signed_consent":True,
            "real_durable_pretransport_wal_before_fake_smtp":True,
            "original_new_recipient_suppressions_block_fake_transport":True,
            "no_owner_permission_never_sends":True,
            "real_original_backup_and_rollback_unchanged":True,
            "automatic_background_worker_started":False,
            "external_smtp_imap_network_started":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-complete-offline-install"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original complete first install/upgrade needs nonroot")
        _require(os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")=="1",
                 "explicit nondeployable original full transaction permission required")
        suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_complete_offline_install."
            "RealOriginalCompleteOfflineInstallWorkflowTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=False,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=15:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in run.failures+run.errors})
            print("original complete offline install test denial: "+
                  ",".join(bad[:15]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    # Only the constant marker and numeric changed slot
                    # indices are exposed; never an original hash/path/mail.
                    slot=__import__("re").search(
                        r"original v9 source mutated: only evidence SLOT numbers (\[[0-9, ]*\])",
                        line,
                    )
                    if slot:
                        print("original source mutation slots "+slot.group(1),
                              file=sys.stderr,flush=True)
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_complete_offline_install.py|scripts/v10_original_complete_offline_install_workflow.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original complete install failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==15
                 and not run.skipped and not run.expectedFailures,
                 "15 original complete offline install/fresh/data/config/mail Core WAL cases unproven")
        # Separate real original 9-service+SMTP FULL-WAL / signed release
        # and Docker volume-map binding checks. Keep the original exact 15
        # tests unchanged; these are TWO new independent E2E cases.
        signed_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_signed_install_bridge."
            "ActualOriginalOfflineInstallSignedSourceBridgeTests"
        )
        signed_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(signed_suite)
        if not signed_run.wasSuccessful() or signed_run.testsRun!=2:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in signed_run.failures+signed_run.errors})
            print("original signed full-stage binding denial: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
        _require(signed_run.wasSuccessful() and signed_run.testsRun==2
                 and not signed_run.skipped and not signed_run.expectedFailures,
                 "two exact signed OCI/source/Compose/volume/complete DATA+CODE stage cases unproven")
        # Cross the previously disconnected real original offline nine-service
        # SMTP-held DATA+CODE staging and the genuinely sustained original
        # Core HTTPS/JWT/MCP + exact Core-parent Rust Wasmtime processes.
        # This is a monitored *preproduction* startup gate: the active Core
        # database fixture is deliberately not represented as the staged DB.
        live_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_signed_stage_live_service."
            "RealOriginalSignedOfflineStageLongLivedServiceTests"
        )
        live_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(live_suite)
        if not live_run.wasSuccessful() or live_run.testsRun!=64:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in live_run.failures+live_run.errors})
            print("original signed stage Core live guard test denied: "+
                  ",".join(bad[:7]),file=sys.stderr,flush=True)
            for _,trace in live_run.failures+live_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_signed_stage_live_service.py|scripts/v10_original_signed_stage_runtime_guard.py|scripts/v10_original_core_no_live_fork_gate.py|src/postmaster/core_v10_service_lifetime.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("signed stage live guard failure source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(live_run.wasSuccessful() and live_run.testsRun==64
                 and not live_run.skipped and not live_run.expectedFailures,
                 "sixty-four original staged eight-service strict Core HTTPS/Rust same-source and no-fork cases unproven")
        # PHYSICALLY copy all original signed source SQLite databases
        # into an independent private 0700 working tree. This tests that
        # future v10 writes can be separated from v9 bytes, but does NOT
        # grant writable daemon or provider capability. Ten real original
        # nine-service OCI cases, HMAC, source drift, WAL, crash and flock.
        derivative_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_eight_db_private_derivative."
            "RealOriginalEightSQLitePrivateDerivativeTests"
        )
        derivative_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(derivative_suite)
        if not derivative_run.wasSuccessful() or derivative_run.testsRun!=10:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in derivative_run.failures+derivative_run.errors})
            print("original eight private derivative denied: "+
                  ",".join(bad[:10]),file=sys.stderr,flush=True)
            for _,trace in derivative_run.failures+derivative_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_eight_db_private_derivative.py|scripts/v10_original_eight_db_private_derivative.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original private derivative failure line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(derivative_run.wasSuccessful() and derivative_run.testsRun==10
                 and not derivative_run.skipped and not derivative_run.expectedFailures,
                 "ten full-source signed original nine-service private SQLite working copy HMAC/lock cases unproven")
        # Real first-party StoredFile metadata and content-addressed
        # source blobs are retained independently of the HMAC-sealed EIGHT
        # database working copy, with no external MCP/HTTP/file writers.
        blob_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_file_blobs_private_derivative."
            "RealOriginalStoredFilePrivateDerivativeTests"
        )
        blob_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(blob_suite)
        if not blob_run.wasSuccessful() or blob_run.testsRun!=7:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in blob_run.failures+blob_run.errors})
            print("original first-party StoredFile blob derivative denied: "+
                  ",".join(bad[:7]),file=sys.stderr,flush=True)
            for _,trace in blob_run.failures+blob_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_file_blobs_private_derivative.py|scripts/v10_original_file_blobs_private_derivative.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original blob derivative failure source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(blob_run.wasSuccessful() and blob_run.testsRun==7
                 and not blob_run.skipped and not blob_run.expectedFailures,
                 "seven original first-party StoredFile content-addressed private blob-copy/source-preservation cases unproven")
        # Original V3 source credentials + project/opaque data outside
        # the eight first-party SQLite and StoredFile content-addressed
        # copies MUST also persist, encrypted and inert. Nine real signed
        # source-backed nonroot OCI cases prove no key/tool exposure.
        opaque_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_opaque_data_sealed_vault."
            "RealOriginalOpaqueDataSealedVaultTests"
        )
        opaque_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(opaque_suite)
        if not opaque_run.wasSuccessful() or opaque_run.testsRun!=9:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in opaque_run.failures+opaque_run.errors})
            print("original secret/opaque-data sealed vault denied: "+
                  ",".join(bad[:9]),file=sys.stderr,flush=True)
            for _,trace in opaque_run.failures+opaque_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_opaque_data_sealed_vault.py|scripts/v10_original_opaque_data_sealed_vault.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original opaque vault failure source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(opaque_run.wasSuccessful() and opaque_run.testsRun==9
                 and not opaque_run.skipped and not opaque_run.expectedFailures,
                 "nine original signed private v9 key/unknown residual data AES256-GCM vault no-loss cases unproven")
        # Union of THREE separately HMAC/AEAD verified private working
        # copies MUST cover every single original V3 DATA path, type,
        # size, digest and mode, including orphan blobs, inert symlinks,
        # original unknown secret files and empty folder/xattr records.
        union_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_data_three_copy_exact_coverage."
            "RealOriginalDataThreeCopyExactCoverageTests"
        )
        union_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(union_suite)
        if not union_run.wasSuccessful() or union_run.testsRun!=4:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in union_run.failures+union_run.errors})
            print("original V3 three-copy DATA exact-coverage gate denied: "+
                  ",".join(bad[:4]),file=sys.stderr,flush=True)
            for _,trace in union_run.failures+union_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_data_three_copy_exact_coverage.py|scripts/v10_original_data_three_copy_exact_coverage.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original source coverage denial line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(union_run.wasSuccessful() and union_run.testsRun==4
                 and not union_run.skipped and not union_run.expectedFailures,
                 "four signed original V3 DATA strict full coverage / no-omission tests unproven")
        # FIRST ACTUAL source-migrated first-party FileStore writable v10
        # runtime over PRIVATE SQLite and StoredFile blobs. Signed JWT,
        # real MCP SDK, WebUI and authentic FileStore CRUD are mandatory.
        writable_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_first_working_file_runtime."
            "RealOriginalFirstWorkingFileRuntimeTests"
        )
        writable_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(writable_suite)
        if not writable_run.wasSuccessful() or writable_run.testsRun!=7:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in writable_run.failures+writable_run.errors})
            print("original first-party writable FileStore runtime refused: "+
                  ",".join(bad[:7]),file=sys.stderr,flush=True)
            for _,trace in writable_run.failures+writable_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original writable file runtime refusal source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(writable_run.wasSuccessful() and writable_run.testsRun==7
                 and not writable_run.skipped and not writable_run.expectedFailures,
                 "seven genuine first-party original source-migrated writable FileStore/Access/MCP SDK/WebUI cases unproven")
        # SECOND actual source-migrated FIRST-PARTY v10 writable Core
        # service: KnowledgeStore + KnowledgeScopeStore operate on the
        # verified PRIVATE cloned knowledge.db, using SAME OS kernel
        # lease as first-party FileStore. Real FTS5, revision, owner and
        # multi-project scope SQL, never original v9 DATA source writes.
        knowledge_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_first_working_knowledge_runtime."
            "RealOriginalFirstWorkingKnowledgeRuntimeTests"
        )
        knowledge_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(knowledge_suite)
        if not knowledge_run.wasSuccessful() or knowledge_run.testsRun!=5:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in knowledge_run.failures+knowledge_run.errors})
            print("original first-party writable Knowledge + Scope denied: "+
                  ",".join(bad[:5]),file=sys.stderr,flush=True)
            for _,trace in knowledge_run.failures+knowledge_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_first_working_knowledge_runtime.py|scripts/v10_original_first_working_knowledge_runtime.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original writable knowledge refusal source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(knowledge_run.wasSuccessful() and knowledge_run.testsRun==5
                 and not knowledge_run.skipped and not knowledge_run.expectedFailures,
                 "five true original first-party source-migrated writable KnowledgeStore/Scopes FTS5/revisions tests unproven")
        # THIRD actual original signed v9→v10 writable first-party
        # Core domain: Scheduler owner/project/reminder task registry.
        # Same private kernel owner as FileStore+Knowledge, no imported
        # SMTP approval, no job worker, no automatic mail or plugin.
        scheduler_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_first_working_scheduler_registry."
            "RealOriginalFirstWorkingSchedulerRegistryTests"
        )
        scheduler_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(scheduler_suite)
        if not scheduler_run.wasSuccessful() or scheduler_run.testsRun!=6:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in scheduler_run.failures+scheduler_run.errors})
            print("original first-party writable Scheduler registry denied: "+
                  ",".join(bad[:6]),file=sys.stderr,flush=True)
            for _,trace in scheduler_run.failures+scheduler_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_first_working_scheduler_registry.py|scripts/v10_original_first_working_scheduler_registry.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original writable scheduler refusal source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(scheduler_run.wasSuccessful() and scheduler_run.testsRun==6
                 and not scheduler_run.skipped and not scheduler_run.expectedFailures,
                 "six first-party original source-migrated writable Scheduler owner/projects/reminders cases unproven")
        # FIRST ONE-APP signed JWT/ASGI MCP SDK with 3 genuinely writable
        # original first-party migrated domains. 2 exact-scoped extra
        # MCP tools, actor and tenant pinned by signed host session;
        # old email jobs and provider egress remain permanently disabled.
        multi_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_three_domain_signed_core_runtime."
            "RealOriginalThreeDomainSignedCoreIntegrationTests"
        )
        multi_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(multi_suite)
        if not multi_run.wasSuccessful() or multi_run.testsRun!=8:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in multi_run.failures+multi_run.errors})
            print("one signed original 3-domain Core runtime denied: "+
                  ",".join(bad[:7]),file=sys.stderr,flush=True)
            for _,trace in multi_run.failures+multi_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("3-domain Core refusal source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(multi_run.wasSuccessful() and multi_run.testsRun==8
                 and not multi_run.skipped and not multi_run.expectedFailures,
                 "eight genuine signed source-migrated original 3-domain Core cases including approved historical owner adoption unproven")
        # FIRST real TLS/socket lifecycle over the SAME original private
        # three writable first-party Core domains, not a second fake app.
        # Require a genuine signed SDK owner session, all THREE grouped
        # tools over loopback Uvicorn, source physical tamper 503 and
        # actual socket revocation with no SMTP/IMAP/network or plugin.
        tls_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_three_domain_loopback_tls_host."
            "RealOriginalMigratedThreeDomainHTTPSTests"
        )
        tls_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(tls_suite)
        if not tls_run.wasSuccessful() or tls_run.testsRun!=2:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in tls_run.failures+tls_run.errors})
            print("original writable three-domain TLS host denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in tls_run.failures+tls_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("3-domain source TLS refusal source line "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(tls_run.wasSuccessful() and tls_run.testsRun==2
                 and not tls_run.skipped and not tls_run.expectedFailures,
                 "two ORIGINAL v9-data-backed real signed HTTPS three-domain Core and tamper shutdown cases unproven")
        # Actual source-backed first writable generation continuation:
        # one signed HTTPS Core performs real first-party writes, clean
        # drains, HMAC-seals all 8 SQL + every live StoredFile blob, and
        # a NEW Core/MCP SDK process-local application reopens the same
        # verified SQL/private generation under independent SHA256 pin.
        # Unknown crash writes remain preserved but NOT auto-restarted.
        recovery_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_mutable_generation_recovery."
            "RealOriginalMigratedCleanGenerationRecoveryTests"
        )
        recovery_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(recovery_suite)
        if not recovery_run.wasSuccessful() or recovery_run.testsRun!=3:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in recovery_run.failures+recovery_run.errors})
            print("original mutable generation restart denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in recovery_run.failures+recovery_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("3-domain source recovery refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(recovery_run.wasSuccessful() and recovery_run.testsRun==3
                 and not recovery_run.skipped and not recovery_run.expectedFailures,
                 "three ORIGINAL signed single/chained clean v10 generations, ancestor HMAC tamper and unsealed crash quarantine cases unproven")
        # FOURTH true migrated first-party original SQL-backed domain:
        # Cached mailboxes are READ-ONLY, NO IMAP credential/connection, NO
        # SMTP, only an independent host-HMAC principal/tenant→account map.
        mailbox_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_signed_mailbox_read_core."
            "RealOriginalSignedMailboxCoreTests"
        )
        mailbox_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(mailbox_suite)
        if not mailbox_run.wasSuccessful() or mailbox_run.testsRun!=2:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in mailbox_run.failures+mailbox_run.errors})
            print("original cached mailbox ACL Core denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in mailbox_run.failures+mailbox_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original mailbox source refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(mailbox_run.wasSuccessful() and mailbox_run.testsRun==2
                 and not mailbox_run.skipped and not mailbox_run.expectedFailures,
                 "two original source-migrated signed cached mailbox account ACL/whole-Core 503 cases unproven")
        head_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_host_generation_head_witness."
            "RealOriginalHostGenerationHeadWitnessTests"
        )
        head_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(head_suite)
        if not head_run.wasSuccessful() or head_run.testsRun!=2:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in head_run.failures+head_run.errors})
            print("original persistent host-head generation denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in head_run.failures+head_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("host-head persisted refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(head_run.wasSuccessful() and head_run.testsRun==2
                 and not head_run.skipped and not head_run.expectedFailures,
                 "two original second-domain host HMAC HEAD journal, multi-boot and torn-seal quarantine cases unproven")
        # Actual source-compiled Rust Wasmtime Runner + the SAME
        # source-migrated FIRST-PARTY signed writable Core ASGI app. The
        # existing independent eight-service read-only supervisor is not
        # sufficient: require the true private writable Core and DATA.
        runner_core_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_mutable_core_runner_supervisor."
            "RealOriginalMutableCoreRustRunnerTests"
        )
        runner_core_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(runner_core_suite)
        if not runner_core_run.wasSuccessful() or runner_core_run.testsRun!=3:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in runner_core_run.failures+runner_core_run.errors})
            print("original writable Core+Rust Runner denied: "+
                  ",".join(bad[:3]),file=sys.stderr,flush=True)
            for _,trace in runner_core_run.failures+runner_core_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original writable Runner source refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(runner_core_run.wasSuccessful() and runner_core_run.testsRun==3
                 and not runner_core_run.skipped and not runner_core_run.expectedFailures,
                 "three original signed writable Core + real Rust Runner two TLS/HEAD seals and SIGKILL no-seal cases unproven")
        # Source-authorized pure generic event handoff is now exercised
        # through the SAME real source-migrated signed JWT Core and
        # exact kernel child Rust/Wasmtime Runner; not a separate fake
        # eight-service UI or independently spawned fixture.
        event_wit_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_mutable_core_runner_event_bridge."
            "RealOriginalMigratedCoreRunnerWitEventTests"
        )
        event_wit_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(event_wit_suite)
        if not event_wit_run.wasSuccessful() or event_wit_run.testsRun!=3:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in event_wit_run.failures+event_wit_run.errors})
            print("original signed Core+Rust source WIT event denied: "+
                  ",".join(bad[:3]),file=sys.stderr,flush=True)
            for _,trace in event_wit_run.failures+event_wit_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original signed source event WIT refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(event_wit_run.wasSuccessful() and event_wit_run.testsRun==3
                 and not event_wit_run.skipped and not event_wit_run.expectedFailures,
                 "three original source Core + signed Access session+scope, real Rust event WIT HMAC and no-replay source/ACL cases unproven")
        lifetime_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_mutable_core_runner_long_lived_service."
            "RealOriginalMutableCoreRunnerLongLivedTests"
        )
        lifetime_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(lifetime_suite)
        if not lifetime_run.wasSuccessful() or lifetime_run.testsRun!=3:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in lifetime_run.failures+lifetime_run.errors})
            print("original active signed writable Core+Rust service denied: "+
                  ",".join(bad[:3]),file=sys.stderr,flush=True)
            for _,trace in lifetime_run.failures+lifetime_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original active service refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(lifetime_run.wasSuccessful() and lifetime_run.testsRun==3
                 and not lifetime_run.skipped and not lifetime_run.expectedFailures,
                 "three original long-lived signed writable Core+Rust service trusted generation/host HEAD stop, Runner SIGKILL and cancellation no-seal cases unproven")
        knowledge_event_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_knowledge_atomic_event_journal."
            "RealOriginalKnowledgeAtomicEventJournalTests"
        )
        knowledge_event_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(knowledge_event_suite)
        if not knowledge_event_run.wasSuccessful() or knowledge_event_run.testsRun!=3:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in knowledge_event_run.failures+knowledge_event_run.errors})
            print("original first-party Knowledge same-SQLite signed event denied: "+
                  ",".join(bad[:3]),file=sys.stderr,flush=True)
            for _,trace in knowledge_event_run.failures+knowledge_event_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original first-party Knowledge event refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(knowledge_event_run.wasSuccessful() and knowledge_event_run.testsRun==3
                 and not knowledge_event_run.skipped and not knowledge_event_run.expectedFailures,
                 "three real signed JWT original KnowledgeStore same-WAL HMAC event create/update/delete, authenticated bypass rollback, 503 tamper and new Core clean generation cases unproven")
        scheduler_event_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_scheduler_manual_job_atomic_events."
            "RealOriginalSchedulerManualJobAtomicEventTests"
        )
        scheduler_event_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(scheduler_event_suite)
        if not scheduler_event_run.wasSuccessful() or scheduler_event_run.testsRun!=3:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in scheduler_event_run.failures+scheduler_event_run.errors})
            print("original first-party Scheduler same-WAL signed job event denied: "+
                  ",".join(bad[:3]),file=sys.stderr,flush=True)
            for _,trace in scheduler_event_run.failures+scheduler_event_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original first-party Scheduler event refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(scheduler_event_run.wasSuccessful() and scheduler_event_run.testsRun==3
                 and not scheduler_event_run.skipped and not scheduler_event_run.expectedFailures,
                 "three source original signed manual-only SchedulerEngine create_job+job_history same WAL HMAC, unsigned rollback, tamper 503 and restart key proof cases unproven")
        catalog_source_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_signed_progressive_plugin_catalog."
            "RealOriginalSignedProgressivePluginCatalogTests"
        )
        catalog_source_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(catalog_source_suite)
        if not catalog_source_run.wasSuccessful() or catalog_source_run.testsRun!=2:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in catalog_source_run.failures+catalog_source_run.errors})
            print("original signed Core progress-only plugin tool discovery denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in catalog_source_run.failures+catalog_source_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original signed progressive catalog refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(catalog_source_run.wasSuccessful() and catalog_source_run.testsRun==2
                 and not catalog_source_run.skipped and not catalog_source_run.expectedFailures,
                 "two real original signed Core progressive plugin catalog metadata JWT/MCP tenant/revocation/no-execute source cases unproven")
        composite_boot_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_single_host_core_runner_boot."
            "RealOriginalSingleHostCompositeCoreRunnerBootTests"
        )
        composite_boot_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(composite_boot_suite)
        if not composite_boot_run.wasSuccessful() or composite_boot_run.testsRun!=2:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in composite_boot_run.failures+composite_boot_run.errors})
            print("original one-host source Core+Rust service boot denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in composite_boot_run.failures+composite_boot_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original one-host composite refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
        _require(composite_boot_run.wasSuccessful() and composite_boot_run.testsRun==2
                 and not composite_boot_run.skipped and not composite_boot_run.expectedFailures,
                 "two true original one-host source factory to signed Core+Rust TLS persistent HEAD second boot and provider/key fail-closed cases unproven")
        whole_system_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_whole_system_host_boot."
            "RealOriginalWholeSystemOneHostAcceptanceTests"
        )
        whole_system_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(whole_system_suite)
        if not whole_system_run.wasSuccessful() or whole_system_run.testsRun!=1:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in whole_system_run.failures+whole_system_run.errors})
            print("original one-host WHOLE SYSTEM integration denied: "+
                  ",".join(failed[:2]),file=sys.stderr,flush=True)
            for _,trace in whole_system_run.failures+whole_system_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original whole-system refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
                # Report only redacted exception TYPE; never reveal a
                # private mailbox row, tenant, JWT, source path or message.
                tail=trace.strip().splitlines()[-1].split(":",1)[0].strip()
                if __import__("re").fullmatch(
                    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*(?:Error|Denied|Exception|Failure)",
                    tail,
                ):
                    print("original whole-system failure type "+tail.rsplit(".",1)[-1],
                          file=sys.stderr,flush=True)
        _require(whole_system_run.wasSuccessful() and whole_system_run.testsRun==1
                 and not whole_system_run.skipped and not whole_system_run.expectedFailures,
                 "one real original source Core/Rust signed MCP native event WAL catalog restart not proven")
        # REAL original source-migrated signed Core/Rust upgrade with an
        # independent append-only HOST HMAC HEAD lease OUTSIDE the signed
        # candidate workspace. A distinct kernel generation must load the
        # exact published HEAD before any original mutable SQLite boot.
        outside_head_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_outside_head_anchor."
            "RealOriginalExternalHeadOneHostTests"
        )
        outside_head_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(outside_head_suite)
        if not outside_head_run.wasSuccessful() or outside_head_run.testsRun!=1:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in outside_head_run.failures+outside_head_run.errors})
            print("original outside HMAC HEAD real Core/Rust service denied: "+
                  ",".join(failed[:2]),file=sys.stderr,flush=True)
            for _,trace in outside_head_run.failures+outside_head_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original outside HEAD refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
                tail=trace.strip().splitlines()[-1].split(":",1)[0].strip()
                if __import__("re").fullmatch(
                    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*(?:Error|Denied|Exception|Failure)",
                    tail,
                ):
                    print("original outside HEAD failure type "+
                          tail.rsplit(".",1)[-1],file=sys.stderr,flush=True)
        _require(outside_head_run.wasSuccessful() and outside_head_run.testsRun==1
                 and not outside_head_run.skipped and not outside_head_run.expectedFailures,
                 "one real original source Core/Rust signed two-generation externally owned HEAD lease+publication unavailable")
        # REAL source-backed original nine-service v9→v10 Core/Rust two
        # complete signed generations plus independent Ed25519 remote
        # TLS monotonic CAS. No fake receipt or synthetic CRM source.
        remote_head_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_remote_head_one_host."
            "RealOriginalRemoteCASCoreRustTests"
        )
        remote_head_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(remote_head_suite)
        if not remote_head_run.wasSuccessful() or remote_head_run.testsRun!=1:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in remote_head_run.failures+remote_head_run.errors})
            print("original independent signed remote CAS Core/Rust denied: "+
                  ",".join(failed[:2]),file=sys.stderr,flush=True)
            for _,trace in remote_head_run.failures+remote_head_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original remote CAS refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
                tail=trace.strip().splitlines()[-1].split(":",1)[0].strip()
                if __import__("re").fullmatch(
                    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*(?:Error|Denied|Exception|Failure)",
                    tail,
                ):
                    print("original remote CAS failure type "+
                          tail.rsplit(".",1)[-1],file=sys.stderr,flush=True)
        _require(remote_head_run.wasSuccessful() and remote_head_run.testsRun==1
                 and not remote_head_run.skipped and not remote_head_run.expectedFailures,
                 "one real original nine-service TLS Core+Rust dual-generation independent Ed25519 remote signed CAS not proven")
        # Actual source-compiled Wasmtime guest in the SAME original v9
        # migrated first-party Core, after genuine KnowledgeStore._audit
        # original SQLite HMAC -> generic outbox/linked HMAC ->
        # original broker/selected grant -> one-use in_doubt before Rust IPC.
        native_wit_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_native_first_party_wit_delivery."
            "RealOriginalNativeFirstPartyToRustWitTests"
        )
        native_wit_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(native_wit_suite)
        if not native_wit_run.wasSuccessful() or native_wit_run.testsRun!=9:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in native_wit_run.failures+native_wit_run.errors})
            print("original native source to REAL Rust WIT denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in native_wit_run.failures+native_wit_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original native real WIT refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
                tail=trace.strip().splitlines()[-1].split(":",1)[0].strip()
                if __import__("re").fullmatch(
                    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*(?:Error|Denied|Exception|Failure)",
                    tail,
                ):
                    print("original native real WIT refusal type "+
                          tail.rsplit(".",1)[-1],file=sys.stderr,flush=True)
        _require(
            native_wit_run.wasSuccessful() and native_wit_run.testsRun==9
            and not native_wit_run.skipped and not native_wit_run.expectedFailures,
            "original source-atomic first-party Knowledge->generic outbox->real kernel Rust WIT one-use+revocation unproven",
        )
        # FIRST INSTALL from ZERO legacy source, not a forged v9 clone:
        # exact signed developer OCI + original fresh offline transaction
        # lead to real FileStore/Knowledge/Scheduler JWT/FastMCP private Core.
        fresh_native_suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_first_fresh_native_signed_core."
            "RealFirstFreshSignedCoreAcceptanceTests"
        )
        fresh_native_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(fresh_native_suite)
        if not fresh_native_run.wasSuccessful() or fresh_native_run.testsRun!=35:
            bad=sorted({t.id().rsplit(".",1)[-1]
                        for t,_ in fresh_native_run.failures+fresh_native_run.errors})
            print("source-free fresh signed native Core denied: "+
                  ",".join(bad[:2]),file=sys.stderr,flush=True)
            for _,trace in fresh_native_run.failures+fresh_native_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/((?:tests|scripts)/(?:test_)?v10_[A-Za-z0-9_]+\.py|tests/test_v10_actual_first_fresh_native_signed_core\.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("fresh native Core refusal "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+matched.group(3),
                              file=sys.stderr,flush=True)
                tail=trace.strip().splitlines()[-1].split(":",1)[0].strip()
                if __import__("re").fullmatch(
                    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*[A-Za-z_][A-Za-z0-9_]*(?:Error|Denied|Exception|Failure)",
                    tail,
                ):
                    print("fresh native Core refusal type "+
                          tail.rsplit(".",1)[-1],file=sys.stderr,flush=True)
        _require(fresh_native_run.wasSuccessful() and fresh_native_run.testsRun==35
                 and not fresh_native_run.skipped and not fresh_native_run.expectedFailures,
                 "eight TRUE fresh native signed Core+Rust dual HMAC HEAD and source-atomic Knowledge/Scheduler WAL rollback/no-replay cases unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-complete-offline-install.v1",
            "original_git_commit":source,
            "real_original_complete_offline_install_cases":run.testsRun,
            "real_original_signed_full_stage_binding_cases":signed_run.testsRun,
            "real_original_signed_stage_long_lived_core_cases":live_run.testsRun,
            "real_original_private_writable_derivative_cases":derivative_run.testsRun,
            "real_original_private_file_blob_derivative_cases":blob_run.testsRun,
            "real_original_first_writable_file_service_cases":writable_run.testsRun,
            "real_original_first_writable_knowledge_scope_cases":knowledge_run.testsRun,
            "real_original_first_writable_scheduler_registry_cases":scheduler_run.testsRun,
            "real_original_one_signed_three_domain_core_cases":multi_run.testsRun,
            "real_original_three_domain_core_live_tls_host_cases":tls_run.testsRun,
            "real_original_hmac_clean_generation_recovery_cases":recovery_run.testsRun,
            "real_original_source_signed_mailbox_cache_core_cases":mailbox_run.testsRun,
            "real_original_independent_host_generation_head_cases":head_run.testsRun,
            "real_original_mutable_core_compiled_rust_single_lifetime_cases":runner_core_run.testsRun,
            "real_original_source_signed_core_runner_WIT_event_cases":event_wit_run.testsRun,
            "real_original_signed_writable_core_runner_active_service_cases":lifetime_run.testsRun,
            "real_original_knowledge_signed_same_sqlite_atomic_event_cases":knowledge_event_run.testsRun,
            "real_original_scheduler_signed_same_sqlite_manual_job_event_cases":scheduler_event_run.testsRun,
            "real_original_signed_progressive_plugin_catalog_cases":catalog_source_run.testsRun,
            "real_original_single_host_composite_core_runner_boot_cases":composite_boot_run.testsRun,
            "real_original_whole_system_one_host_integrated_case":whole_system_run.testsRun,
            "real_original_outside_host_HEAD_real_two_gen_case":outside_head_run.testsRun,
            "real_original_remote_Ed25519_monotonic_CAS_two_gen_case":remote_head_run.testsRun,
            "real_original_first_party_native_WIT_same_host_cases":native_wit_run.testsRun,
            "original_native_typed_WIT_payload_and_schema_bound_receipt":True,
            "original_unreviewed_native_WIT_schema_denied_before_arm":True,
            "real_first_source_free_signed_fresh_native_core_cases":fresh_native_run.testsRun,
            "first_party_native_mail_analytics_no_v9_credentials":True,
            "fresh_original_eight_complete_native_state_stores":True,
            "fresh_signed_HTTPS_owner_encrypted_dormant_account_cases":6,
            "fresh_actual_ninth_ReliabilityStore_same_analytics_SQLite_cases":3,
            "fresh_native_ninth_reliability_attempts_and_suppressions_zero":True,
            "fresh_native_ninth_reliability_send_retry_DSN_disabled":True,
            "original_first_party_mail_accounts_same_WAL_tenant_HMAC":True,
            "no_SMTP_IMAP_tracking_after_signed_account_enrollment":True,
            "signed_owner_dormant_account_survives_two_clean_HEADs":True,
            "fresh_original_extra_mailbox_contacts_tracking_approval_zero_side_effects":True,
            "fresh_original_all_eight_SQLite_signed_HMAC_head":True,
            "fresh_encrypted_mail_analytics_signed_two_generations":True,
            "fresh_mail_tracking_and_provider_transport_disabled":True,
            "original_fresh_FirstParty_FileStore_Knowledge_Scheduler_real_signed_JWT_FastMCP":True,
            "fresh_native_Core_NO_legacy_data_or_old_volumes_mounted":True,
            "fresh_native_actual_Rust_Wasmtime_parent_pidfd_TLS_one_lifetime":True,
            "original_both_modes_ONE_verified_Core_Runner_factory":True,
            "original_upgrade_OUTSIDE_host_HEAD_two_real_Core_Rust_generations":True,
            "original_and_fresh_remote_signed_HEAD_CAS_host_only_available":True,
            "original_upgrade_remote_Ed25519_signed_two_Core_Rust_generations":True,
            "fresh_native_TWO_real_signed_independent_HMAC_head_generations":True,
            "fresh_native_Knowledge_and_Scheduler_events_same_original_WAL_rollback":True,
            "fresh_native_signed_events_survive_two_Rust_TLS_HEAD_generations":True,
            "fresh_native_missing_head_forged_head_and_SQLite_tamper_refused":True,
            "fresh_native_EXTERNAL_monotonic_head_provider_still_not_integrated":True,
            "fresh_native_HOST_OUTSIDE_HMAC_journal_published_and_recovered":True,
            "original_live_host_signed_full_offline_upgrade_and_OCI_archive_bound":True,
            "original_live_host_never_activates_unpublished_signed_image":True,
            "original_full_nine_service_source_to_signed_Core_Rust_lifetime_ONE_factory":True,
            "original_host_factory_first_TLS_JWT_WIT_and_two_independent_HMAC_HEADs":True,
            "original_host_factory_exact_external_SHA_witness_before_recovery":True,
            "original_host_factory_no_environment_SMTP_IMAP_or_network":True,
            "original_host_factory_no_v9_operator_or_rollback_writes":True,
            "original_full_service_still_requires_signed_installer_and_external_monotonic_HEAD":True,
            "original_real_JWT_progressive_MCP_search_and_describe_two_fixed_tools":True,
            "original_dynamic_plugin_metadata_only_not_exposed_in_tools_list":True,
            "original_progressive_catalog_signed_tenant_and_principal_visibility_enforced":True,
            "original_catalog_retire_and_revocation_hide_descriptions":True,
            "original_catalog_guest_invoke_install_grant_or_send_not_exposed":True,
            "original_first_party_SchedulerEngine_job_history_event_same_WAL_COMMIT":True,
            "original_scheduler_manual_event_no_schema_additions":True,
            "original_scheduler_manual_event_signed_JWT_owner_resource_HMAC_verified":True,
            "original_scheduler_direct_unapproved_job_rolls_back_both_rows":True,
            "original_scheduler_event_tamper_revokes_all_core_MCP_domains":True,
            "original_scheduler_manual_event_new_Core_HMAC_key_pinned_restart":True,
            "original_scheduler_mail_worker_stays_unstarted":True,
            "original_first_party_KnowledgeStore_event_uses_exact_existing_SQLite_WAL_transaction":True,
            "original_knowledge_same_SQLite_event_no_schema_additions":True,
            "original_knowledge_signed_JWT_owner_and_HMAC_actor_scope_verified":True,
            "original_knowledge_nonjwt_write_rolls_back_first_party_audit_event":True,
            "original_knowledge_event_tamper_revokes_all_core_MCP_domains":True,
            "original_knowledge_event_HMAC_key_rechecked_after_new_core_reboot":True,
            "original_nine_service_signed_mutable_Core_and_Rust_long_lived":True,
            "original_active_service_trusted_SIGTERM_stop_seals_independent_host_HEAD":True,
            "original_active_service_runner_SIGKILL_does_not_seal_or_restart":True,
            "original_active_service_cancelled_core_does_not_false_seal":True,
            "original_active_service_authenticated_mcp_write_recovered_after_restart":True,
            "original_signed_JWT_session_equals_wit_authority_ticket":True,
            "actual_parent_pinned_Wasmtime_event_fixture_invoked_under_live_TLS_Core":True,
            "original_generic_core_event_HMAC_resource_actor_and_schema_verified":True,
            "original_WIT_event_one_use_in_doubt_committed_before_guest_IPC":True,
            "original_signed_broker_revocation_denies_real_WIT_event":True,
            "original_real_core_WIT_no_external_effects_or_SMTP":True,
            "actual_one_source_migrated_writable_core_and_compiled_rust_runner":True,
            "original_rust_runner_started_before_live_signed_tls_fork_fence":True,
            "original_source_kernel_parent_uid_pidfd_and_wit_probe_verified":True,
            "runner_SIGKILL_revokes_signed_writable_core_and_disallows_clean_HMAC_seal":True,
            "original_migrated_mutable_core_runner_restart_two_host_HEADs":True,
            "original_persistent_independent_host_head_HMAC_source_pinned":True,
            "original_host_HEAD_receipt_durable_before_exclusive_kernel_unlock":True,
            "original_host_witness_SQLite_generation_cross_chain_checked":True,
            "original_host_witness_ancestor_tamper_revokes_live_MCP_503":True,
            "original_clean_generation_without_host_HEAD_quarantined":True,
            "original_first_party_mailbox_cache_readonly_mcp_available_with_host_approval":True,
            "original_signed_account_to_JWT_principal_mapping_required":True,
            "original_mailbox_cache_hmac_tamper_revokes_every_core_domain":True,
            "real_original_mailbox_read_without_IMAP_SMTP_provider_network":True,
            "original_multiple_clean_generation_hmac_ancestry_checked":True,
            "second_real_signed_core_restart_reuses_previous_original_private_writes":True,
            "stale_generation_external_SHA_witness_fails_closed":True,
            "ancestor_generation_tamper_revokes_live_mcp_503":True,
            "original_three_domain_clean_shutdown_hmac_sealed_8_sqlite_and_blobs":True,
            "original_private_generation_reopened_with_new_signed_mcp_sdk":True,
            "unsealed_crash_writes_preserved_but_auto_restart_forbidden":True,
            "external_generation_anti_rollback_witness_still_required":True,
            "source_migrated_three_domain_single_signed_https_listener_verified":True,
            "real_tls_signed_mcp_file_knowledge_and_manual_scheduler_writes_verified":True,
            "real_tls_source_drift_503_listener_reaped_without_email":True,
            "one_real_signed_core_app_hosts_three_writable_original_domains":True,
            "real_original_jwt_mcp_knowledge_and_project_registry_tools":True,
            "original_strict_mcp_jsonrpc_denies_forged_principal_or_email_actions":True,
            "original_three_domain_runtime_http_503_after_owner_lifetime_revoked":True,
            "actual_legacy_sender_jobs_and_original_data_immutable":True,
            "original_first_party_private_scheduler_project_registry_writable":True,
            "new_manual_task_creation_without_legacy_smtp_replay":True,
            "source_original_owner_project_and_email_job_ids_unchanged":True,
            "host_signed_original_owner_project_adoption_full_mcp_chain_tested":True,
            "one_kernel_lease_pins_first_three_writable_core_domains":True,
            "first_party_source_migrated_writable_knowledge_and_scopes":True,
            "real_knowledge_fts5_revisions_project_scope_private_writes":True,
            "same_kernel_lease_pins_both_writable_core_services":True,
            "original_knowledge_and_file_source_data_unchanged":True,
            "genuine_original_first_party_file_store_private_crud_verified":True,
            "original_migrated_writable_file_mcp_jwt_webui_access_verified":True,
            "original_migrated_file_service_concurrent_owner_kernel_fenced":True,
            "original_first_party_file_store_mutations_exclude_v9_source":True,
            "real_original_private_opaque_data_sealed_vault_cases":opaque_run.testsRun,
            "real_original_data_three_copy_coverage_cases":union_run.testsRun,
            "original_v9_data_manifest_exact_three_copy_union_verified":True,
            "original_all_v9_data_files_modes_digests_and_symlinks_accounted":True,
            "original_no_legacy_unknown_path_silently_discarded":True,
            "original_v9_residual_data_aes256gcm_host_sealed":True,
            "inert_v9_symlink_directory_and_xattr_metadata_retained":True,
            "remaining_original_legacy_state_source_sha256_pinned":True,
            "opaque_credentials_unavailable_to_core_guest_or_mail":True,
            "original_first_party_file_blobs_private_sha256_derivative_verified":True,
            "original_blob_orphans_preserved_without_data_loss":True,
            "original_blob_copy_bound_to_eight_db_manifest_hmac":True,
            "original_eight_db_independent_private_sqlite_derivative_verified":True,
            "writable_candidate_modification_does_not_mutate_original_v9":True,
            "hmac_sealed_initial_derivative_mandatory_before_any_writes":True,
            "kernel_directory_flock_single_writer_admission_verified":True,
            "actual_eight_original_sqlite_core_mount_while_https_live_verified":True,
            "original_migrated_first_party_file_service_behind_signed_mcp_verified":True,
            "original_migrated_first_party_knowledge_and_scope_service_readonly":True,
            "two_first_party_services_operating_on_real_staged_data":True,
            "original_mailbox_cache_and_analytics_readonly_services_source_bound":True,
            "mailbox_tracking_mcp_routes_enabled":False,
            "original_migrated_scheduler_registry_host_only_verified":True,
            "scheduler_background_worker_started":False,
            "original_migrated_mail_account_metadata_host_only_verified":True,
            "original_mail_account_credential_key_loaded":False,
            "original_mail_account_smtp_or_imap_network_enabled":False,
            "original_all_eight_sqlite_store_classes_host_readonly_bound":True,
            "historical_tracking_approvals_or_contacts_authorize_send":False,
            "original_approval_preview_consume_or_replay_enabled":False,
            "original_all_eight_source_services_strict_signed_core_assembly_proven":True,
            "original_live_tls_sqlite_python_fork_forbidden":True,
            "safe_separately_execed_child_with_closed_fds_verified":True,
            "strict_signed_core_app_same_source_inodes_as_stage_watcher_verified":True,
            "strict_signed_core_app_cross_stage_or_unrelated_supervisor_denied":True,
            "strict_all_eight_assembly_mail_network_or_new_mcp_tools_enabled":False,
            "other_six_core_services_wired_to_migrated_data":False,
            "original_file_store_writes_denied_before_any_source_mutation":True,
            "other_seven_core_services_on_staged_data":False,
            "original_staged_readonly_sqlite_inode_swap_and_wal_refused":True,
            "full_application_store_wiring_complete":False,
            "original_signed_stage_and_full_v9_rollback_rechecked_during_https":True,
            "original_core_rust_automatically_reaped_on_signed_stage_drift":True,
            "runtime_datastores_mounted_from_staged_original":False,
            "real_original_release_archive_staging_bound_to_full_data_code":True,
            "signed_original_smtp_replay_still_held":True,
            "skips":len(run.skipped)+len(signed_run.skipped)+len(live_run.skipped)+len(derivative_run.skipped)+len(blob_run.skipped)+len(opaque_run.skipped)+len(union_run.skipped)+len(writable_run.skipped)+len(knowledge_run.skipped)+len(scheduler_run.skipped)+len(multi_run.skipped),
            "real_full_v9_data_code_restore_verified":True,
            "full_nine_service_and_original_unknown_secret_inventory":True,
            "real_original_external_config_and_crypto_reconciled":True,
            "real_original_mail_replay_fence_and_core_wal_held":True,
            "real_new_fresh_install_without_legacy_data":True,
            "true_two_process_one_winner_and_sigkill_quarantine":True,
            "no_real_operator_v9_files_or_mail_contacted":True,
            "automatic_mail_delivery_allowed":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-mail-core-wal-adoption"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original source-bound Core WAL adoption must be nonroot")
        _require(os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")=="1",
                 "explicit nondeployable original adoption-only permission required")
        suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_mail_core_wal_adoption."
            "RealOriginalV9HeldMailCoreWALAdoptionTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=False,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=15:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original mail Core WAL adoption tests denied: "+
                  ",".join(failed[:15]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_mail_core_wal_adoption.py|scripts/v10_original_scheduled_mail_core_wal_adoption.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original Core WAL adoption test location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
                # Source test only emits enum markers and exception CLASS,
                # never source paths, email contents, JWTs or HMAC bytes.
                diagnosis=__import__("re").search(
                    r"source_original_core_wal_race outcomes=([A-Z_,]+) "
                    r"exitcodes=([-0-9,]+) exceptions=([A-Za-z0-9_,]+)",
                    trace,
                )
                if diagnosis:
                    print("original Core WAL race classified "+",".join(
                        diagnosis.groups()
                    ),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==15
                 and not run.skipped and not run.expectedFailures,
                 "15 original v9 HMAC holds -> native Core WAL + real JWT owner cases unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-mail-core-wal-adoption.v1",
            "original_git_commit":source,
            "original_mail_core_wal_adoption_cases":run.testsRun,
            "skips":len(run.skipped),
            "real_original_v9_full_nine_service_source_verified":True,
            "original_no_send_ledger_authenticated":True,
            "native_original_core_smtp_full_wal_only_held":True,
            "original_smtp_runtime_composer_payload_and_generation_bound":True,
            "real_original_signed_rs256_owner_browser_preview":True,
            "two_real_linux_writers_and_sigkill_quarantine_verified":True,
            "original_full_v9_backup_and_source_stage_unchanged":True,
            "automatic_mail_delivery_allowed":False,
            "actual_owner_mail_consent_granted":False,
            "smtp_or_provider_network_started":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-scheduled-mail-no-send-adapter"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "original source v9 scheduled SMTP no-send adapter requires nonroot")
        _require(os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")=="1",
                 "explicit nondeployable original data-only migration permission required")
        suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_scheduled_mail_no_send_adapter."
            "RealOriginalV9ScheduledMailNoSendMigrationTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=False,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=23:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original source-v9 no-send adapter test denied: "+
                  ",".join(failed[:15]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_scheduled_mail_no_send_adapter.py|scripts/v10_original_scheduled_mail_no_send_adapter.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original no-send adapter failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==23
                 and not run.skipped and not run.expectedFailures,
                 "23 real original source-backed v9 SMTP no-send migration adapter cases unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-scheduled-mail-no-send.v1",
            "original_git_commit":source,
            "original_scheduled_mail_no_send_adapter_cases":run.testsRun,
            "skips":len(run.skipped),
            "source_pinned_original_v9_data_and_code_verified":True,
            "original_scheduler_reliability_cross_ledger_reconciled":True,
            "historical_and_paused_approved_states_preserved_as_holds":True,
            "exact_original_smtp_runtime_and_composer_identity_fenced":True,
            "hmac_sealed_opaque_sqlite_full_wal_only":True,
            "late_unsubscribe_and_smtp_attempt_prevent_import":True,
            "two_real_linux_writers_and_sigkill_quarantine_verified":True,
            "original_v9_mail_and_encrypted_secrets_untouched":True,
            "real_smtp_or_scheduler_worker_launched":False,
            "external_network_and_host_port_enabled":False,
            "automatic_mail_delivery_allowed":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-transactional-private-config"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original private config read-only preflight requires nonroot")
        _require(os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")=="1",
                 "explicit nondeployable original source fixture authorization required")
        suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_transactional_private_config."
            "RealOriginalTransactionalPrivateConfigTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=False,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=11:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original transactional private config test denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_transactional_private_config.py|scripts/v10_offline_transactional_candidate_acceptance.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original transactional config failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==11
                 and not run.skipped and not run.expectedFailures,
                 "11 original v9/v10 private configuration and cryptographic preflight cases unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-offline-config-audit.v1",
            "original_git_commit":source,
            "real_original_transactional_config_cases":run.testsRun,
            "skips":len(run.skipped),
            "real_original_transaction_snapshot_and_restore_verified":True,
            "real_source_backed_v9_crypto_and_sqlite_audit":True,
            "original_v9_external_private_passwords_and_settings_compared":True,
            "real_scheduler_mail_handoff_audited_not_started":True,
            "secret_redaction_and_tamper_refusal_verified":True,
            "original_bare_fresh_install_preflight_verified":True,
            "external_network_and_host_port_enabled":False,
            "actual_smtp_or_scheduler_workers_started":False,
            "requires_full_original_v10_mail_adapter":True,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-offline-transaction"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "original offline install transaction requires Linux nonroot")
        _require(os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")=="1",
                 "explicit offline nondeployable persistence permission required")
        suite=unittest.TestLoader().loadTestsFromName(
            "test_v10_actual_original_offline_transactional_install."
            "RealOriginalOfflineTransactionalInstallTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=False,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=15:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original offline transaction test denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_offline_transactional_install.py|scripts/v10_offline_transactional_candidate_controller.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original offline transaction failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==15
                 and not run.skipped and not run.expectedFailures,
                 "15 original offline transactional install and v9 rollback checks unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-offline-transaction.v1",
            "original_git_commit":source,
            "original_offline_transaction_cases":run.testsRun,
            "skips":len(run.skipped),
            "real_original_v9_data_and_code_upgrade_staged":True,
            "original_encrypted_keys_jobs_files_and_sqlite_preserved":True,
            "separate_original_v9_rollback_restore_verified":True,
            "fresh_install_without_legacy_data_verified":True,
            "fsynced_exclusive_journal_and_no_implicit_resume":True,
            "real_two_process_one_winner_and_sigkill_quarantine":True,
            "real_operator_mounts_or_legacy_v9_state_accessed":False,
            "real_mail_and_external_network_started":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-core-parent-sigkill"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "original kernel parent-SIGKILL Rust fence requires nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_actual_original_core_parent_sigkill."
            "OriginalCoreParentKernelDeathSIGKILLTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=4:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original Core-parent SIGKILL test denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_core_parent_sigkill.py|src/postmaster/plugin_runner_process_host_v10.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original parent-SIGKILL failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==4
                 and not run.skipped and not run.expectedFailures,
                 "4 original kernel Core-parent SIGKILL and Rust no-orphan checks unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-core-parent-kernel-sigkill.v1",
            "original_git_commit":source,
            "original_core_parent_kernel_sigkill_cases":run.testsRun,
            "skips":len(run.skipped),
            "real_separate_core_parent_sigkill_kills_original_rust":True,
            "kernel_pr_set_pdeathsig_sigkill_armed":True,
            "canonical_host_core_parent_pid_required":True,
            "forged_missing_noncanonical_parent_refused":True,
            "original_rust_orphan_not_running_after_core_death":True,
            "original_runner_uds_not_reusable_after_parent_kill":True,
            "actual_smtp_or_scheduler_workers_started":False,
            "external_network_and_host_port_enabled":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-core-runner-supervisor"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "real original unified Core Runner supervisor requires nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_actual_original_core_runner_supervisor."
            "RealOriginalCoreRunnerUnifiedSupervisorTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=14:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original unified Core Runner supervisor test denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_core_runner_supervisor.py|src/postmaster/core_v10_runner_supervisor.py|src/postmaster/plugin_runner_process_host_v10.py|src/postmaster/core_v10_supervised_https_host.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original supervisor failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==14
                 and not run.skipped and not run.expectedFailures,
                 "14 original signed eight-service HTTPS plus pidfd Wasmtime supervisor checks unproven")
        # The ORIGINAL 14 fail-closed supervisor cases remain mandatory.
        # Add SEVEN cases for an actual persistent event-loop service:
        # it stays live across authenticated HTTPS/MCP requests, then
        # honors a trusted shutdown, Linux SIGKILL, Core HTTPS exit,
        # original scheduler tamper, cancellation and anti-restart.
        lifetime_suite=loader.loadTestsFromName(
            "test_v10_actual_original_core_runner_service_lifetime."
            "RealOriginalCoreRunnerLongLivedServiceTests"
        )
        lifetime_run=unittest.TextTestRunner(
            stream=StringIO(),verbosity=0,failfast=False,
        ).run(lifetime_suite)
        if not lifetime_run.wasSuccessful() or lifetime_run.testsRun!=8:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in lifetime_run.failures+lifetime_run.errors})
            print("original long-lived Core Runner service failure: "+
                  ",".join(failed[:5]),file=sys.stderr,flush=True)
            for _,trace in lifetime_run.failures+lifetime_run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_core_runner_service_lifetime.py|src/postmaster/core_v10_service_lifetime.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original service lifetime failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(lifetime_run.wasSuccessful() and lifetime_run.testsRun==8
                 and not lifetime_run.skipped and not lifetime_run.expectedFailures,
                 "eight real original source Core-parent Runner long-lived service cases unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-core-runner-supervisor.v1",
            "original_git_commit":source,
            "real_original_core_runner_supervisor_cases":run.testsRun,
            "real_original_long_lived_service_cases":lifetime_run.testsRun,
            "actual_kernel_sigterm_separate_core_process_handled":True,
            "original_https_mcp_service_until_trusted_shutdown":True,
            "real_service_sigkill_and_https_failure_failclosed":True,
            "original_service_supervisor_stop_reaps_actual_rust":True,
            "one_use_no_auto_restart_or_smtp_retry":True,
            "skips":len(run.skipped)+len(lifetime_run.skipped),
            "real_original_signed_core_mcp_https_and_rust_wit_together":True,
            "direct_core_parent_linux_pidfd_so_peercred_required":True,
            "real_sigkill_http_503_before_original_mcp_jwt_handlers":True,
            "signed_original_scheduler_tamper_revokes_and_reaps":True,
            "unexpected_https_stop_automatically_reaps_rust":True,
            "same_uid_linux_intruder_denied_before_runner_json":True,
            "original_frozen_legacy_keys_and_databases_preserved":True,
            "real_smtp_and_scheduler_workers_launched":False,
            "external_network_and_host_port_enabled":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-parent-runner-host"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "real original Core-parent Runner host requires nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_actual_original_runner_process_host."
            "RealOriginalV10ParentPinnedRunnerHostTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=16:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original parent pinned Runner test denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==16
                 and not run.skipped and not run.expectedFailures,
                 "16 original parent-pinned compiled Rust Runner host checks unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-core-parent-runner-host.v1",
            "original_git_commit":source,
            "real_original_runner_host_cases":run.testsRun,
            "actual_parent_runner_mandatory_landlock_seccomp_and_null_stdio":True,
            "actual_parent_runner_missing_policy_or_inherited_descriptor_denied":True,
            "skips":len(run.skipped),
            "original_core_parent_kernel_uid_pid_authenticated":True,
            "actual_compiled_rust_wasmtime_probes_exercised":True,
            "exact_original_rust_sha256_enforced":True,
            "same_uid_foreign_linux_process_denied_before_json":True,
            "real_sigkill_stale_runner_socket_not_reused":True,
            "source_pinned_binary_private_uds_and_worker_limits":True,
            "no_real_mail_or_smtp_provider":True,
            "external_network_and_host_port_enabled":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-core-https-host"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "real original HTTPS Core host must run nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_actual_original_core_https_host."
            "RealOriginalV10HTTPSHostOperationalTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=10:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("real original HTTPS host test denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_core_https_host.py|src/postmaster/core_v10_supervised_https_host.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original HTTPS failure location "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==10
                 and not run.skipped and not run.expectedFailures,
                 "10 original eight-service HTTPS/JWT/MCP host checks unproven")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-https-core-host.v1",
            "original_git_commit":source,
            "real_original_https_host_cases":run.testsRun,
            "skips":len(run.skipped),
            "real_original_eight_service_core_lifespan":True,
            "real_verified_tls_signed_jwt_and_mcp_calls":True,
            "independent_host_prebound_loopback_only":True,
            "original_smtp_and_scheduler_workers_not_started":True,
            "readiness_tamper_revokes_https_503":True,
            "original_v9_frozen_sources_and_keys_unchanged":True,
            "external_network_and_host_port_enabled":False,
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-signed-oci-monotonic-floor"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "signed original durable floor requires nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_ci_monotonic_signed_oci_ledger."
            "RealOriginalV10DurableMonotonicAdmissionTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=16:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original signed durable OCI monotonic tests denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==16
                 and not run.skipped and not run.expectedFailures,
                 "source-locked signed original OCI FULL WAL monotonic test incomplete")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-signed-oci-durable-floor.v1",
            "original_git_commit":source,
            "real_monotonic_signed_oci_cases":run.testsRun,
            "skips":len(run.skipped),
            "signed_original_ed25519_oci_archive_reverified":True,
            "real_linux_two_process_one_winner":True,
            "real_child_post_commit_new_process_recovery":True,
            "sqlite_full_wal_and_256bit_host_hmac_enforced":True,
            "no_real_publisher_key_or_host_distribution":True,
            "external_monotonic_witness_verified":False,
            "no_operator_machine_or_v9_data":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-migration-os-kill-fence"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "original OS-kill migration test requires nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_actual_migration_crash_no_loss."
            "RealOriginalMigrationSIGKILLRecoveryTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=8:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original Linux migration process crash proof denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==8
                 and not run.skipped and not run.expectedFailures,
                 "original v9 source/backup SIGKILL and two-process admission fence missing")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-migration-sigkill.v1",
            "original_git_commit":source,
            "real_linux_kill_and_race_cases":run.testsRun,
            "skips":len(run.skipped),
            "real_linux_sigkill_process_crash_exercised":True,
            "real_two_process_staging_race_exercised":True,
            "original_v9_synthetic_source_and_backup_unchanged":True,
            "incomplete_fresh_upgrade_and_rollback_denied":True,
            "independent_clean_recovery_on_new_destination":True,
            "original_operator_v9_volume_used":False,
            "smtp_imap_egress_used":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-signed-oci-archive-pair"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "signed original OCI archive pair requires nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_signed_image_archive_binding."
            "RealSignedImageArchivePairTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=14:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original host-signed OCI TAR pair denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==14
                 and not run.skipped and not run.expectedFailures,
                 "independent original OCI image-manifest/whole-TAR signature pairing incomplete")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-signed-oci-byte-pair.v1",
            "original_git_commit":source,
            "real_ephemeral_signed_oci_archive_pair_cases":run.testsRun,
            "real_ephemeral_signed_oci_archive_pair_skips":len(run.skipped),
            "signed_source_and_whole_archive_sha256_verified":True,
            "signed_exact_runnable_oci_manifest_digest_verified":True,
            "real_original_archive_verifier_used":True,
            "independent_host_ed25519_verifier_used":True,
            "no_real_publisher_private_key":True,
            "no_operator_machine_or_v9_data":True,
            "no_docker_or_network":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-signed-v10-distribution-feed"]:
        # Exact preinstalled cryptography wheel, synthetic ephemeral TEST
        # signing key only, no release feed access, network or live image.
        from io import StringIO
        _require(os.geteuid()==65532,
                 "signed release feed verification requires original nonroot OCI")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_core_signed_release_feed."
            "RealIndependentV10SignedDistributionFeedTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(
            stream=sink,verbosity=0,failfast=True,
        ).run(suite)
        if not run.wasSuccessful() or run.testsRun!=41:
            failed=sorted({t.id().rsplit(".",1)[-1]
                           for t,_ in run.failures+run.errors})
            print("original independent v10 signed feed verification denied: "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==41
                 and not run.skipped and not run.expectedFailures,
                 "actual detached Ed25519 independent release verification incomplete")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-independent-ed25519-feed.v1",
            "original_git_commit":source,
            "real_ephemeral_ed25519_signed_feed_cases":run.testsRun,
            "real_ephemeral_ed25519_signed_feed_skips":len(run.skipped),
            "real_cryptography_ed25519_signature_checked":True,
            "independent_preinstalled_owner_key_required":True,
            "v9_github_latest_release_feed_not_queried":True,
            "exact_original_git_sha_and_oci_digest_admission":True,
            "release_version_rollback_denied":True,
            "live_publisher_private_key_in_ci":False,
            "real_v10_feed_published":False,
            "actual_user_machine_state_loaded":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-mail-broker-real-ipc"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original signed mail broker requires networkless nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_core_original_mail_broker_wal."
            "RealSourcePinnedMailBrokerHandoffTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        if not run.wasSuccessful() or run.testsRun!=18:
            failed=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in run.failures+run.errors
            })
            print("original signed owner/SMTP broker WAL tests denied: "
                  +",".join(failed[:30]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==18
                 and not run.skipped and not run.expectedFailures,
                 "exact original JWT owner and full WAL broker test denied")
        # Standards regression is mandatory in the ACTUAL immutable
        # networkless OCI before any kernel child can return fake acceptance.
        synthetic_suite=loader.loadTestsFromName(
            "test_v10_core_original_smtp_wire_admission."
            "SyntheticOriginalSMTPUTF8WireTests"
        )
        synthetic_sink=StringIO()
        synthetic_run=unittest.TextTestRunner(
            stream=synthetic_sink,verbosity=0,
        ).run(synthetic_suite)
        if not synthetic_run.wasSuccessful() or synthetic_run.testsRun!=20:
            broken=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in synthetic_run.errors+synthetic_run.failures
            })
            print("original SMTPUTF8/MIME synthetic planning tests denied: "
                  +",".join(broken[:30]),file=sys.stderr,flush=True)
        _require(
            synthetic_run.wasSuccessful() and synthetic_run.testsRun==20
            and not synthetic_run.skipped and not synthetic_run.expectedFailures,
            "original SMTPUTF8, IDNA and seven-bit MIME proof unavailable",
        )
        # Actual RFC 5321 dialogue over an AF_UNIX socketpair is run with
        # the same pinned Python CI image. No host/IP port, DNS or SMTP
        # credential is available even in the synthetic tests.
        protocol_suite=loader.loadTestsFromName(
            "test_v10_core_smtp_socketpair_protocol."
            "RealOfflineSMTPSocketpairProtocolTests"
        )
        protocol_sink=StringIO()
        protocol_run=unittest.TextTestRunner(
            stream=protocol_sink,verbosity=0,
        ).run(protocol_suite)
        if not protocol_run.wasSuccessful() or protocol_run.testsRun!=16:
            failures=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in protocol_run.errors+protocol_run.failures
            })
            print("actual socketpair SMTP protocol tests denied: "
                  +",".join(failures[:30]),file=sys.stderr,flush=True)
        _require(
            protocol_run.wasSuccessful() and protocol_run.testsRun==16
            and not protocol_run.skipped and not protocol_run.expectedFailures,
            "original SMTP socketpair EHLO/RCPT/DATA proof unavailable",
        )
        # The genuine RFC 3207 TLS handshake, certificate CA/SAN
        # hostname verification and mandatory post-TLS EHLO are tested
        # in the very same nonroot pinned OCI. No network/credential.
        tls_suite=loader.loadTestsFromName(
            "test_v10_core_smtp_starttls_socketpair."
            "RealOfflineSMTPSTARTTLSTests"
        )
        tls_sink=StringIO()
        tls_run=unittest.TextTestRunner(
            stream=tls_sink,verbosity=0,
        ).run(tls_suite)
        if not tls_run.wasSuccessful() or tls_run.testsRun!=20:
            # First-party CI test failures expose only source FILE BASENAME,
            # integer line number and exception CLASS, never actual raw
            # messages, TLS keys, env, original payloads or addresses.
            import re
            def _safe_tls_failure(test, trace):
                match=re.findall(
                    r'File "[^"]+/(?:core_v10_smtp_starttls_socketpair|'
                    r'test_v10_core_smtp_starttls_socketpair)\.py", line (\d+)',
                    trace,
                )
                ending=trace.strip().splitlines()[-1].split(":",1)[0]
                ending=ending.rsplit(".",1)[-1].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}",ending) is None:
                    ending="SyntheticTestFailure"
                return (
                    test.id().rsplit(".",1)[-1] + ":" + ending
                    + ":L" + (match[-1] if match else "0")
                )
            broken=sorted(
                _safe_tls_failure(t,trace)
                for t,trace in tls_run.errors+tls_run.failures
            )
            print("original socketpair STARTTLS trust tests denied: "
                  +",".join(broken[:30]),file=sys.stderr,flush=True)
        _require(
            tls_run.wasSuccessful() and tls_run.testsRun==20
            and not tls_run.skipped and not tls_run.expectedFailures,
            "original SMTP STARTTLS trust/post-EHLO proof unavailable",
        )
        # RFC 8314 implicit-TLS and RFC 3207 STARTTLS authenticated
        # SMTP over REAL 127.0.0.1 TCP, in the nonroot --network none OCI.
        # The client accepts only a HOST-PRECONNECTED loopback socket and
        # refuses credentials before verified TLS identity + post-TLS EHLO.
        # These 24 real peer/client challenges are mandatory zero-skip;
        # no production host, DNS, operator secret or outside socket.
        auth_suite=loader.loadTestsFromName(
            "test_v10_core_smtp_authenticated_submission."
            "RealOfflineSMTPAuthenticatedSubmissionTests"
        )
        auth_sink=StringIO()
        auth_run=unittest.TextTestRunner(
            stream=auth_sink,verbosity=0,
        ).run(auth_suite)
        if not auth_run.wasSuccessful() or auth_run.testsRun!=24:
            broken=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in auth_run.errors+auth_run.failures
            })
            print("original authenticated SMTP loopback tests denied: "
                  +",".join(broken[:30]),file=sys.stderr,flush=True)
        _require(
            auth_run.wasSuccessful() and auth_run.testsRun==24
            and not auth_run.skipped and not auth_run.expectedFailures,
            "original authenticated submission TLS-only credentials proof unavailable",
        )
        # Host-only AES-256-GCM/HKDF sealed one-shot SMTP secret lease:
        # tests ACTUAL original owner signed RS256 JWT, immutable v9
        # source, TWO irreversible signed SQLite FULL WAL claims, then
        # credentials are AES-GCM encrypted at rest; durable spent is
        # committed BEFORE any secret is returned to the trusted host.
        # 24 mandatory real source-backed cases, including deterministic
        # actual OS SIGKILL after FULL spent COMMIT but before decrypt and
        # two real forked hosts racing the same lease (one winner only).
        # No guest or live network.
        vault_suite=loader.loadTestsFromName(
            "test_v10_core_smtp_provider_secret_vault."
            "RealOriginalSMTPProviderSecretVaultTests"
        )
        vault_sink=StringIO()
        vault_run=unittest.TextTestRunner(
            stream=vault_sink,verbosity=0,
        ).run(vault_suite)
        if not vault_run.wasSuccessful() or vault_run.testsRun!=24:
            broken=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in vault_run.errors+vault_run.failures
            })
            print("original signed SMTP host-only secret lease tests denied: "
                  +",".join(broken[:30]),file=sys.stderr,flush=True)
        _require(
            vault_run.wasSuccessful() and vault_run.testsRun==24
            and not vault_run.skipped and not vault_run.expectedFailures,
            "original SMTP AES-GCM/HKDF signed one-use host secret lease unavailable",
        )
        # Original frozen v9 source/RS256 owner Core claim -> broker
        # independent signed FULL WAL -> AES256-GCM one-use credential
        # -> ACTUAL 127.0.0.1 TCP, CA/SAN STARTTLS or implicit TLS,
        # encrypted EHLO and SMTP AUTH PLAIN -> original To/Cc/Bcc
        # RCPT + exact MIME SHA -> fake final 250 then both signed WAL
        # receipts verified. Twelve real end-to-end host-only rehearsals.
        # Missing 250, TLS/AUTH/recipient failure can NEVER requeue.
        integrated_suite=loader.loadTestsFromName(
            "test_v10_core_smtp_signed_host_submission."
            "RealOriginalSignedHostAEADSMTPSubmissionTests"
        )
        integrated_sink=StringIO()
        integrated_run=unittest.TextTestRunner(
            stream=integrated_sink,verbosity=0,
        ).run(integrated_suite)
        if not integrated_run.wasSuccessful() or integrated_run.testsRun!=12:
            broken=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in integrated_run.errors+integrated_run.failures
            })
            print("actual original source-signed host SMTP AEAD/TLS tests denied: "
                  +",".join(broken[:30]),file=sys.stderr,flush=True)
        _require(
            integrated_run.wasSuccessful() and integrated_run.testsRun==12
            and not integrated_run.skipped
            and not integrated_run.expectedFailures,
            "original v9 owner -> two WAL -> AESGCM -> TLS AUTH real TCP"
            " -> synthetic final 250 host E2E proof unavailable",
        )
        # Actual RFC3464 original signed owner + double WAL and AESGCM-spent
        # credential DSN: 20 host-only HMAC-attested MIME observations,
        # exact approved recipients incl Bcc, privacy-preserving HMAC rows,
        # with NO Core/broker state transition and NEVER any retry.
        dsn_suite=loader.loadTestsFromName(
            "test_v10_core_smtp_dsn_observation."
            "RealOriginalSignedSMTPDSNObservationTests"
        )
        dsn_sink=StringIO()
        dsn_run=unittest.TextTestRunner(
            stream=dsn_sink,verbosity=0,
        ).run(dsn_suite)
        if not dsn_run.wasSuccessful() or dsn_run.testsRun!=20:
            broken=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in dsn_run.errors+dsn_run.failures
            })
            print("original signed SMTP RFC3464 DSN audit tests denied: "
                  +",".join(broken[:30]),file=sys.stderr,flush=True)
        _require(
            dsn_run.wasSuccessful() and dsn_run.testsRun==20
            and not dsn_run.skipped and not dsn_run.expectedFailures,
            "original SMTP host HMAC DSN append-only observation unavailable",
        )
        # A fake/forged affirmative broker stdout is never enough to
        # complete original scheduled mail. Parent independently reopens
        # accepted+HMAC durable signed WAL for the exact ephemeral ticket.
        parent_suite=loader.loadTestsFromName(
            "test_v10_core_original_mail_broker_parent_ack."
            "RealOriginalMailBrokerParentAckTests"
        )
        parent_sink=StringIO()
        parent_run=unittest.TextTestRunner(
            stream=parent_sink,verbosity=0,
        ).run(parent_suite)
        if not parent_run.wasSuccessful() or parent_run.testsRun!=7:
            broken=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in parent_run.errors+parent_run.failures
            })
            print("original broker parent WAL receipt proof denied: "
                  +",".join(broken[:30]),file=sys.stderr,flush=True)
        _require(
            parent_run.wasSuccessful() and parent_run.testsRun==7
            and not parent_run.skipped and not parent_run.expectedFailures,
            "original SMTP broker parent-independent signed WAL receipt unavailable",
        )
        from v10_container_original_mail_broker_parent import (
            run_actual_original_mail_kernel_broker,
        )
        proof=run_actual_original_mail_kernel_broker()
        _require(
            proof["distinct_actual_linux_broker_processes"]==8
            and proof["real_original_v9_guarded_process_once_cases"]==8
            and proof["real_original_kernel_tls_negative_fail_closed_cases"]==3
            and proof["original_kernel_starttls_missing_denied"] is True
            and proof["original_kernel_untrusted_smtp_ca_denied"] is True
            and proof["original_kernel_smtp_san_hostname_mismatch_denied"] is True
            and proof["real_smtp_post_data_eof_permanent_uncertainty_verified"] is True
            and proof["real_smtp_starttls_verified_in_original_kernel_broker"] is True
            and proof["post_tls_ehlo_verified_before_original_mail_data"] is True
            and proof["kernel_seccomp_landlock_before_broker_exec_verified"] is True
            and proof["original_signed_rs256_owner_jwt_approval_verified"] is True
            and proof["broker_ipc_inherited_pipe_without_network"] is True
            and proof["two_sqlite_wal_handoff_commits_before_fake_provider"] is True
            and proof["explicit_fake_provider_accepted_exactly_once"] is True
            and proof["crashed_broker_actually_sigkilled_after_durable_commit"] is True
            and proof["actual_smtp_250_before_broker_receipt_SIGKILL_no_replay"] is True
            and proof["actual_broker_receipt_before_core_ack_SIGKILL_no_replay"] is True
            and proof["fresh_host_cannot_replay_original_mail"] is True
            and proof["real_smtp_imap_transport_calls"]==0
            and proof["production_ready"] is False
            and proof["live_cutover_authorized"] is False,
            "original kernel-fenced separate egress broker proof unavailable",
        )
        print(json.dumps({
            **proof,
            "original_broker_rs256_owner_wal_test_cases":run.testsRun,
            "original_broker_rs256_owner_wal_skips":len(run.skipped),
            "synthetic_smtputf8_mime_test_cases":synthetic_run.testsRun,
            "synthetic_smtputf8_mime_test_skips":len(synthetic_run.skipped),
            "synthetic_smtputf8_7bit_dry_run_verified":True,
            "broker_parent_durable_ack_test_cases":parent_run.testsRun,
            "broker_parent_durable_ack_test_skips":len(parent_run.skipped),
            "broker_parent_independent_wal_ack_verified":True,
            "real_smtp_socketpair_protocol_cases":protocol_run.testsRun,
            "real_smtp_socketpair_protocol_skips":len(protocol_run.skipped),
            "real_smtp_socketpair_protocol_verified":True,
            "real_smtp_starttls_test_cases":tls_run.testsRun,
            "real_smtp_authenticated_tcp_test_cases":auth_run.testsRun,
            "real_smtp_original_signed_secret_lease_cases":vault_run.testsRun,
            "real_original_signed_host_aead_smtp_e2e_cases":integrated_run.testsRun,
            "real_original_source_signed_dsn_cases":dsn_run.testsRun,
            "real_original_source_signed_dsn_skips":len(dsn_run.skipped),
            "real_original_source_signed_dsn_no_replay_verified":True,
            "real_original_signed_host_aead_smtp_e2e_skips":len(integrated_run.skipped),
            "real_original_signed_host_aead_smtp_e2e_verified":True,
            "real_smtp_original_signed_secret_lease_skips":len(vault_run.skipped),
            "real_smtp_original_signed_secret_lease_wal_aead_verified":True,
            "real_smtp_authenticated_tcp_test_skips":len(auth_run.skipped),
            "real_smtp_authenticated_tcp_tls_only_verified":True,
            "real_smtp_starttls_test_skips":len(tls_run.skipped),
            "real_smtp_starttls_trust_and_post_ehlo_verified":True,
            "real_rust_wasmtime_self_test":True,
            "original_git_commit":source,
            "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-rollback-kernel-no-mail"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original rollback kernel process requires nonroot")
        loader=unittest.TestLoader()
        suite=loader.loadTestsFromName(
            "test_v10_core_legacy_rollback_process_gate."
            "RealRollbackKernelProcessAdmissionTests"
        )
        sink=StringIO()
        run=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        if not run.wasSuccessful() or run.testsRun!=16:
            failures=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in run.failures+run.errors
            })
            print("original rollback source/SQLite process methods denied: "
                  +",".join(failures[:30]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==16
                 and not run.skipped and not run.expectedFailures,
                 "durable original rollback process HMAC WAL tests denied")
        from v10_container_rollback_mail_egress_parent import (
            run_real_v9_rollback_kernel_process_fence,
        )
        report=run_real_v9_rollback_kernel_process_fence()
        _require(
            report["actual_readonly_original_rollback_os_processes"]==2
            and report["real_original_v9_scheduled_mail_worker_launches"]==0
            and report["real_kernel_ipv4_ipv6_and_unix_connect_denied"] is True
            and report["real_kernel_landlock_writes_outside_private_denied"] is True
            and report["original_legacy_auto_mail_refused_before_any_process_spawn"] is True
            and report["private_sqlite_full_sync_hmac_process_state_verified"] is True
            and report["second_distinct_kernel_child_actually_sigkilled"] is True
            and report["fresh_host_reopen_refuses_crashed_probe_restart"] is True
            and report["real_smtp_imap_transport_calls"]==0
            and report["production_ready"] is False
            and report["live_cutover_authorized"] is False,
            "original v9 rollback process kernel no-mail proof incomplete",
        )
        print(json.dumps({
            **report,
            "original_rollback_process_sqlite_test_cases":run.testsRun,
            "original_rollback_process_sqlite_skips":len(run.skipped),
            "real_rust_wasmtime_self_test":True,
            "original_git_commit":source,
            "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-owner-mail-preview"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "original source-pinned owner mail preview requires nonroot")
        loader=unittest.TestLoader()
        suite=unittest.TestSuite()
        suite.addTests(loader.loadTestsFromName(
            "test_v10_actual_original_mail_source_preview."
            "RealSourcePinnedOwnerMailPreviewTests"
        ))
        for method in (
            "test_real_asgi_owner_get_has_secure_browser_headers_no_mail_pii",
            "test_real_asgi_post_owner_signed_approval_then_real_old_send_exact_once",
        ):
            suite.addTests(loader.loadTestsFromName(
                "test_v10_actual_original_smtp_owner_browser."
                "ActualSignedCoreMailOwnerBrowserTests."+method
            ))
        sink=StringIO()
        run=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        if not run.wasSuccessful() or run.testsRun!=16:
            failed=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in run.failures+run.errors
            })
            print("original source-pinned mail safe preview denied: "
                  +",".join(failed[:30]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==16
                 and not run.skipped and not run.expectedFailures,
                 "authenticated original pinned scheduler safe preview denied")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-mail-safe-browser-preview.v1",
            "original_pinned_mail_preview_test_cases":run.testsRun,
            "original_pinned_mail_preview_skips":len(run.skipped),
            "real_original_v9_frozen_scheduler_inventory_verified":True,
            "real_original_rs256_core_asgi_wsgi_browser_verified":True,
            "original_owner_explicit_preview_post_only":True,
            "original_content_digest_before_preview_verified":True,
            "original_html_never_rendered_externally":True,
            "external_urls_hidden_before_http_bytes":True,
            "preview_event_cannot_approve_original_smtp":True,
            "real_mail_smtp_imap_network_calls":0,
            "user_v9_volume_mounted":False,
            "nonroot":True,
            "real_rust_wasmtime_self_test":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-owner-mail-browser"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original signed Core mail browser requires nonroot")
        loader=unittest.TestLoader()
        suite=unittest.TestSuite()
        suite.addTests(loader.loadTestsFromName(
            "test_v10_actual_original_smtp_owner_browser."
            "ActualSignedCoreMailOwnerBrowserTests"
        ))
        for name in (
            "test_v10_signed_wit_access_gateway."
            "VerifiedCoreAccessWitGatewayTests."
            "test_signed_access_router_shows_both_real_pages_from_one_auth_session",
            "test_v10_signed_wit_access_gateway."
            "VerifiedCoreAccessWitGatewayTests."
            "test_wrong_JWT_signature_scope_expiry_algorithm_and_missing_header_denied",
            "test_v10_core_asgi_assembly."
            "CoreASGIBridgeTests."
            "test_real_asgi_invalid_jwt_origin_host_and_http_cannot_write",
            "test_v10_core_asgi_assembly."
            "CoreASGIBridgeTests."
            "test_no_asgi_mount_without_exact_signed_core_pairing",
        ):
            suite.addTests(loader.loadTestsFromName(name))
        sink=StringIO()
        run=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        if not run.wasSuccessful() or run.testsRun!=19:
            # Print ONLY Python test method identifiers, never traceback or
            # original owner / recipient / signed JWT / host HMAC.
            failed=sorted({
                t.id().rsplit(".",1)[-1]
                for t,_ in run.failures+run.errors
            })
            print("original signed Core mail HTTP methods denied: "
                  +",".join(failed[:30]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==19
                 and not run.skipped and not run.expectedFailures,
                 "original signed ASGI/WSGI owner mail approval runtime denied")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-signed-core-scheduled-mail-webui.v1",
            "original_signed_owner_mail_browser_test_cases":run.testsRun,
            "original_signed_owner_mail_browser_skips":len(run.skipped),
            "real_signed_rs256_asgi_and_wsgi_owner_browser":True,
            "original_nine_service_source_pinned":True,
            "browser_same_session_hmac_csrf_and_job_claim":True,
            "real_original_v9_scheduled_mail_workflow_guarded":True,
            "browser_real_owner_revoke_denies_transport":True,
            "browser_nonowner_jwt_csrf_and_origin_refused":True,
            "real_mail_smtp_imap_network_calls":0,
            "user_v9_volume_mounted":False,
            "nonroot":True,
            "real_rust_wasmtime_self_test":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-authenticated-original-smtp-owner"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "real original RS256 owner approval and WAL requires nonroot")
        loader=unittest.TestLoader()
        suite=unittest.TestSuite()
        suite.addTests(loader.loadTestsFromName(
            "test_v10_authenticated_original_smtp_owner_consent."
            "RealRS256OwnerOriginalSMTPWALTests"
        ))
        for method in (
            "test_rs256_signature_cannot_be_forged",
            "test_alg_confusion_none_hs256_and_missing_kid",
            "test_local_revoke_blocks_replay_of_same_valid_signed_token",
        ):
            suite.addTests(loader.loadTestsFromName(
                "test_v10_access_jwt_auth.CloudflareAccessJWTTests."+method
            ))
        sink=StringIO()
        run=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        if not run.wasSuccessful() or run.testsRun!=20:
            # Only static, reviewed unittest METHOD NAMES may reach CI;
            # never print traceback, JWT, sender/recipient or source path.
            bad=sorted({
                test.id().rsplit(".",1)[-1]
                for test,_ in (run.failures+run.errors)
            })
            print("original authenticated mail denial methods: "
                  +",".join(bad[:30]),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==20
                 and not run.skipped and not run.expectedFailures,
                 "original signed Access owner session + atomic SMTP WAL source denied")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-rs256-original-mail-owner-atomic-wal.v1",
            "original_signed_owner_consent_test_cases":run.testsRun,
            "original_signed_owner_consent_skips":len(run.skipped),
            "real_rs256_access_jwt_owner_checked":True,
            "original_v9_owner_record_bound":True,
            "original_owner_hmac_sealed_in_same_smtp_wal":True,
            "original_revocation_and_smtp_arm_serialized":True,
            "no_boolean_only_smtp_arm_after_authenticated_mode":True,
            "actual_original_scheduled_mail_worker_exercised":True,
            "real_mail_smtp_imap_network_calls":0,
            "user_v9_volume_mounted":False,
            "nonroot":True,
            "real_rust_wasmtime_self_test":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-scheduled-smtp-worker"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original ScheduledEmailService must run nonroot in offline OCI")
        loader=unittest.TestLoader()
        suite=unittest.TestSuite()
        suite.addTests(loader.loadTestsFromName(
            "test_v10_actual_original_scheduled_mail_journal_dispatch."
            "OriginalV9ActuallyGuardedSchedulerSMTPTests"
        ))
        for method in (
            "test_due_sends_once_without_second_approval",
            "test_crash_after_claim_does_not_replay",
            "test_smtp_exception_is_terminal_without_retries",
            "test_worker_race_claim_is_atomic",
        ):
            suite.addTests(loader.loadTestsFromName(
                "test_scheduled_email_v98919.ScheduledEmailTests."+method
            ))
        sink=StringIO()
        run=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        if not run.wasSuccessful() or run.testsRun!=30:
            # Never stream fixture emails, recipient, job/source identities,
            # credential-bearing exception strings or full traceback.
            failed=sorted({case.id().rsplit(".",1)[-1]
                for case,_ in run.failures+run.errors})
            print("original cross-WAL SMTP triage failure cases "+
                  ",".join(failed[:10]),file=sys.stderr,flush=True)
            print("original cross-WAL SMTP CI test count "+
                  str(run.testsRun),file=sys.stderr,flush=True)
            for _,trace in run.failures+run.errors:
                for line in trace.splitlines():
                    matched=__import__("re").search(
                        r'File "/opt/postmaster/(tests/test_v10_actual_original_scheduled_mail_journal_dispatch.py|scripts/v10_original_smtp_cross_wal_startup_review.py|src/postmaster/core_v10_smtp_handoff_journal.py)", line ([0-9]+), in ([A-Za-z0-9_]+)',
                        line,
                    )
                    if matched:
                        print("original cross-WAL failure source "+
                              matched.group(1).rsplit("/",1)[-1]+":"+
                              matched.group(2)+" "+
                              matched.group(3),file=sys.stderr,flush=True)
        _require(run.wasSuccessful() and run.testsRun==30
                 and not run.skipped and not run.expectedFailures,
                 "original original-source SMTP worker plus six cross-WAL startup triage tests refused")
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-scheduled-smtp-transport-fence.v1",
            "original_real_scheduler_and_smtp_adapter_test_cases":run.testsRun,
            "original_real_cross_wal_startup_review_cases":6,
            "original_ambiguous_smtp_auto_replay_allowed":False,
            "original_real_scheduler_and_smtp_adapter_skips":len(run.skipped),
            "actual_v9_scheduled_email_service_process_once_exercised":True,
            "real_v10_full_wal_handoff_before_fake_smtp_verified":True,
            "original_pinned_nine_service_source_verified":True,
            "actual_legacy_v9_scheduling_regression_preserved":True,
            "real_mail_smtp_imap_network_calls":0,
            "user_v9_volume_mounted":False,
            "nonroot":True,
            "real_rust_wasmtime_self_test":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-durable-smtp-tests"]:
        from io import StringIO
        _require(os.geteuid()==65532,
                 "actual original durable SMTP nonroot fixture UID required")
        suite=unittest.TestSuite()
        loader=unittest.TestLoader()
        suite.addTests(loader.loadTestsFromName(
            "test_v10_core_durable_smtp_handoff_journal."
            "DurableOriginalSMTPHandoffJournalTests"
        ))
        suite.addTests(loader.loadTestsFromName(
            "test_v10_durable_smtp_original_nine_source."
            "OriginalV9NineServiceDurableSMTPHandoffTests"
        ))
        suite.addTests(loader.loadTestsFromName(
            "test_v10_core_smtp_rollback_mail_fence."
            "OriginalV9RollbackSMTPQuarantineTests"
        ))
        sink=StringIO()
        run=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        _require(
            run.wasSuccessful() and run.testsRun==38
            and not run.skipped and not run.expectedFailures,
            "original durable SMTP WAL original-nine-service suite failed closed",
        )
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-durable-smtp-tests.v1",
            "durable_smtp_original_nine_service_test_cases":run.testsRun,
            "durable_smtp_original_nine_service_skips":len(run.skipped),
            "real_cross_process_sqlite_wal_competition_verified":True,
            "real_sigkill_after_durable_commit_verified":True,
            "source_pinned_original_v9_reliability_verified":True,
            "original_v9_rollback_mail_autonomous_replay_denied":True,
            "real_smtp_imap_transport_calls":0,
            "old_user_volume_mounted":False,
            "nonroot":True,
            "python":sys.version.split()[0],
            "real_rust_wasmtime_self_test":True,
            "production_ready":False,"live_cutover_authorized":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if len(sys.argv)==2 and sys.argv[1] in (
        "--ci-smtp-journal-seed","--ci-smtp-journal-kill",
        "--ci-smtp-journal-reopen","--ci-smtp-journal-review",
        "--ci-smtp-journal-final",
    ):
        from v10_container_durable_smtp_handoff_probe import (
            run_actual_durable_smtp_handoff,
        )
        phase=sys.argv[1].removeprefix("--ci-smtp-journal-")
        report=run_actual_durable_smtp_handoff(phase)
        # kill phase has printed one complete receipt and must have been
        # terminated by REAL SIGKILL before the function ever returns.
        _require(
            phase!="kill"
            and report["real_smtp_imap_calls"]==0
            and report["production_ready"] is False
            and report["live_cutover_authorized"] is False,
            "original durable SMTP pretransport process unexpectedly resumed",
        )
        print(json.dumps({**report,
            "original_git_commit":source,
            "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
            "nonroot":True,
            "real_rust_wasmtime_self_test":True,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-synthetic-migration"]:
        from v10_container_migration_probe import run_synthetic_original_v9_migration_rehearsal
        result=run_synthetic_original_v9_migration_rehearsal()
        _require(result["original_test_cases_run"]>=70,"original v9 migration gate unproven")
        report={
            **result,
            "original_git_commit":source,
            "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
            "network":"none",
            "nonroot":True,
            "read_only_rootfs_required":True,
            "real_rust_wasmtime_self_test":True,
            "python":sys.version.split()[0],
        }
        print(json.dumps(report,sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-supervised-services"]:
        from v10_container_supervisor_probe import run_original_eight_service_supervision
        result=run_original_eight_service_supervision()
        _require(result["original_service_count"]==8 and result["isolated_child_processes"]==3,
                 "independent original eight-service supervisor unproven")
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,
             "read_only_rootfs_required":True,
             "python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-supervised-kernel"]:
        from v10_container_kernel_supervisor_probe import run_original_kernel_fenced_eight_service_core
        result=run_original_kernel_fenced_eight_service_core()
        _require(result["kernel_fence_attached_to_live_service"] is True
                 and result["original_service_count"]==8
                 and result["isolated_child_processes"]==3,
                 "independent original Linux seccomp/Landlock Core proof failed")
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,
             "read_only_rootfs_required":True,
             "python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-signed-plugin-full-chain"]:
        from v10_container_signed_plugin_full_chain import run_original_signed_plugin_full_chain
        result=run_original_signed_plugin_full_chain()
        _require(result["actual_cases_run"]==125
                 and result["actual_cases_skipped"]==0
                 and result["real_original_ed25519_signed_wasmtime_wit"] is True,
                 "unmodified original 125-case signed Wasmtime/Core full chain unproven")
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,
             "read_only_rootfs_required":True,
             "python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if len(sys.argv)==2 and sys.argv[1] in (
        "--ci-persistent-v9-seed","--ci-persistent-v10-stage",
        "--ci-persistent-v9-reopen","--ci-persistent-stage-tamper",
        "--ci-persistent-fresh",
    ):
        from v10_container_cross_restart_rehearsal import run_original_cross_container_rehearsal
        phase=sys.argv[1].removeprefix("--ci-persistent-")
        result=run_original_cross_container_rehearsal(phase)
        _require(result["production_ready"] is False
                 and result["live_cutover_authorized"] is False
                 and result["actual_customer_v9_data_loaded"] is False,
                 "new OCI cross-container synthetic state proof cannot enable production")
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,
             "python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-real-loopback-https"]:
        from v10_container_real_loopback_tls_core import run_original_real_loopback_tls_core
        result=run_original_real_loopback_tls_core()
        _require(result["actual_independent_https_listener_lifecycles"]==3
                 and result["original_mcp_read_authorized_200"] is True
                 and result["original_scheduler_tamper_network_http_503"] is True
                 and result["actual_smtp_send_calls"]==0,
                 "genuine source original eight-service HTTPS/MCP integration unproven")
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,
             "python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-signed-catalog-mcp-sdk"]:
        from v10_container_signed_catalog_sdk_probe import run_original_real_progressive_mcp_sdk
        result=run_original_real_progressive_mcp_sdk()
        _require(result["real_original_mcp_sdk_test_cases"]==12
                 and result["real_original_mcp_sdk_test_skips"]==0
                 and result["original_revoked_access_session_denied"] is True
                 and result["actual_original_rust_wasmtime_signed_guest_invocations_in_this_gate"]==0,
                 "unmodified original signed WIT MCP SDK authorization gate unproven")
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,
             "python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-actual-mcp-signed-wasmtime"]:
        from v10_container_actual_mcp_signed_wasmtime_probe import run_original_signed_mcp_through_real_wasmtime
        result=run_original_signed_mcp_through_real_wasmtime()
        _require(
            result["actual_original_signed_mcp_rust_wasmtime_sdk_test_cases"]==6
            and result["actual_original_signed_mcp_rust_wasmtime_sdk_skips"]==0
            and result["exact_signed_jwt_actor_across_original_mcp_core_wit_and_rust"] is True
            and result["actual_mcp_tool_invoke_returns_original_core_verified_guest_score"]==2297
            and result["live_cutover_authorized"] is False,
            "original SDK signed JWT to real Rust/Wasmtime guest integration failed",
        )
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,"python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-real-tls-mcp-signed-wasmtime"]:
        from v10_container_real_tls_mcp_signed_wasmtime_probe import (
            run_original_real_tls_mcp_signed_wasmtime,
        )
        result=run_original_real_tls_mcp_signed_wasmtime()
        _require(
            result["real_tls_signed_mcp_rust_guest_test_cases"]==3
            and result["real_tls_signed_mcp_rust_guest_skips"]==0
            and result["actual_loopback_https_tcp_and_uvicorn_lifespan"] is True
            and result["actual_tls_mcp_signed_guest_score"]==2297
            and result["cached_mcp_descriptor_rejected_after_owner_revocation"] is True
            and result["original_jwt_logout_rejected_over_real_tls"] is True
            and result["external_network_enabled"] is False
            and result["live_cutover_authorized"] is False,
            "original trusted real HTTPS MCP JWT to Rust Wasmtime guest unproven",
        )
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,"python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-original-smtp-replay"]:
        from io import StringIO
        _require(os.geteuid()==65532,"strict nonroot original SMTP replay CI UID required")
        suite=unittest.TestSuite()
        loader=unittest.TestLoader()
        suite.addTests(loader.loadTestsFromName(
            "test_v10_original_smtp_replay_fence.OriginalV9DualSMTPReplayFenceTests"
        ))
        for method in (
            "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores",
            "test_unified_cli_requires_ninth_service_and_implies_every_prior_store",
            "test_original_pending_smtp_sent_attempt_cannot_be_requeued_after_repin",
            "test_original_pending_smtp_submitted_attempt_is_uncertain_not_requeued",
            "test_original_pending_mail_new_unsubscribe_blocks_strict_migration",
            "test_strict_original_cross_ledger_proof_never_exports_recipient_data",
        ):
            suite.addTests(loader.loadTestsFromName(
                "test_v10_manifest_pinned_nine_service_preflight."
                "FullyPinnedOriginalNineServiceMailPreflightTests."+method
            ))
        # Never echo any traceback, account, envelope recipient or staged
        # source path. A single token-free bounded JSON receipt is enough.
        sink=StringIO()
        result=unittest.TextTestRunner(stream=sink,verbosity=0).run(suite)
        _require(
            result.wasSuccessful() and result.testsRun==26
            and not result.skipped and not result.expectedFailures,
            "original SMTP scheduler/reliability replay gate denied or incomplete",
        )
        print(json.dumps({
            "kind":"postmaster.v10.preproduction.ci-only-original-smtp-cross-ledger.v1",
            "original_git_commit":source,
            "original_v9_replay_cross_ledger_test_cases":result.testsRun,
            "original_v9_replay_cross_ledger_skips":len(result.skipped),
            "actual_original_reliability_store_and_scheduler_tested":True,
            "source_pinned_v3_original_and_stage_verified":True,
            "original_pending_smtp_attempt_and_sent_replays_denied":True,
            "original_later_suppressions_block_pending_smtp":True,
            "original_live_smtp_imap_calls":0,
            "old_user_volume_mounted":False,
            "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
            "real_rust_wasmtime_self_test":True,
            "nonroot":True,"python":sys.version.split()[0],
            "production_ready":False,"live_cutover_authorized":False,
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    if sys.argv[1:] == ["--ci-watchdog-real-https"]:
        from v10_container_supervised_https_watchdog import (
            run_original_watchdog_real_https,
        )
        result=run_original_watchdog_real_https()
        _require(
            result["real_distinct_original_core_processes"]==4
            and result["real_parent_verified_https_mcp_rechecks"]==12
            and result["original_watchdog_saw_real_sigkill_and_closed_listener"] is True
            and result["synthetic_scheduler_corruption_fenced_actual_https_503"] is True
            and result["real_mail_smtp_imap_calls"]==0
            and result["production_ready"] is False
            and result["live_cutover_authorized"] is False,
            "original supervised real HTTPS Core crash/restart proof unavailable",
        )
        print(json.dumps({**result,
             "original_git_commit":source,
             "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
             "real_rust_wasmtime_self_test":True,
             "nonroot":True,"python":sys.version.split()[0],
        },sort_keys=True,ensure_ascii=True),flush=True)
        return
    _synthetic_core_lifespan_and_runner()
    print(json.dumps({
        "kind":"postmaster.v10.preproduction.ci-only-first-python-rust-boot.v1",
        "original_git_commit":source,
        "offline_python_lock_sha256":hashlib.sha256(_LOCK.read_bytes()).hexdigest(),
        "python":sys.version.split()[0],
        "real_original_v10_core_asgi_lifespan":True,
        "real_sdk_mcp_file_tool":True,
        "real_rust_wasmtime_self_test":True,
        "real_unix_ipc_broker_probe":True,
        "test_count":len(_TESTS),
        "network":"none",
        "nonroot":True,
        "read_only_rootfs_required":True,
        "smtp_imap_accounts_absent":True,
        "container_base_manifest_sha256_pinned":True,
        "full_v10_daemon_operational":False,
        "v9_migration_tested":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    },sort_keys=True,ensure_ascii=True),flush=True)


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        # Never echo passwords, host environment, user-provided original paths.
        print("v10 isolated CI candidate denied: "+type(exc).__name__+": "+str(exc),
              file=sys.stderr,flush=True)
        sys.exit(71)
