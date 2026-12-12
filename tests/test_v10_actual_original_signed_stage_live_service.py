"""Actual immutable signed stage -> sustained original Core-parent Runner watch.

ALL test inputs are ephemeral, yet original 9-service DATA+CODE, encrypted
keys, SQLite/WAL, SMTP held Core journal, rollback and signed archive are
really committed and re-read. Core HTTPS/JWT/MCP and Rust Wasmtime are actual
compiled first-party sources and Linux processes, not receipt mocks.

Important: the active Core still uses a SEPARATELY constructed disposable
source-backed read-only database, not the staged installation as its DB.
The new guard is a lifecycle trust/fencing bridge, NOT production startup.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import tempfile
import unittest

from test_v10_actual_original_signed_install_bridge import (
    ActualOriginalOfflineInstallSignedSourceBridgeTests,
)
from test_v10_actual_original_core_runner_service_lifetime import (
    RealOriginalCoreRunnerLongLivedServiceTests,
)
from postmaster.core_v10_service_lifetime import (
    OriginalV10CoreRunnerServiceLifetime,
)
from v10_original_complete_offline_install_workflow import (
    complete_original_v10_offline_install,
)
from v10_original_signed_stage_runtime_guard import (
    OriginalV10SignedStageCoreRuntimeGuard,
    V10OriginalSignedStageRuntimeDenied,
)
from v10_original_stage_sqlite_core_mount import (
    V10OriginalStageDataMountDenied,
    open_original_migrated_eight_sqlite_in_core,
    _identity,
)


class RealOriginalSignedOfflineStageLongLivedServiceTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("signed source/real sustained Core pairing requires nonroot OCI")
        signed=ActualOriginalOfflineInstallSignedSourceBridgeTests(
            "test_real_original_nine_service_upgrade_and_smtp_held_bind_signed_source"
        )
        signed.setUp()
        self.addCleanup(signed.doCleanups)
        core=RealOriginalCoreRunnerLongLivedServiceTests(
            "test_true_long_lived_signed_https_mcp_service_until_host_shutdown"
        )
        core.setUp()
        self.addCleanup(core.doCleanups)
        self.signed=signed
        self.core=core
        self.mode="upgrade"
        self.signed.base.call()
        self.signed.base.assert_original_untouched()

    def guard(self,*,mode=None,preview=None,stage=None,optin=True):
        mode=mode or self.mode
        runtime=self.core.lifetime()
        return OriginalV10SignedStageCoreRuntimeGuard(
            runtime=runtime,
            preview_parameters=self.signed.inputs(mode) if preview is None else preview,
            offline_install_parameters=self.signed.stage(mode) if stage is None else stage,
            monitoring_interval_seconds=0.07,
            explicit_development_opt_in=optin,
        ),runtime

    def assert_no_send(self,runtime):
        self.core.assert_reaped(runtime)
        self.signed.base.assert_original_untouched()
        self.assertEqual(self.core.fixture.fixture.client.send_calls,0)

    def test_real_original_nine_service_upgrade_held_smtp_then_https_mcp_lifetime(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),60)
            self.assertTrue(runtime._supervisor.child_pid>1)
            await self.core.fixture.original.actual_https(port)
            self.assertFalse(running.done())
            self.assertEqual(guard.phase,"starting")
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,70)
            self.assertEqual(receipt["install_mode"],"upgrade")
            self.assertTrue(receipt["original_v9_data_code_rollback_verified"])
            self.assertEqual(receipt["original_smtp_core_wal_jobs_held"],1)
            self.assertTrue(receipt["original_https_mcp_and_rust_service_served_and_stopped"])
            self.assertFalse(receipt["actual_core_datastores_mounted_from_staged_install"])
            self.assertFalse(receipt["portainer_stack_modified"])
            self.assertFalse(receipt["mail_egress_or_scheduler_activated"])
            self.assertFalse(receipt["production_ready"])
            self.assertFalse(receipt["live_cutover_authorized"])
            await guard.wait_until_stopped()
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_real_fresh_install_staged_without_original_v9_volume_can_guard_core(self):
        complete_original_v10_offline_install(
            self.signed.base.workspace,"signed-fresh",mode="fresh",
            candidate_environment=self.signed.base.candidate_env,
            runtime_uid=os.geteuid(),
            admission_host_key=self.signed.base.key,
        )
        async def run():
            guard,runtime=self.guard(mode="fresh")
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),60)
            await self.core.fixture.original.actual_https(port)
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,70)
            self.assertEqual(receipt["install_mode"],"fresh")
            self.assertEqual(receipt["original_smtp_core_wal_jobs_held"],0)
            self.assertFalse(receipt["original_v9_data_code_rollback_verified"])
            self.assertFalse(receipt["production_ready"])
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_signature_archive_tamper_before_start_denied_without_runner_or_https(self):
        self.signed.archive.write_bytes(b"after signature archive altered")
        async def run():
            guard,runtime=self.guard()
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await guard.serve()
            self.assertEqual(guard.phase,"stopped")
            self.assertIsNone(runtime._supervisor.child_pid)
            self.assertIsNone(runtime._supervisor.bound_port)
            self.assertEqual(runtime.phase,"unstarted")
        asyncio.run(run())
        self.signed.base.assert_original_untouched()

    def test_invalid_original_private_candidate_secrets_denied_before_runner(self):
        original=self.signed.base.candidate_env.read_bytes()
        self.assertIn(b"MAIL_PASSWORD=dummy-private-never-log",original)
        self.signed.base.candidate_env.write_bytes(original.replace(
            b"MAIL_PASSWORD=dummy-private-never-log",
            b"MAIL_PASSWORD=synthetic-bad-value",
        ))
        async def run():
            guard,runtime=self.guard()
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await guard.serve()
            self.assertIsNone(runtime._supervisor.child_pid)
            self.assertIsNone(runtime._supervisor.bound_port)
        asyncio.run(run())
        self.signed.base.assert_original_untouched()

    def test_actual_signed_oci_archive_change_while_https_live_fences_rust(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),60)
            await self.core.fixture.original.actual_https(port)
            self.signed.archive.write_bytes(b"operator signed OCI changed after HTTPS")
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(running,70)
            self.assertTrue(guard.stage_failed_closed)
            self.assertTrue(runtime._supervisor.failed_closed)
            await guard.wait_until_stopped()
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_original_migrated_scheduler_bytes_change_while_live_fences_core(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),60)
            await self.core.fixture.original.actual_https(port)
            stage_root=self.signed.base.paths()[0]
            target=stage_root/"data"/"scheduler.db"
            with target.open("ab") as out:
                out.write(b"altered-signed-stage-original-scheduler")
                out.flush()
                os.fsync(out.fileno())
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(running,70)
            self.assertTrue(guard.stage_failed_closed)
            self.assertTrue(runtime._supervisor.failed_closed)
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_absent_optin_and_duplicate_lifetime_restart_refuse_without_mail(self):
        with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
            self.guard(optin=False)
        async def run():
            guard,runtime=self.guard()
            task=asyncio.create_task(guard.serve())
            await asyncio.wait_for(runtime.wait_until_ready(),60)
            runtime.request_shutdown_by_host("operator")
            await asyncio.wait_for(task,70)
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await guard.serve()
            self.assert_no_send(runtime)
        asyncio.run(run())


    def test_internal_stage_observer_crash_itself_fences_real_https_and_rust(self):
        async def run():
            guard,runtime=self.guard()
            async def accidentally_dead_watch(service_task):
                # Simulate the verifier thread supervisor itself raising,
                # independently from any staged source or signed archive
                # change. An unobserved background task MUST NOT leave
                # authenticated HTTPS running forever.
                while runtime.phase!="live" and not service_task.done():
                    await asyncio.sleep(0.01)
                raise RuntimeError("synthetic original stage observer failure")
            guard._watch=accidentally_dead_watch
            running=asyncio.create_task(guard.serve())
            await asyncio.wait_for(runtime.wait_until_ready(),60)
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(running,70)
            self.assertTrue(guard.stage_failed_closed)
            self.assertTrue(runtime._supervisor.failed_closed)
            self.assert_no_send(runtime)
        asyncio.run(run())


    def test_real_original_eight_sqlite_opened_in_same_core_host_before_mcp(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),90)
            mounted=guard.original_migrated_sqlite_mount
            self.assertIsNotNone(mounted)
            self.assertTrue(mounted.open)
            self.assertEqual(len(mounted.names),8)
            self.assertEqual(set(mounted.names),{
                "files","scheduler","analytics","mail_accounts",
                "knowledge","mailbox_cache","contacts","tracking_approvals",
            })
            report=mounted.audit_by_core()
            self.assertEqual(report["actual_migrated_sqlite_connections_open"],8)
            self.assertGreaterEqual(report["original_sqlite_schema_tables_opened"],8)
            self.assertTrue(report["actual_sqlite_opened_in_same_core_process"])
            self.assertFalse(report["core_application_services_bound_to_these_connections"])
            self.assertFalse(report["production_ready"])
            self.assertGreaterEqual(
                report["original_source_scheduler_email_rows_readonly_observed"],1,
            )
            # This request goes through original signed HTTPS/JWT/MCP;
            # DB handles belong to the same Core but are not yet the app.
            await self.core.fixture.original.actual_https(port)
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,90)
            self.assertEqual(
                receipt["original_eight_staged_sqlite_connections_opened_in_same_core_process"],
                8,
            )
            self.assertFalse(receipt["app_services_bound_to_real_migrated_sqlite_connections"])
            self.assertFalse(receipt["actual_core_datastores_mounted_from_staged_install"])
            self.assertFalse(mounted.open)
            with self.assertRaises(V10OriginalStageDataMountDenied):
                mounted.audit_by_core()
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_real_fresh_install_has_no_legacy_sqlite_mounts(self):
        complete_original_v10_offline_install(
            self.signed.base.workspace,"signed-fresh",mode="fresh",
            candidate_environment=self.signed.base.candidate_env,
            runtime_uid=os.geteuid(),admission_host_key=self.signed.base.key,
        )
        async def run():
            guard,runtime=self.guard(mode="fresh")
            running=asyncio.create_task(guard.serve())
            await asyncio.wait_for(runtime.wait_until_ready(),90)
            self.assertIsNone(guard.original_migrated_sqlite_mount)
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,90)
            self.assertEqual(receipt["install_mode"],"fresh")
            self.assertEqual(
                receipt["original_eight_staged_sqlite_connections_opened_in_same_core_process"],0,
            )
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_actual_eight_original_sqlite_source_refuses_filename_hardlink(self):
        stage=self.signed.base.paths()[0]
        target=stage/"data"/"scheduler.db"
        alias=stage/"data"/"unreviewed-scheduler-hardlink.alias"
        os.link(target,alias)
        with self.assertRaises(V10OriginalStageDataMountDenied):
            open_original_migrated_eight_sqlite_in_core(
                offline_install_parameters=self.signed.stage("upgrade"),
                explicit_readonly_core_opt_in=True,
            )
        self.assert_no_send_before_start()

    def test_original_stage_sqlite_mount_refuses_preexisting_wal_sidecar(self):
        target=self.signed.base.paths()[0]/"data"/"scheduler.db-wal"
        # An uncheckpointed WAL might contain rows invisible to immutable
        # SQLite readers; never silently view a stale main DB.
        target.write_bytes(b"synthetic untrusted WAL")
        with self.assertRaises(V10OriginalStageDataMountDenied):
            open_original_migrated_eight_sqlite_in_core(
                offline_install_parameters=self.signed.stage("upgrade"),
                explicit_readonly_core_opt_in=True,
            )
        self.assert_no_send_before_start()

    def test_actual_original_core_mount_is_not_allowed_without_developer_optin(self):
        with self.assertRaises(V10OriginalStageDataMountDenied):
            open_original_migrated_eight_sqlite_in_core(
                offline_install_parameters=self.signed.stage("upgrade"),
                explicit_readonly_core_opt_in=False,
            )
        self.assert_no_send_before_start()

    def test_actual_stage_inode_swap_while_core_https_live_reaps_runner(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            await asyncio.wait_for(runtime.wait_until_ready(),90)
            mount=guard.original_migrated_sqlite_mount
            self.assertIsNotNone(mount)
            target=self.signed.base.paths()[0]/"data"/"scheduler.db"
            replacement=target.with_name("scheduler-swapped.original")
            os.rename(target,replacement)
            # Even replacing with identical bytes would differ in inode
            # identity, and the original signed stage no longer matches.
            target.write_bytes(replacement.read_bytes())
            target.chmod(0o600)
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(running,90)
            self.assertTrue(guard.stage_failed_closed)
            self.assertTrue(runtime._supervisor.failed_closed)
            self.assertFalse(mount.open)
            self.assert_no_send(runtime)
        asyncio.run(run())

    def assert_no_send_before_start(self):
        self.assertEqual(self.core.fixture.fixture.client.send_calls,0)
        self.signed.base.assert_original_untouched()
        self.assertIsNone(self.core.fixture.fixture.service._thread)
        self.assertIsNone(self.core.fixture.fixture.scheduler._thread)

    def test_exact_legacy_readable_file_mode_is_safe_under_private_stage_root(self):
        # Original V3 backup faithfully preserves SQLite 0644 files;
        # private 0700 stage ancestors deny all outside traversal.
        path=self.signed.base.workspace/"private-legacy-0644.sqlite"
        path.write_bytes(b"synthetic-original-v9-sqlite-test"*32)
        path.chmod(0o644)
        self.assertEqual(len(_identity(path)),8)
        self.assert_no_send_before_start()

    def test_original_sqlite_writable_by_others_is_refused_even_under_private_root(self):
        path=self.signed.base.workspace/"dangerous-legacy-0666.sqlite"
        path.write_bytes(b"synthetic-original-v9-sqlite-test"*32)
        path.chmod(0o666)
        with self.assertRaises(V10OriginalStageDataMountDenied):
            _identity(path)
        self.assert_no_send_before_start()



if __name__=="__main__":
    unittest.main()
