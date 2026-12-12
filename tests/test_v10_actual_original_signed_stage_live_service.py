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
import subprocess
import sys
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
from v10_original_core_no_live_fork_gate import (
    OriginalV10CoreNoLiveForkGuard,
    OriginalV10LiveSQLiteForkDenied,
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
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
    OriginalV10MigratedCoreFileReadiness,
    V10OriginalMountedFileStoreDenied,
    create_original_migrated_file_signed_core_app,
)
from v10_original_migrated_knowledge_core_binding import (
    V10OriginalStagedKnowledgeDenied,
    OriginalV10MigratedKnowledgeReadiness,
    bind_real_original_migrated_knowledge_to_core,
)

from v10_original_eight_service_strict_core_assembly import (
    V10OriginalEightStoreCoreAssemblyDenied,
    assemble_original_eight_service_readonly_core,
)
from v10_original_migrated_contacts_approvals_core_binding import (
    OriginalV10MigratedReadOnlyContactBook,
    OriginalV10MigratedReadOnlyTrackingApprovalStore,
    bind_original_migrated_contacts_and_approvals_to_core,
)
from v10_original_migrated_mail_account_core_binding import (
    OriginalV10MigratedReadOnlyMailAccountStore,
    bind_original_migrated_mail_account_metadata_to_core,
)
from v10_original_migrated_scheduler_core_binding import (
    OriginalV10MigratedReadOnlySchedulerEngine,
    bind_original_migrated_scheduler_to_core,
)
from v10_original_migrated_mailbox_analytics_core_binding import (
    V10OriginalMigratedReadModelDenied,
    OriginalV10MigratedReadOnlyMailboxCacheStore,
    OriginalV10MigratedReadOnlyEmailAnalyticsStore,
    bind_original_migrated_mailbox_and_analytics_to_core,
)
from postmaster.core_v10_service_lifetime import OriginalV10CoreRunnerServiceLifetime
import base64
import hashlib
import json
import ssl
import httpx
import sqlite3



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



    def mounted_real_file_store(self):
        params=self.signed.stage("upgrade")
        mount=open_original_migrated_eight_sqlite_in_core(
            offline_install_parameters=params,
            explicit_readonly_core_opt_in=True,
        )
        self.addCleanup(mount.close)
        real=self.core.fixture.fixture
        base=real.knowledge.original.original
        # The JWT/authority/Scheduler/Knowledge/Tracking fixtures are
        # source-backed but independent of the migrated candidate; ONLY
        # the FileStore service is newly linked to this actual v9 stage.
        settings=base.base.store._settings
        store=OriginalV10MigratedCoreReadOnlyFileStore(
            mount=mount,
            offline_install_parameters=params,
            host_system_settings=settings,
            explicit_development_opt_in=True,
        )
        return store,mount,real,base

    def signed_migrated_file_store_app(self,store,real,base,knowledge=None,mail_read_model=None,scheduler=None,accounts=None,contacts_approvals=None):
        gateway=base.fixture.new_gateway(
            settings=store._settings,
            file_store_status=store.status,
            file_upload=store,
        )
        return create_original_migrated_file_signed_core_app(
            mounted_file_store=store,
            access_bridge=base.fixture.bridge,
            signed_gateway=gateway,
            public_host=gateway._host,
            signed_access_assertion_by_host=base.fixture.token,
            verified_broker_by_host=real.knowledge.original.broker_policy,
            verified_knowledge_by_host=(
                knowledge.readiness if knowledge is not None
                else real.knowledge.knowledge_policy
            ),
            verified_operational_by_host=real.op,
            verified_mail_read_model_by_host=mail_read_model,
            verified_scheduler_by_host=scheduler,
            verified_mail_accounts_by_host=accounts,
            verified_contacts_approvals_by_host=contacts_approvals,
            explicit_development_opt_in=True,
        )

    def test_real_migrated_file_store_reuses_first_party_info_list_read_and_bytes(self):
        store,mount,_,_=self.mounted_real_file_store()
        proof=store.prove_migrated_original_source()
        self.assertTrue(proof["actual_first_party_file_store_bound_to_migrated_database"])
        self.assertTrue(proof["all_original_blobs_sha256_reverified"])
        self.assertFalse(proof["all_other_core_services_bound_to_migrated_stage"])
        with store._conn(read_only=True) as db:
            rows=db.execute(
                "SELECT id,owner_id,project_id,sha256,size_bytes FROM stored_files ORDER BY id"
            ).fetchall()
        self.assertGreaterEqual(len(rows),1)
        self.assertEqual(len(rows),proof["actual_original_migrated_file_store_rows"])
        for row in rows:
            info=store.get_info(row["id"])
            self.assertEqual(info["sha256"],row["sha256"])
            self.assertEqual(info["owner_id"],row["owner_id"])
            listed=store.list_files(
                owner_id=row["owner_id"],project_id=row["project_id"],
            )
            self.assertIn(row["id"],[item["id"] for item in listed])
            info_again,payload=store.raw_bytes(row["id"])
            self.assertEqual(info_again["sha256"],hashlib.sha256(payload).hexdigest())
            self.assertEqual(len(payload),row["size_bytes"])
            self.assertEqual(base64.b64decode(
                store.read_base64(row["id"])["content_base64"]
            ),payload)
        self.assertTrue(mount.open)
        self.assert_no_send_before_start()

    def test_migrated_file_store_all_original_mutations_denied_before_any_write(self):
        store,_,_,_=self.mounted_real_file_store()
        row=store.list_files(limit=1)[0]
        before=hashlib.sha256(
            Path(store.db_path).read_bytes()
        ).digest()
        for call in (
            lambda:store.save_bytes(
                owner_id=row["owner_id"],filename="danger.txt",data=b"no send",
            ),
            lambda:store.save_text(
                owner_id=row["owner_id"],filename="bad.txt",content="denied",
            ),
            lambda:store.save_base64(
                owner_id=row["owner_id"],filename="bad.txt",
                content_base64=base64.b64encode(b"denied").decode(),
            ),
            lambda:store.update_metadata(row["id"],filename="changed.bin"),
            lambda:store.delete(row["id"]),
            lambda:store._conn(read_only=False),
        ):
            with self.assertRaises(V10OriginalMountedFileStoreDenied):
                call()
        self.assertEqual(hashlib.sha256(
            Path(store.db_path).read_bytes()
        ).digest(),before)
        self.assertEqual(store.status()["read_only"],True)
        self.assertNotIn(str(self.signed.base.workspace),str(store.status()))
        self.assert_no_send_before_start()

    def test_unsafe_stage_or_missing_explicit_opt_in_cannot_create_file_service(self):
        mount=open_original_migrated_eight_sqlite_in_core(
            offline_install_parameters=self.signed.stage("upgrade"),
            explicit_readonly_core_opt_in=True,
        )
        self.addCleanup(mount.close)
        settings=self.core.fixture.fixture.knowledge.original.original.base.store._settings
        with self.assertRaises(V10OriginalMountedFileStoreDenied):
            OriginalV10MigratedCoreReadOnlyFileStore(
                mount=mount,offline_install_parameters=self.signed.stage("upgrade"),
                host_system_settings=settings,
                explicit_development_opt_in=False,
            )
        mount.close()
        with self.assertRaises(V10OriginalMountedFileStoreDenied):
            OriginalV10MigratedCoreReadOnlyFileStore(
                mount=mount,offline_install_parameters=self.signed.stage("upgrade"),
                host_system_settings=settings,
                explicit_development_opt_in=True,
            )
        self.assert_no_send_before_start()

    def test_mounted_file_store_detects_original_blob_tamper_no_new_metadata(self):
        store,_,_,_=self.mounted_real_file_store()
        row=store.list_files(limit=1)[0]
        path=store._blob_path(row["sha256"])
        path.write_bytes(b"synthetic tampered original source blob")
        with self.assertRaises(V10OriginalMountedFileStoreDenied):
            store.prove_migrated_original_source()
        self.assert_no_send_before_start()

    def test_real_original_migrated_file_store_is_own_sdk_tool_over_https_rust(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            app=self.signed_migrated_file_store_app(store,real,base)
            self.assertIs(app.state.v10_core_files._store,store)
            self.assertIs(app.state.v10_signed_browser.store,store)
            self.assertIsInstance(
                app.state.v10_live_readiness_policy,
                OriginalV10MigratedCoreFileReadiness,
            )
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            self.assertTrue(service._supervisor.child_pid>1)
            self.assertEqual(
                app.state.v10_core_live_readiness_receipt.service_count,8,
            )
            self.assertTrue(
                app.state.v10_live_readiness_policy.active,
            )
            trust=ssl.create_default_context(cafile=str(self.core.fixture.original.ca))
            trust.check_hostname=True
            headers={**self.core.fixture.fixture.headers,
                     "Host":app.state.v10_signed_browser.public_host}
            async with httpx.AsyncClient(
                verify=trust,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(12.0),
            ) as client:
                homepage=await client.get("/admin/v10/files",headers=headers)
                self.assertEqual(homepage.status_code,200)
                rpc=await client.post(
                    "/mcp",headers=headers,json={
                        "jsonrpc":"2.0","id":503,"method":"tools/call",
                        "params":{"name":"v10_core_files",
                                  "arguments":{"action":"list"}},
                    },
                )
                self.assertEqual(rpc.status_code,200,rpc.text[:350])
                # The signed principal does not own original source files
                # from an unrelated v9 owner; no implicit remapping.
                for file in store.list_files(limit=20):
                    if file["owner_id"]!=base.fixture.admin_principal:
                        self.assertNotIn(file["id"],rpc.text)
                mutation=await client.post(
                    "/mcp",headers=headers,json={
                        "jsonrpc":"2.0","id":504,"method":"tools/call",
                        "params":{"name":"v10_core_files",
                                  "arguments":{"action":"import_attached",
                                               "native_file_id":"untrusted-fake"}},
                    },
                )
                self.assertNotIn('"ok":true',mutation.text.lower())
                unsigned=await client.get(
                    "/admin/v10/files",headers={"Host":headers["Host"]},
                )
                self.assertEqual(unsigned.status_code,403)
            service.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,90)
            self.assertEqual(receipt["original_eight_staged_sqlite_connections_opened_in_same_core_process"],8)
            self.assertFalse(receipt["app_services_bound_to_real_migrated_sqlite_connections"])
            self.assertFalse(receipt["production_ready"])
            self.assertFalse(app.state.v10_live_readiness_policy.active)
            self.assertIsNone(service._supervisor.child_pid)
            self.assertTrue(mount.open)
            self.assertTrue(store.prove_migrated_original_source()[
                "all_original_blobs_sha256_reverified"
            ])
            self.assert_no_send(runtime=service)
        asyncio.run(run())

    def test_first_party_signed_mounted_files_core_fences_https_on_original_blob_swap(self):
        async def run():
            store,_,real,base=self.mounted_real_file_store()
            app=self.signed_migrated_file_store_app(store,real,base)
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            self.assertIsNotNone(port)
            file=store.list_files(limit=1)[0]
            store._blob_path(file["sha256"]).write_bytes(
                b"original v9 owner blob mutated while actual JWT/MCP HTTPS is live"
            )
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(service._supervisor.failed_closed)
            self.assertFalse(app.state.v10_live_readiness_policy.active)
            self.assertIsNone(service._supervisor.child_pid)
            self.assert_no_send(runtime=service)
        asyncio.run(run())

    def test_stage_file_service_cannot_rebind_different_signed_gateway(self):
        store,_,real,base=self.mounted_real_file_store()
        fake_gateway=base.base.gateway
        with self.assertRaises(Exception):
            create_original_migrated_file_signed_core_app(
                mounted_file_store=store,
                access_bridge=base.fixture.bridge,
                signed_gateway=fake_gateway,
                public_host=fake_gateway._host,
                signed_access_assertion_by_host=base.fixture.token,
                verified_broker_by_host=real.knowledge.original.broker_policy,
                verified_knowledge_by_host=real.knowledge.knowledge_policy,
                verified_operational_by_host=real.op,
                explicit_development_opt_in=True,
            )
        self.assert_no_send_before_start()


    def test_real_migrated_knowledge_and_scope_are_first_party_readable(self):
        store,mount,_,_=self.mounted_real_file_store()
        knowledge=bind_real_original_migrated_knowledge_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        self.assertTrue(knowledge.real_original_migrated_knowledge_database)
        self.assertEqual(knowledge.baseline.original_items,3)
        self.assertGreaterEqual(knowledge.baseline.original_scoped_links,3)
        self.assertGreaterEqual(knowledge.baseline.original_embedded_chunks,1)
        self.assertEqual(knowledge.readiness.verify_by_host(),knowledge.baseline)
        items=knowledge.store.list_items(limit=30)
        self.assertEqual(len(items),knowledge.baseline.original_items)
        for item in items:
            first_party=knowledge.store.get_item(item["id"])
            self.assertEqual(first_party["id"],item["id"])
            self.assertEqual(first_party["kind"],item["kind"])
            actual_scopes=knowledge.scopes.scopes_for(item["id"])
            self.assertGreaterEqual(len(actual_scopes),1)
            for s in actual_scopes:
                self.assertTrue(knowledge.scopes.has_scope(
                    item["id"],owner_id=s["owner_id"],project_id=s["project_id"],
                ))
        self.assertTrue(store.prove_migrated_original_source()[
            "actual_first_party_file_store_bound_to_migrated_database"
        ])
        self.assert_no_send_before_start()

    def test_first_party_original_knowledge_and_scope_mutators_refuse_before_write(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_real_original_migrated_knowledge_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["knowledge"].path
        before=hashlib.sha256(path.read_bytes()).digest()
        original=binding.store.list_items(limit=1)[0]
        for writer in (
            lambda:binding.store.create_item(
                kind="memory",owner_id=original["owner_id"],
                title="Denied",content="no writes",
            ),
            lambda:binding.store.update_item(original["id"],title="Tampered"),
            lambda:binding.store.delete_item(original["id"]),
            lambda:binding.store.save_embedding("fake",b"data",1,"fake"),
            lambda:binding.scopes.set_scopes(
                original["id"],[{"owner_id":original["owner_id"],"project_id":None}],
                primary_owner_id=original["owner_id"],
                primary_project_id=None,
            ),
            lambda:binding.store._conn(read_only=False),
            lambda:binding.scopes._connect(read_only=False),
        ):
            with self.assertRaises(V10OriginalStagedKnowledgeDenied):
                writer()
        self.assertEqual(hashlib.sha256(path.read_bytes()).digest(),before)
        self.assertEqual(binding.readiness.verify_by_host(),binding.baseline)
        self.assert_no_send_before_start()

    def test_migrated_knowledge_missing_explicit_opt_in_refuses_without_constructor(self):
        _,mount,_,_=self.mounted_real_file_store()
        with self.assertRaises(V10OriginalStagedKnowledgeDenied):
            bind_real_original_migrated_knowledge_to_core(
                mount=mount,explicit_development_opt_in=False,
            )
        self.assert_no_send_before_start()

    def test_original_migrated_knowledge_exact_inodes_pinned_not_only_row_content(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_real_original_migrated_knowledge_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        source=mount._stores["knowledge"].path
        alternate=source.with_name("knowledge-same-content-different-inode.db")
        os.rename(source,alternate)
        source.write_bytes(alternate.read_bytes())
        source.chmod(0o600)
        with self.assertRaises(V10OriginalStagedKnowledgeDenied):
            binding.readiness.verify_by_host()
        self.assert_no_send_before_start()

    def test_real_migrated_file_and_knowledge_core_mcp_https_rust_together(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            binding=bind_real_original_migrated_knowledge_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            app=self.signed_migrated_file_store_app(store,real,base,knowledge=binding)
            self.assertIs(
                app.state.v10_live_readiness_policy._knowledge._knowledge,
                binding.store,
            )
            self.assertIsInstance(
                app.state.v10_live_readiness_policy._knowledge,
                OriginalV10MigratedKnowledgeReadiness,
            )
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            actual=app.state.v10_core_live_readiness_receipt
            self.assertEqual(actual.service_count,8)
            self.assertTrue(actual.real_knowledge_verified)
            self.assertEqual(
                actual.original_knowledge_sha256,
                binding.baseline.original_logical_sha256,
            )
            self.assertEqual(actual.original_knowledge_items,3)
            await self.core.fixture.original.actual_https(port)
            self.assertTrue(binding.readiness.verify_by_host()==binding.baseline)
            service.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(task,90)
            self.assertEqual(
                receipt["original_eight_staged_sqlite_connections_opened_in_same_core_process"],8,
            )
            self.assertFalse(receipt["production_ready"])
            self.assertTrue(mount.open)
            self.assert_no_send(service)
        asyncio.run(run())

    def test_live_migrated_knowledge_content_changed_reaps_actual_https_rust(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            binding=bind_real_original_migrated_knowledge_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            app=self.signed_migrated_file_store_app(store,real,base,knowledge=binding)
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            await asyncio.wait_for(service.wait_until_ready(),90)
            source=mount._stores["knowledge"].path
            with source.open("ab") as out:
                out.write(b"knowledge-changed-after-signed-core-open")
                out.flush()
                os.fsync(out.fileno())
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(service._supervisor.failed_closed)
            self.assertIsNone(service._supervisor.child_pid)
            self.assert_no_send(service)
        asyncio.run(run())

    def test_real_migrated_mailbox_analytics_objects_read_first_party_sqlite(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_mailbox_and_analytics_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        self.assertIsInstance(binding.mailbox_cache,OriginalV10MigratedReadOnlyMailboxCacheStore)
        self.assertIsInstance(binding.analytics,OriginalV10MigratedReadOnlyEmailAnalyticsStore)
        proof=binding.verify_by_host()
        self.assertTrue(proof["actual_first_party_original_mailbox_cache"])
        self.assertTrue(proof["actual_first_party_original_analytics"])
        # The real ASGI ingress runs readiness inside asyncio.to_thread:
        # never reuse the 8 mounted SQLite handles from the owner thread.
        threaded=asyncio.run(asyncio.to_thread(binding.verify_by_host))
        self.assertEqual(threaded,proof)
        self.assertFalse(proof["application_mailbox_http_or_mcp_routes_enabled"])
        self.assertFalse(proof["production_ready"])
        self.assertNotIn(str(mount._stage),str(proof))
        with binding.mailbox_cache._connect(read_only=True) as db:
            self.assertEqual(proof["cached_mailbox_messages"],
                             db.execute("SELECT COUNT(*) FROM mailbox_cache_messages").fetchone()[0])
            rows=db.execute(
                "SELECT account_id,mailbox,uid FROM mailbox_cache_messages LIMIT 1"
            ).fetchall()
        for row in rows:
            self.assertIsNotNone(binding.mailbox_cache.get_message(*tuple(row)))
            self.assertIsInstance(binding.mailbox_cache.cached_uids(row[0],row[1]),set)
            self.assertIsInstance(binding.mailbox_cache.query_messages(
                account_id=row[0],mailbox=row[1],since_days=-1,
            )["messages"],list)
        self.assertIsInstance(binding.mailbox_cache.list_mailboxes("nonexistent"),list)
        self.assertIsInstance(binding.analytics.list_campaigns(),list)
        self.assertIsInstance(binding.analytics.list_deliveries(),list)
        self.assertIsInstance(binding.analytics.list_open_events(),list)
        self.assertEqual(binding.analytics.status()["deliveries"],proof["original_tracking_deliveries"])
        self.assertNotIn("db_path",binding.analytics.status())
        self.assert_no_send_before_start()

    def test_migrated_mailbox_analytics_refuse_every_writer_and_tracking_beacon(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_mailbox_and_analytics_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        before={key:hashlib.sha256(mount._stores[key].path.read_bytes()).digest()
                for key in ("mailbox_cache","analytics")}
        writers=(
            lambda:binding.mailbox_cache._connect(read_only=False),
            lambda:binding.mailbox_cache._init_db(),
            lambda:binding.mailbox_cache.replace_mailboxes("a",[],synced_at="x"),
            lambda:binding.mailbox_cache.reset_mailbox("a","INBOX",None),
            lambda:binding.mailbox_cache.delete_missing_uids("a","INBOX",set()),
            lambda:binding.mailbox_cache.evict_message("a","INBOX","1"),
            lambda:binding.mailbox_cache.upsert_header(),
            lambda:binding.mailbox_cache.update_flags("a","INBOX",{}),
            lambda:binding.mailbox_cache.finish_sync(),
            lambda:binding.mailbox_cache.mark_sync_error("a","INBOX",ValueError("test")),
            lambda:binding.mailbox_cache.store_body("a","INBOX","1",b"X",truncated=False),
            lambda:binding.mailbox_cache.put_resource(),
            lambda:binding.analytics._connect(read_only=False),
            lambda:binding.analytics._init_db(),
            lambda:binding.analytics._load_key(),
            lambda:binding.analytics.create_campaign(),
            lambda:binding.analytics.create_delivery(),
            lambda:binding.analytics.mark_sent("x","y"),
            lambda:binding.analytics.render_for_recipient(),
            lambda:binding.analytics._record_delivery_event(),
            lambda:binding.analytics.record_open(),
            lambda:binding.analytics.record_inline_image_open(),
            lambda:binding.analytics.record_amp_view(),
            lambda:binding.analytics.validate_public_base_url(),
            lambda:binding.analytics.tracking_pixel_url({}),
            lambda:binding.analytics.amp_status_url({}),
            lambda:binding.analytics.get_delivery("id"),
            lambda:binding.analytics.get_delivery_by_tracking_token("secret"),
            lambda:binding.analytics.get_delivery_by_amp_token("secret"),
        )
        for operation in writers:
            with self.assertRaises(V10OriginalMigratedReadModelDenied):
                operation()
        self.assertEqual(before,{
            key:hashlib.sha256(mount._stores[key].path.read_bytes()).digest()
            for key in before
        })
        self.assertFalse(binding.smtp_or_imap_network_enabled)
        self.assertFalse(binding.tracking_beacons_enabled)
        self.assert_no_send_before_start()

    def test_migrated_mailbox_analytics_requires_same_owner_and_explicit_optin(self):
        _,mount,_,_=self.mounted_real_file_store()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_mailbox_and_analytics_to_core(
                mount=mount,explicit_development_opt_in=False,
            )
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_mailbox_and_analytics_to_core(
                mount=object(),explicit_development_opt_in=True,
            )
        self.assert_no_send_before_start()

    def test_migrated_mailbox_cache_same_byte_inode_swap_refused_before_read(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_mailbox_and_analytics_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["mailbox_cache"].path
        old=path.with_name("mailbox-cache-original-inode-preserved.db")
        os.rename(path,old)
        path.write_bytes(old.read_bytes())
        path.chmod(0o600)
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.mailbox_cache.list_mailboxes("not-authorized")
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.verify_by_host()
        self.assert_no_send_before_start()

    def test_migrated_analytics_sqlite_wal_sidecar_refused_before_read(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_mailbox_and_analytics_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["analytics"].path
        path.with_name(path.name+"-wal").write_bytes(b"synthetic WAL is forbidden")
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.analytics.list_campaigns()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.verify_by_host()
        self.assert_no_send_before_start()

    def test_real_migrated_mailbox_analytics_source_fences_signed_https_and_rust(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            knowledge=bind_real_original_migrated_knowledge_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            mail=bind_original_migrated_mailbox_and_analytics_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            app=self.signed_migrated_file_store_app(
                store,real,base,knowledge=knowledge,mail_read_model=mail,
            )
            self.assertIs(app.state.v10_migrated_original_mail_read_model,mail)
            self.assertIs(app.state.v10_live_readiness_policy._original_mail_read_model,mail)
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            self.assertEqual(app.state.v10_core_live_readiness_receipt.service_count,8)
            await self.core.fixture.original.actual_https(port)
            self.assertTrue(mail.verify_by_host()["actual_first_party_original_analytics"])
            path=mount._stores["mailbox_cache"].path
            with path.open("ab") as out:
                out.write(b"mailbox-cache-changed-while-signed-core-live")
                out.flush()
                os.fsync(out.fileno())
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(service._supervisor.failed_closed)
            self.assertIsNone(service._supervisor.child_pid)
            self.assert_no_send(service)
        asyncio.run(run())

    def test_real_original_migrated_scheduler_first_party_registry_reads_only(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_scheduler_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        self.assertIsInstance(binding.scheduler,OriginalV10MigratedReadOnlySchedulerEngine)
        proof=binding.verify_by_host()
        self.assertTrue(proof["actual_first_party_original_scheduler_engine"])
        threaded=asyncio.run(asyncio.to_thread(binding.verify_by_host))
        self.assertEqual(threaded,proof)
        self.assertGreaterEqual(proof["original_scheduled_email_rows_observed"],1)
        self.assertFalse(proof["scheduler_worker_started"])
        self.assertFalse(proof["smtp_delivery_or_schedule_claim_allowed"])
        self.assertFalse(proof["scheduler_mcp_http_routes_enabled"])
        self.assertNotIn(str(mount._stage),str(proof))
        original=binding.scheduler.status()
        self.assertNotIn("db_path",original)
        self.assertFalse(original["autonomous_execution"])
        self.assertFalse(original["worker_alive"])
        self.assertIsInstance(binding.scheduler.list_owners(),list)
        self.assertIsInstance(binding.scheduler.list_projects(),list)
        self.assertIsInstance(binding.scheduler.list_execution_profiles(),list)
        self.assertIsInstance(binding.scheduler.list_due_jobs(),list)
        actual_jobs=binding.scheduler.list_jobs(limit=1000)
        self.assertGreaterEqual(len(actual_jobs),proof["original_scheduled_email_rows_observed"])
        for job in actual_jobs:
            self.assertEqual(binding.scheduler.get_job(job["id"])["id"],job["id"])
            self.assertIsInstance(binding.scheduler.get_job_history(job["id"]),list)
        self.assert_no_send_before_start()

    def test_real_original_scheduler_all_writes_and_worker_methods_denied(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_scheduler_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        original=mount._stores["scheduler"].path
        before=hashlib.sha256(original.read_bytes()).digest()
        methods=(
            lambda:binding.scheduler._connect(read_only=False),
            lambda:binding.scheduler._init_db(),
            lambda:binding.scheduler._migrate_job_dates(None),
            lambda:binding.scheduler._seed_defaults(),
            lambda:binding.scheduler.start(),
            lambda:binding.scheduler._worker(),
            lambda:binding.scheduler._record(None,"a","b",{}),
            lambda:binding.scheduler.create_owner("x","x"),
            lambda:binding.scheduler.create_project(),
            lambda:binding.scheduler.create_execution_profile(),
            lambda:binding.scheduler.create_job(),
            lambda:binding.scheduler.update_job(),
            lambda:binding.scheduler.pause_job("x"),
            lambda:binding.scheduler.resume_job("x"),
            lambda:binding.scheduler.approve_job("x"),
            lambda:binding.scheduler.complete_job("x"),
            lambda:binding.scheduler.delete_job("x"),
            lambda:binding.scheduler._process_due_jobs(),
            lambda:binding.scheduler._execute_action(),
            lambda:binding.scheduler._advance_after_success(),
        )
        for operation in methods:
            with self.assertRaises(V10OriginalMigratedReadModelDenied):
                operation()
        self.assertEqual(hashlib.sha256(original.read_bytes()).digest(),before)
        self.assertTrue(binding.verify_by_host()["actual_first_party_original_scheduler_engine"])
        self.assert_no_send_before_start()

    def test_real_original_scheduler_requires_explicit_same_pid_mount(self):
        _,mount,_,_=self.mounted_real_file_store()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_scheduler_to_core(
                mount=mount,explicit_development_opt_in=False,
            )
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_scheduler_to_core(
                mount=object(),explicit_development_opt_in=True,
            )
        self.assert_no_send_before_start()

    def test_original_scheduler_same_byte_inode_replace_refused_without_claim(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_scheduler_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["scheduler"].path
        moved=path.with_name("scheduler-physical-original-pinned.sqlite3")
        os.rename(path,moved)
        path.write_bytes(moved.read_bytes())
        path.chmod(0o600)
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.scheduler.list_jobs()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.verify_by_host()
        self.assert_no_send_before_start()

    def test_live_original_scheduler_readonly_guard_fences_https_rust_on_tamper(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            knowledge=bind_real_original_migrated_knowledge_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            mail=bind_original_migrated_mailbox_and_analytics_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            scheduler=bind_original_migrated_scheduler_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            app=self.signed_migrated_file_store_app(
                store,real,base,knowledge=knowledge,
                mail_read_model=mail,scheduler=scheduler,
            )
            self.assertIs(app.state.v10_migrated_original_scheduler,scheduler)
            self.assertIs(app.state.v10_live_readiness_policy._original_scheduler,scheduler)
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            self.assertEqual(app.state.v10_core_live_readiness_receipt.service_count,8)
            await self.core.fixture.original.actual_https(port)
            self.assertTrue(scheduler.verify_by_host()[
                "actual_first_party_original_scheduler_engine"
            ])
            path=mount._stores["scheduler"].path
            with path.open("ab") as out:
                out.write(b"scheduler-tampered-no-send-while-core-live")
                out.flush()
                os.fsync(out.fileno())
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(service._supervisor.failed_closed)
            self.assertIsNone(service._supervisor.child_pid)
            self.assert_no_send(service)
        asyncio.run(run())

    def test_real_original_migrated_mail_accounts_first_party_metadata_only(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_mail_account_metadata_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        self.assertIsInstance(binding.store,OriginalV10MigratedReadOnlyMailAccountStore)
        proof=binding.verify_by_host()
        self.assertTrue(proof["actual_first_party_original_mail_account_store"])
        self.assertFalse(proof["credential_decryption_or_key_load_enabled"])
        self.assertFalse(proof["external_mail_account_routes_authorized"])
        self.assertFalse(proof["smtp_or_imap_network_enabled"])
        self.assertNotIn(str(mount._stage),str(proof))
        threaded=asyncio.run(asyncio.to_thread(binding.verify_by_host))
        self.assertEqual(threaded,proof)
        rows=binding.store.list_accounts()
        enabled=binding.store.list_accounts(include_disabled=False)
        self.assertEqual(proof["original_mail_accounts"],len(rows))
        self.assertEqual(proof["original_enabled_mail_accounts"],len(enabled))
        self.assertIsNone(binding.store._fernet)
        self.assertIsNone(binding.store.key_path)
        future=binding.store._public_row({
            "id":"safe-test-row",
            "imap_password_enc":"CANARY_IMAP_SECRET",
            "smtp_password_enc":"CANARY_SMTP_SECRET",
            "future_vendor_secret":"CANARY_NEW_SECRET",
            "oauth_access_token":"CANARY_NEW_TOKEN",
        })
        self.assertEqual(future["id"],"safe-test-row")
        self.assertNotIn("CANARY",str(future))
        self.assertFalse(any("secret" in key or "token" in key for key in future))
        for row in rows:
            self.assertFalse(any("password" in key and not key.endswith("_saved") for key in row))
            self.assertFalse(any("token" in key or "secret" in key for key in row))
        for row in enabled:
            result=binding.store.get_account(row["id"])
            self.assertEqual(result["id"],row["id"])
            self.assertFalse(any("password" in key and not key.endswith("_saved") for key in result))
        self.assert_no_send_before_start()

    def test_original_migrated_mail_account_write_and_key_interfaces_refuse(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_mail_account_metadata_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["mail_accounts"].path
        before=hashlib.sha256(path.read_bytes()).digest()
        for op in (
            lambda:binding.store._connect(read_only=False),
            lambda:binding.store._init_db(),
            lambda:binding.store._migrate_legacy_env(),
            lambda:binding.store._load_or_create_key(),
            lambda:binding.store._enc("never"),
            lambda:binding.store._dec("never"),
            lambda:binding.store.save_account(),
            lambda:binding.store.set_amp_state(),
            lambda:binding.store.set_default("a"),
            lambda:binding.store.delete_account("a"),
            lambda:binding.store.settings(),
            lambda:binding.store.get_account(include_secrets=True),
            lambda:binding.store.list_accounts(include_disabled="yes"),
        ):
            with self.assertRaises(V10OriginalMigratedReadModelDenied):
                op()
        self.assertEqual(before,hashlib.sha256(path.read_bytes()).digest())
        self.assertEqual(proof:=binding.verify_by_host(),binding.verify_by_host())
        self.assertFalse(proof["credential_decryption_or_key_load_enabled"])
        self.assert_no_send_before_start()

    def test_original_migrated_mail_accounts_explicit_owner_mount_required(self):
        _,mount,_,_=self.mounted_real_file_store()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_mail_account_metadata_to_core(
                mount=mount,explicit_development_opt_in=False,
            )
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_mail_account_metadata_to_core(
                mount=object(),explicit_development_opt_in=True,
            )
        self.assert_no_send_before_start()

    def test_original_migrated_mail_account_identical_bytes_new_inode_refused(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_mail_account_metadata_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["mail_accounts"].path
        alternate=path.with_name("accounts-physical-original-pinned.sqlite3")
        os.rename(path,alternate)
        path.write_bytes(alternate.read_bytes())
        path.chmod(0o600)
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.store.list_accounts()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.verify_by_host()
        self.assert_no_send_before_start()

    def test_live_original_migrated_mail_account_source_fences_https_rust(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            knowledge=bind_real_original_migrated_knowledge_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            mail=bind_original_migrated_mailbox_and_analytics_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            scheduler=bind_original_migrated_scheduler_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            accounts=bind_original_migrated_mail_account_metadata_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            app=self.signed_migrated_file_store_app(
                store,real,base,knowledge=knowledge,
                mail_read_model=mail,scheduler=scheduler,accounts=accounts,
            )
            self.assertIs(app.state.v10_migrated_original_mail_accounts,accounts)
            self.assertIs(app.state.v10_live_readiness_policy._original_mail_accounts,accounts)
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            await self.core.fixture.original.actual_https(port)
            self.assertTrue(accounts.verify_by_host()[
                "actual_first_party_original_mail_account_store"
            ])
            path=mount._stores["mail_accounts"].path
            with path.open("ab") as out:
                out.write(b"mail-account-metadata-changed-no-decrypt-no-smtp")
                out.flush()
                os.fsync(out.fileno())
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(service._supervisor.failed_closed)
            self.assertIsNone(service._supervisor.child_pid)
            self.assert_no_send(service)
        asyncio.run(run())

    def test_original_migrated_contacts_and_approvals_real_read_only_services(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_contacts_and_approvals_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        self.assertIsInstance(binding.contacts,OriginalV10MigratedReadOnlyContactBook)
        self.assertIsInstance(binding.approvals,OriginalV10MigratedReadOnlyTrackingApprovalStore)
        proof=binding.verify_by_host()
        self.assertTrue(proof["actual_first_party_original_contact_book"])
        self.assertTrue(proof["actual_first_party_original_tracking_approval_store"])
        self.assertFalse(proof["old_contacts_authorize_mail_recipients"])
        self.assertFalse(proof["old_approvals_reusable_to_send_mail"])
        self.assertFalse(proof["external_contacts_or_approvals_routes_enabled"])
        self.assertEqual(asyncio.run(asyncio.to_thread(binding.verify_by_host)),proof)
        self.assertNotIn(str(mount._stage),str(proof))
        original=binding.contacts.list(limit=50)
        self.assertTrue(original["ok"])
        self.assertIsInstance(original["contacts"],list)
        self.assertIsInstance(binding.contacts.status_map(),dict)
        with binding.approvals._connect() as db:
            self.assertEqual(db.execute("PRAGMA query_only").fetchone()[0],1)
            rows=db.execute("SELECT COUNT(*) FROM tracking_disable_approvals").fetchone()[0]
        self.assertEqual(rows,proof["original_tracking_disable_approval_rows"])
        self.assert_no_send_before_start()

    def test_original_migrated_contacts_all_mutations_denied_and_bytes_preserved(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_contacts_and_approvals_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        source=mount._stores["contacts"].path
        before=hashlib.sha256(source.read_bytes()).digest()
        for op in (
            lambda:binding.contacts._conn(read_only=False),
            lambda:binding.contacts.save(email="should-not-save@example.test"),
            lambda:binding.contacts.set_ignored(email="should-not-ignore@example.test"),
        ):
            with self.assertRaises(V10OriginalMigratedReadModelDenied):
                op()
        self.assertEqual(before,hashlib.sha256(source.read_bytes()).digest())
        self.assertFalse(binding.verify_by_host()["old_contacts_authorize_mail_recipients"])
        self.assert_no_send_before_start()

    def test_original_tracking_approval_issue_consume_and_sqlite_writes_refused(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_contacts_and_approvals_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["tracking_approvals"].path
        before=hashlib.sha256(path.read_bytes()).digest()
        for op in (
            lambda:binding.approvals._init_db(),
            lambda:binding.approvals.create(operation="send_email",intent={}),
            lambda:binding.approvals.consume(
                "historical-preview",operation="send_email",intent={},
            ),
        ):
            with self.assertRaises(V10OriginalMigratedReadModelDenied):
                op()
        with binding.approvals._connect() as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM tracking_disable_approvals")
        self.assertEqual(before,hashlib.sha256(path.read_bytes()).digest())
        self.assertFalse(binding.verify_by_host()["old_approvals_reusable_to_send_mail"])
        self.assert_no_send_before_start()

    def test_original_contacts_approvals_require_same_owner_optin(self):
        _,mount,_,_=self.mounted_real_file_store()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_contacts_and_approvals_to_core(
                mount=mount,explicit_development_opt_in=False,
            )
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            bind_original_migrated_contacts_and_approvals_to_core(
                mount=object(),explicit_development_opt_in=True,
            )
        self.assert_no_send_before_start()

    def test_original_contacts_identical_bytes_new_inode_refused(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_contacts_and_approvals_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["contacts"].path
        moved=path.with_name("contacts-original-inode-kept.sqlite3")
        os.rename(path,moved)
        path.write_bytes(moved.read_bytes())
        path.chmod(0o600)
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.contacts.list()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.verify_by_host()
        self.assert_no_send_before_start()

    def test_original_approvals_wal_sidecar_cannot_resume_old_tokens(self):
        _,mount,_,_=self.mounted_real_file_store()
        binding=bind_original_migrated_contacts_and_approvals_to_core(
            mount=mount,explicit_development_opt_in=True,
        )
        path=mount._stores["tracking_approvals"].path
        path.with_name(path.name+"-wal").write_bytes(b"synthetic stale approval WAL")
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.verify_by_host()
        with self.assertRaises(V10OriginalMigratedReadModelDenied):
            binding.approvals._connect()
        self.assert_no_send_before_start()

    def test_live_original_contacts_and_approvals_source_fences_https_rust(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            knowledge=bind_real_original_migrated_knowledge_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            mail=bind_original_migrated_mailbox_and_analytics_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            scheduler=bind_original_migrated_scheduler_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            accounts=bind_original_migrated_mail_account_metadata_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            extra=bind_original_migrated_contacts_and_approvals_to_core(
                mount=mount,explicit_development_opt_in=True,
            )
            app=self.signed_migrated_file_store_app(
                store,real,base,knowledge=knowledge,mail_read_model=mail,
                scheduler=scheduler,accounts=accounts,contacts_approvals=extra,
            )
            self.assertIs(app.state.v10_migrated_original_contacts_approvals,extra)
            self.assertIs(
                app.state.v10_live_readiness_policy._original_contacts_approvals,extra,
            )
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            await self.core.fixture.original.actual_https(port)
            self.assertTrue(extra.verify_by_host()[
                "actual_first_party_original_tracking_approval_store"
            ])
            path=mount._stores["contacts"].path
            with path.open("ab") as out:
                out.write(b"contacts-tampered-approvals-remain-unconsumed")
                out.flush()
                os.fsync(out.fileno())
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(service._supervisor.failed_closed)
            self.assertIsNone(service._supervisor.child_pid)
            self.assert_no_send(service)
        asyncio.run(run())

    def complete_signed_staged_original_core(self,store,mount,real,base,*,optin=True):
        gateway=base.fixture.new_gateway(
            settings=store._settings,
            file_store_status=store.status,
            file_upload=store,
        )
        return assemble_original_eight_service_readonly_core(
            mount=mount,
            mounted_file_store=store,
            access_bridge=base.fixture.bridge,
            signed_gateway=gateway,
            public_host=gateway._host,
            signed_access_assertion_by_host=base.fixture.token,
            verified_broker_by_host=real.knowledge.original.broker_policy,
            verified_operational_by_host=real.op,
            explicit_development_opt_in=optin,
        )

    def test_strict_original_eight_services_share_signed_core_source_and_no_sender(self):
        store,mount,real,base=self.mounted_real_file_store()
        assembly=self.complete_signed_staged_original_core(store,mount,real,base)
        proof=assembly.verify_by_host()
        self.assertEqual(proof["actual_staged_original_sqlite_store_classes_bound"],8)
        self.assertTrue(proof["same_original_source_mount_for_all_services"])
        self.assertTrue(proof["original_file_store_bound_to_signed_core_mcp"])
        self.assertTrue(proof["all_other_original_services_host_only"])
        self.assertFalse(proof["secret_decryption_or_migration_enabled"])
        self.assertFalse(proof["historical_contacts_or_approvals_can_authorize_send"])
        self.assertFalse(proof["smtp_or_imap_network_started"])
        self.assertFalse(proof["scheduler_worker_or_mail_sender_started"])
        self.assertFalse(proof["production_ready"])
        self.assertEqual(asyncio.run(asyncio.to_thread(assembly.verify_by_host)),proof)
        self.assertIs(assembly.app.state.v10_migrated_original_file_store_source,store)
        self.assertIs(assembly.app.state.v10_migrated_original_contacts_approvals,
                      assembly.contacts_approvals)
        self.assertIsNone(assembly.accounts.store._fernet)
        self.assert_no_send_before_start()

    def test_strict_eight_service_assembly_missing_host_optin_denied_before_app(self):
        store,mount,real,base=self.mounted_real_file_store()
        with self.assertRaises(V10OriginalEightStoreCoreAssemblyDenied):
            self.complete_signed_staged_original_core(
                store,mount,real,base,optin=False,
            )
        self.assert_no_send_before_start()

    def test_strict_original_eight_service_assembly_refuses_bad_source_sidecar(self):
        store,mount,real,base=self.mounted_real_file_store()
        path=mount._stores["tracking_approvals"].path
        path.with_name(path.name+"-wal").write_bytes(b"synthetic stale approval WAL")
        with self.assertRaises(V10OriginalEightStoreCoreAssemblyDenied):
            self.complete_signed_staged_original_core(store,mount,real,base)
        self.assert_no_send_before_start()

    def test_real_strict_eight_original_services_signed_https_rust_fence(self):
        async def run():
            store,mount,real,base=self.mounted_real_file_store()
            assembly=self.complete_signed_staged_original_core(
                store,mount,real,base,
            )
            service=OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=assembly.app),
                explicit_development_opt_in=True,
            )
            guard=OriginalV10SignedStageCoreRuntimeGuard(
                runtime=service,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                monitoring_interval_seconds=.07,
                explicit_development_opt_in=True,
            )
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(service.wait_until_ready(),90)
            receipt=assembly.app.state.v10_core_live_readiness_receipt
            self.assertTrue(receipt.read_only_ingress)
            self.assertEqual(receipt.actual_sdk_tool_count,1)
            await self.core.fixture.original.actual_https(port)
            self.assertEqual(
                assembly.verify_by_host()["actual_staged_original_sqlite_store_classes_bound"],
                8,
            )
            path=mount._stores["tracking_approvals"].path
            with path.open("ab") as out:
                out.write(b"eight-original-service-source-changed-no-replay")
                out.flush()
                os.fsync(out.fileno())
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(service._supervisor.failed_closed)
            self.assertIsNone(service._supervisor.child_pid)
            self.assert_no_send(service)
        asyncio.run(run())

    def test_original_core_no_fork_gate_explicit_one_use_host_policy(self):
        with self.assertRaises(OriginalV10LiveSQLiteForkDenied):
            OriginalV10CoreNoLiveForkGuard(explicit_development_opt_in=False)
        policy=OriginalV10CoreNoLiveForkGuard(
            explicit_development_opt_in=True,
        )
        self.assertFalse(policy.active)
        policy.arm_by_host()
        try:
            self.assertTrue(policy.active)
            with self.assertRaises(OriginalV10LiveSQLiteForkDenied):
                os.fork()
            with self.assertRaises(OriginalV10LiveSQLiteForkDenied):
                policy.arm_by_host()
        finally:
            policy.disarm_by_host()
        self.assertFalse(policy.active)
        with self.assertRaises(OriginalV10LiveSQLiteForkDenied):
            policy.arm_by_host()
        self.assert_no_send_before_start()

    def test_real_original_https_sqlite_active_direct_fork_denied_no_db_drift(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),90)
            await self.core.fixture.original.actual_https(port)
            mount=guard.original_migrated_sqlite_mount
            self.assertIsNotNone(mount)
            self.assertEqual(len(mount._stores),8)
            snapshot={
                name:hashlib.sha256(item.path.read_bytes()).digest()
                for name,item in mount._stores.items()
            }
            self.assertTrue(guard._fork_guard.active)
            for _ in range(3):
                with self.assertRaises(OriginalV10LiveSQLiteForkDenied):
                    os.fork()
            self.assertFalse(running.done())
            self.assertFalse(runtime._supervisor.failed_closed)
            await self.core.fixture.original.actual_https(port)
            self.assertEqual(snapshot,{
                name:hashlib.sha256(item.path.read_bytes()).digest()
                for name,item in mount._stores.items()
            })
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,90)
            self.assertTrue(receipt["unsafe_original_core_live_python_fork_denied"])
            self.assertFalse(guard._fork_guard.active)
            self.assertFalse(mount.open)
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_real_original_https_worker_thread_fork_denied_before_creation(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),90)
            await self.core.fixture.original.actual_https(port)
            mount=guard.original_migrated_sqlite_mount
            self.assertIsNotNone(mount)
            for _ in range(2):
                with self.assertRaises(OriginalV10LiveSQLiteForkDenied):
                    await asyncio.to_thread(os.fork)
            self.assertTrue(guard._fork_guard.active)
            self.assertFalse(running.done())
            await self.core.fixture.original.actual_https(port)
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,90)
            self.assertTrue(receipt["unsafe_original_core_live_python_fork_denied"])
            self.assertFalse(guard._fork_guard.active)
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_real_original_https_exec_closed_fds_allowed_without_raw_fork(self):
        async def run():
            guard,runtime=self.guard()
            running=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),90)
            await self.core.fixture.original.actual_https(port)
            mount=guard.original_migrated_sqlite_mount
            self.assertIsNotNone(mount)
            before={
                name:hashlib.sha256(item.path.read_bytes()).digest()
                for name,item in mount._stores.items()
            }
            self.assertTrue(guard._fork_guard.active)
            # A separately exec'd minimal process is the safe recovery
            # pattern: only the known absolute Python executable is run,
            # with no inherited original SQLite/TLS FDs or secrets.
            run_result=await asyncio.to_thread(
                subprocess.run,
                [sys.executable,"-c","print('safe-separate-exec')"],
                check=True,capture_output=True,text=True,
                close_fds=True,timeout=12,
                env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
            )
            self.assertEqual(run_result.stdout.strip(),"safe-separate-exec")
            self.assertEqual(before,{
                name:hashlib.sha256(item.path.read_bytes()).digest()
                for name,item in mount._stores.items()
            })
            self.assertFalse(running.done())
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(running,90)
            self.assertTrue(receipt["unsafe_original_core_live_python_fork_denied"])
            self.assertFalse(guard._fork_guard.active)
            self.assert_no_send(runtime)
        asyncio.run(run())


    def strict_original_stage_guard(self,*,optin=True,wrong_app=False):
        store,mount,real,base=self.mounted_real_file_store()
        assembly=self.complete_signed_staged_original_core(store,mount,real,base)
        runtime=(
            self.core.lifetime()
            if wrong_app else
            OriginalV10CoreRunnerServiceLifetime(
                self.core.fixture.supervisor(app=assembly.app),
                explicit_development_opt_in=True,
            )
        )
        guard=OriginalV10SignedStageCoreRuntimeGuard(
            runtime=runtime,
            preview_parameters=self.signed.inputs("upgrade"),
            offline_install_parameters=self.signed.stage("upgrade"),
            strict_original_eight_service_core=assembly,
            monitoring_interval_seconds=.07,
            explicit_development_opt_in=optin,
        )
        return guard,runtime,assembly

    def test_strict_real_eight_app_observer_source_same_inode_different_owned_fds(self):
        async def run():
            guard,runtime,assembly=self.strict_original_stage_guard()
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),90)
            observed=guard.original_migrated_sqlite_mount
            self.assertIsNotNone(observed)
            self.assertIsNot(observed,assembly.mount)
            self.assertEqual(len(observed._stores),8)
            self.assertIs(
                runtime._supervisor._app,
                assembly.app,
            )
            for name in observed._stores:
                a=observed._stores[name]
                b=assembly.mount._stores[name]
                self.assertEqual(a.identity,b.identity)
                self.assertEqual(a.physical_sha256,b.physical_sha256)
                self.assertEqual(a.path,b.path)
                self.assertNotEqual(a.fd,b.fd)
            await self.core.fixture.original.actual_https(port)
            self.assertFalse(task.done())
            self.assertTrue(guard._fork_guard.active)
            runtime.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(task,90)
            self.assertTrue(receipt[
                "strict_original_eight_source_bound_to_running_signed_core_app"
            ])
            self.assertFalse(observed.open)
            self.assertFalse(assembly.mount.open)
            self.assertFalse(guard._fork_guard.active)
            self.assert_no_send(runtime)
        asyncio.run(run())

    def test_strict_guard_denies_unrelated_signed_core_app_before_any_https(self):
        store,mount,real,base=self.mounted_real_file_store()
        assembly=self.complete_signed_staged_original_core(store,mount,real,base)
        unrelated=self.core.lifetime()
        with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
            OriginalV10SignedStageCoreRuntimeGuard(
                runtime=unrelated,
                preview_parameters=self.signed.inputs("upgrade"),
                offline_install_parameters=self.signed.stage("upgrade"),
                strict_original_eight_service_core=assembly,
                explicit_development_opt_in=True,
            )
        self.assertEqual(unrelated.phase,"unstarted")
        self.assertFalse(unrelated._supervisor._admission_enabled)
        self.assert_no_send_before_start()

    def test_strict_guard_fresh_install_cannot_inherit_original_upgrade_core(self):
        store,mount,real,base=self.mounted_real_file_store()
        assembly=self.complete_signed_staged_original_core(store,mount,real,base)
        runtime=OriginalV10CoreRunnerServiceLifetime(
            self.core.fixture.supervisor(app=assembly.app),
            explicit_development_opt_in=True,
        )
        with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
            OriginalV10SignedStageCoreRuntimeGuard(
                runtime=runtime,
                preview_parameters=self.signed.inputs("fresh"),
                offline_install_parameters=self.signed.stage("fresh"),
                strict_original_eight_service_core=assembly,
                explicit_development_opt_in=True,
            )
        self.assertEqual(runtime.phase,"unstarted")
        self.assert_no_send_before_start()

    def test_original_strict_signed_app_evidence_corrupted_while_https_live_reaps_rust(self):
        async def run():
            guard,runtime,assembly=self.strict_original_stage_guard()
            task=asyncio.create_task(guard.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),90)
            await self.core.fixture.original.actual_https(port)
            original=assembly.mount._stores["contacts"]
            self.assertTrue(guard._fork_guard.active)
            original.physical_sha256="0"*64
            with self.assertRaises(V10OriginalSignedStageRuntimeDenied):
                await asyncio.wait_for(task,90)
            self.assertTrue(runtime._supervisor.failed_closed)
            self.assertTrue(guard.stage_failed_closed)
            self.assertFalse(assembly.mount.open)
            self.assertFalse(guard._fork_guard.active)
            self.assertIsNone(runtime._supervisor.child_pid)
            self.assert_no_send(runtime)
        asyncio.run(run())


if __name__=="__main__":
    unittest.main()
