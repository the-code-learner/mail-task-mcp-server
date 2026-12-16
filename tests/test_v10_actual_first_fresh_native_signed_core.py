"""True FIRST install native v10 Core, NOT a renamed synthetic v9 upgrade.

Real original first-party FileStore/KnowledgeStore/SchedulerEngine and original
signed Access JWT FastMCP/ASGI on fresh-only private databases. Exact genuine
Ed25519 developer archive + no-v9 offline install gate precedes each write.
No Runner, deployment, provider, SMTP/IMAP or production cutover.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import ssl
import stat
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import httpx
from cryptography.fernet import Fernet

from postmaster.system_settings_v10 import SystemSettingsV10
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,
)
from postmaster.plugin_extension_surfaces_v10 import Surface,SurfaceRegistry
from v10_original_native_event_outbox_materializer import (
    NativeCoreSourceEventMaterializer,
    NativeCoreOutboxMaterializationDenied,
)
from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from v10_both_modes_original_host_boot import (
    V10BothModesOriginalHostDenied,
    assemble_original_v10_both_modes_core_runner_by_host,
)
from v10_fresh_generation_witness import (
    seal_fresh_clean_host_head_under_core_lock_by_host,
)
from v10_fresh_native_atomic_event_journal import V10FreshAtomicEventDenied
from v10_fresh_signed_owner_dormant_accounts import FreshDormantAccountDenied
from v10_fresh_native_mail_analytics import (
    FreshNativeMailAnalytics,V10FreshNativeMailAnalyticsDenied,
)
from postmaster.account_store import MailAccountStore
from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.delivery_reliability import ReliabilityStore
from postmaster.mailbox_cache_v963 import MailboxCacheStore
from postmaster.contacts_v984 import ContactBook
from postmaster.tracking_policy_v984 import TrackingApprovalStore
from contextlib import closing
import sqlite3
from v10_fresh_external_head_anchor import (
    FreshOutsideHostHead,V10OutsideFreshHeadDenied,
)
from v10_operator_signed_staging_preview import (
    verify_original_v10_complete_install_bound_to_signed_preview,
)
from test_v10_actual_original_signed_install_bridge import (
    ActualOriginalOfflineInstallSignedSourceBridgeTests,
)
from test_v10_core_mcp_asgi_real_sdk import RealSDKCoreFileASGIAssemblyTests,HOST,ORIGIN
from v10_original_complete_offline_install_workflow import (
    complete_original_v10_offline_install,
    verify_original_v10_complete_offline_install,
)
from v10_fresh_first_party_signed_core import (
    V10FirstFreshNativeCoreDenied,
    assemble_original_v10_first_fresh_signed_core_by_host,
)


class RealFirstFreshSignedCoreAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealSDKCoreFileASGIAssemblyTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("source-free signed fresh Core requires networkless nonroot OCI")
        signed=ActualOriginalOfflineInstallSignedSourceBridgeTests(
            "test_real_first_install_no_old_volumes_and_no_phantom_mail"
        )
        signed.setUp()
        self.addCleanup(signed.doCleanups)
        self.signed=signed
        self.original_snapshot=signed.base.original_data
        self.fresh_witness_key=os.urandom(32)
        self.fresh_knowledge_key=os.urandom(32)
        self.fresh_scheduler_key=os.urandom(32)
        self.install=signed.stage("fresh")
        self.preview=signed.inputs("fresh")
        record=complete_original_v10_offline_install(**self.install)
        self.assertTrue(record["fresh_has_zero_phantom_v9_mail"])
        self.assertEqual(record["original_pending_mail_in_core_full_wal_held"],0)
        self.assertFalse(record["original_full_v9_data_code_restore_verified"])
        self.assertFalse(record["full_v10_daemon_operational"])
        sdk=RealSDKCoreFileASGIAssemblyTests(
            "test_real_sdk_jsonrpc_authenticates_and_isolates_principals"
        )
        sdk.setUp()
        self.addCleanup(sdk.doCleanups)
        self.sdk=sdk
        self.settings=SystemSettingsV10(
            str(signed.base.workspace/"fresh-native-settings.db"),
            environment={
                "FILE_STORE_MAX_BYTES":"16777216",
                "FILE_STORE_MAX_TOTAL_BYTES":"33554432",
            },
        )
        self.assertEqual(
            self.original_snapshot,signed.base.original_data,
        )

    def fresh_core_parameters(self,**changes):
        args={
            "preview_parameters":self.preview,
            "offline_install_parameters":self.install,
            "expected_source_commit":"a"*40,
            "settings":self.settings,
            "access_bridge":self.sdk.fixture.bridge,
            "original_signed_gateway_factory":
                lambda store:self.sdk.fixture.new_gateway(
                    settings=self.settings,file_store_status=store.status,
                    file_upload=store,
                ),
            "public_host":HOST,
            "fresh_witness_host_key":self.fresh_witness_key,
            "fresh_knowledge_event_host_key":self.fresh_knowledge_key,
            "fresh_scheduler_event_host_key":self.fresh_scheduler_key,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return args

    def build(self,**changes):
        return assemble_original_v10_first_fresh_signed_core_by_host(
            **self.fresh_core_parameters(**changes)
        )

    @staticmethod
    async def rpc(client,name,args,headers,ident):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def test_signed_native_first_boot_three_domains_without_ANY_v9_mount(self):
        host=self.build()
        self.addCleanup(host.close)
        status=host.recheck_by_host()
        self.assertFalse(status["installed_v9_source_required"])
        self.assertTrue(status["original_first_party_FileStore_Knowledge_Scheduler_bound"])
        self.assertTrue(status["original_first_party_nine_native_databases_bound"])
        self.assertFalse(status["real_Rust_Runner_attached_to_fresh_Core"])
        self.assertFalse(status["legacy_SMTP_IMAP_or_mail_worker_enabled"])
        self.assertFalse(host.projects.scheduler.status()["autonomous_execution"])
        self.assertFalse(host.projects.scheduler.list_owners())
        self.assertIsNone(host.mailbox)
        signed_owner=self.sdk.fixture.admin_principal
        self.assertFalse(host.projects.scheduler.list_owners())
        # Direct untrusted domain writes without a verified signed MCP
        # context must not bypass the native Core's owner/tenant gate.
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            host.knowledge.knowledge.create_item(
                kind="memory",owner_id=signed_owner,project_id="tenant-a",
                title="unauthorized",content="must not commit",
            )
        saved=host.files.store.save_bytes(
            owner_id=signed_owner,project_id="tenant-a",
            filename="fresh-first-party-signed-source-free.txt",
            data=b"first signed native v10 Core has NO legacy data",
        )
        headers={**self.sdk.headers,"Host":HOST}

        async def run():
            async with host.original_app.router.lifespan_context(
                host.original_app
            ):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    listed=await client.post("/mcp",headers=headers,json={
                        "jsonrpc":"2.0","id":7000,"method":"tools/list",
                    })
                    self.assertEqual(listed.status_code,200,listed.text[:200])
                    names={entry["name"] for entry in listed.json()["result"]["tools"]}
                    self.assertEqual(names,{
                        "v10_core_files","v10_core_knowledge","v10_core_projects_tasks",
                        "v10_core_mail_accounts","v10_core_events",
                        "postmaster_search","postmaster_describe","postmaster_execute","postmaster_catalog",
                    })
                    projects=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_project","name":"First fresh signed project",
                    },headers,7001)
                    self.assertEqual(projects.status_code,200,projects.text[:240])
                    jobs=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_reminder",
                        "title":"First fresh native reminder",
                        "when_utc":"2035-01-01T10:00:00+00:00",
                    },headers,7002)
                    self.assertEqual(jobs.status_code,200,jobs.text[:240])
                    self.assertIn("First fresh native reminder",jobs.text)
                    knowledge=await self.rpc(client,"v10_core_knowledge",{
                        "action":"create","kind":"memory",
                        "title":"First fresh native Knowledge",
                        "content":"Original first-party empty v10 directly initialized.",
                    },headers,7003)
                    self.assertEqual(knowledge.status_code,200,knowledge.text[:240])
                    self.assertIn("First fresh native Knowledge",knowledge.text)
                    listing=await self.rpc(client,"v10_core_files",{
                        "action":"list",
                    },headers,7004)
                    self.assertEqual(listing.status_code,200,listing.text[:240])
                    self.assertIn(saved["id"],listing.text)
                    from urllib.parse import urlencode
                    for params in ({"section":"knowledge","tab":"files"},
                                   {"section":"knowledge","tab":"files","record_id":saved["id"]}):
                        browser=await client.get("/workspace/v10?"+urlencode(params),headers=headers)
                        self.assertEqual(browser.status_code,200,browser.text[:200])
                        self.assertIn("fresh-first-party-signed-source-free.txt",browser.text)
                        self.assertNotIn("first signed native v10 Core has NO legacy data",browser.text)
                    found=await self.rpc(client,"v10_core_knowledge",{
                        "action":"search","query":"first-party empty",
                    },headers,7005)
                    self.assertEqual(found.status_code,200,found.text[:240])
                    self.assertIn("First fresh native Knowledge",found.text)
                    spoof=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"projects","owner_id":"foreign",
                    },headers,7006)
                    self.assertEqual(spoof.status_code,403,spoof.text[:150])
                    forbidden=await self.rpc(client,"v10_core_plugin_invoke",{
                        "tool_id":"fake","arguments":{},
                    },headers,7007)
                    # Trusted host ASGI ingress refuses unregistered
                    # effectful guest plugin/mail routes BEFORE FastMCP.
                    # Original UID65532 OCI returned HTTP 403, not 200.
                    self.assertEqual(forbidden.status_code,403,forbidden.text[:150])
                    self.assertEqual(forbidden.text,"Forbidden")
                    mailbox=await self.rpc(client,"v10_core_mailbox",{
                        "action":"folders",
                    },headers,7008)
                    # The read-only mailbox name is on the trusted
                    # JSON-RPC whitelist for upgraded Core deployments,
                    # but NOT registered on a source-free fresh Core.
                    # The official SDK returns HTTP 200 + JSON-RPC
                    # unknown-tool error; it never creates mail accounts
                    # or performs an IMAP/provider call.
                    self.assertEqual(mailbox.status_code,200,mailbox.text[:150])
                    denied_mail=mailbox.json()
                    self.assertTrue(
                        "error" in denied_mail
                        or denied_mail.get("result",{}).get("isError") is True,
                        mailbox.text[:150],
                    )
        asyncio.run(run())
        self.assertEqual(
            host.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ],1,
        )
        self.assertEqual(
            host.projects.event_journal.audit_all()[
                "actual_signed_manual_only_job_events"
            ],1,
        )
        self.assertEqual(
            host.knowledge.knowledge.list_items(
                owner_id=signed_owner,project_id="tenant-a",
                include_global=False,limit=20,
            )[0]["title"],"First fresh native Knowledge",
        )
        self.assertEqual(
            host.projects.scheduler.list_jobs(
                owner_id=signed_owner,project_id="tenant-a",limit=20,
            )[0]["approval_mode"],"manual_only",
        )
        self.assertEqual(
            verify_original_v10_complete_offline_install(**self.install)[
                "original_pending_mail_in_core_full_wal_held"
            ],0,
        )
        self.signed.base.assert_original_untouched()
        host.close()

    def test_real_native_fresh_signed_mcp_TLS_and_exact_compiled_rust_child(self):
        binary=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        self.assertTrue(binary.is_file() and not binary.is_symlink())
        sha=hashlib.sha256(binary.read_bytes()).hexdigest()
        tls=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-fresh-native-rust-tls-",
        )
        self.addCleanup(tls.cleanup)
        ca,cert,key=_make_ephemeral_tls(Path(tls.name))
        ipc=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-fresh-native-rust-ipc-",
        )
        self.addCleanup(ipc.cleanup)
        identity=VerifiedArtifact(
            "com.postmaster.smoke","inst_smoke123",
            hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest(),
        )
        outside=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-outside-fresh-head-",
        )
        self.addCleanup(outside.cleanup)
        outside_root=Path(outside.name)
        outside_key=os.urandom(32)
        fresh_parameters=self.fresh_core_parameters()
        del fresh_parameters["preview_parameters"]
        del fresh_parameters["offline_install_parameters"]
        del fresh_parameters["expected_source_commit"]
        runtime=assemble_original_v10_both_modes_core_runner_by_host(
            mode="fresh",
            preview_parameters=self.preview,
            offline_install_parameters=self.install,
            expected_source_commit="a"*40,
            fresh_core_parameters=fresh_parameters,
            fresh_runner_parameters={
                "runner_binary":binary,
                "expected_original_runner_sha256":sha,
                "runner_private_directory":Path(ipc.name),
                "startup_signed_wit_identity":identity,
                "tls_cert_file":cert,
                "tls_key_file":key,
                "external_anchor_root":outside_root,
                "external_anchor_host_key":outside_key,
                "explicit_development_opt_in":True,
            },
            explicit_development_opt_in=True,
        )
        self.assertEqual(runtime.mode,"fresh")
        self.assertIsNone(runtime.host)
        host=runtime.core
        self.addCleanup(host.close)
        self.assertTrue(runtime.preflight_by_host()[
            "fresh_has_zero_original_v9_DATA"
        ])
        headers={**self.sdk.headers,"Host":HOST}

        async def live():
            task=asyncio.create_task(runtime.serve())
            port=await asyncio.wait_for(runtime.wait_until_ready(),timeout=30)
            self.assertIsNotNone(runtime.runner_pid)
            self.assertTrue(runtime.runtime._runner.healthy_by_host())
            verify=ssl.create_default_context(cafile=str(ca))
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                listed=await client.post("/mcp",headers=headers,json={
                    "jsonrpc":"2.0","id":8011,"method":"tools/list",
                })
                self.assertEqual(listed.status_code,200,listed.text[:240])
                names={t["name"] for t in listed.json()["result"]["tools"]}
                self.assertEqual(names,{
                    "v10_core_files","v10_core_knowledge","v10_core_projects_tasks",
                        "v10_core_mail_accounts","v10_core_events",
                        "postmaster_search","postmaster_describe","postmaster_execute","postmaster_catalog",
                })
                project=await self.rpc(client,"v10_core_projects_tasks",{
                    "action":"create_project","name":"Real first-install TLS project",
                },headers,8012)
                self.assertEqual(project.status_code,200,project.text[:240])
                knowledge=await self.rpc(client,"v10_core_knowledge",{
                    "action":"create","kind":"memory",
                    "title":"Real native fresh TLS Knowledge",
                    "content":"One fresh original Core and exact Rust child",
                },headers,8013)
                self.assertEqual(knowledge.status_code,200,knowledge.text[:240])
                self.assertIn("Real native fresh TLS Knowledge",knowledge.text)
                reminder=await self.rpc(client,"v10_core_projects_tasks",{
                    "action":"create_reminder",
                    "title":"Native fresh Rust signed manual reminder",
                    "when_utc":"2035-01-02T10:00:00+00:00",
                },headers,8014)
                self.assertEqual(reminder.status_code,200,reminder.text[:240])
                self.assertIn("Native fresh Rust signed manual reminder",reminder.text)
                unknown=await self.rpc(client,"v10_core_plugin_invoke",{
                    "tool_id":"untrusted","arguments":{},
                },headers,8015)
                # The live signed TLS ingress rejects the effectful,
                # unregistered plugin invoke route BEFORE FastMCP sees it.
                # 403 is correct here; accepting it as a fake tool-result
                # 200 would weaken the trusted host authorization fence.
                self.assertEqual(unknown.status_code,403,unknown.text[:120])
                self.assertEqual(unknown.text,"Forbidden")
                runtime.request_shutdown_by_host("operator")
            return await asyncio.wait_for(task,timeout=22)

        receipt=asyncio.run(live())
        self.assertTrue(receipt[
            "source_free_fresh_original_first_party_Core_plus_compiled_Rust"
        ])
        self.assertTrue(receipt[
            "original_signed_JWT_FastMCP_TLS_port_served_then_drained"
        ])
        self.assertTrue(receipt[
            "real_linux_kernel_parent_pidfd_runner_probed_and_reaped"
        ])
        self.assertTrue(receipt[
            "durable_fresh_independent_signed_generation_HEAD_completed"
        ])
        self.assertEqual(receipt["clean_signed_fresh_generation"],1)
        self.assertTrue(receipt["fresh_host_outside_durable_head_published"])
        self.assertFalse(
            receipt["fresh_independent_EXTERNAL_head_anchor_publication_required"]
        )
        head_one=receipt["trusted_independent_host_generation_head_sha256"]
        self.assertEqual(len(head_one),64)
        self.assertFalse(receipt["production_ready"])
        self.assertIsNone(runtime.runner_pid)
        self.assertTrue(host._closed)
        # NEVER reopen SQLite after signed HEAD seal: even a read-only
        # connection might affect physical -shm bytes. The next Core
        # performs all witness validation BEFORE touching any SQLite and
        # then re-audits both native same-WAL HMAC event chains.
        # Reboot the SAME truly source-free first-party SQLite/blobs ONLY
        # after an EXTERNALLY PINNED signed head has been verified before
        # any new FileStore/Knowledge/Scheduler constructor opens SQLite.
        ipc2=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-fresh-native-rust-restart-ipc-",
        )
        self.addCleanup(ipc2.cleanup)
        # No model, operator-supplied "latest" SHA, or unsafe discovery.
        # The trusted host reads the independent HMAC-journal under flock
        # and supplies EXACT previous generation before opening any DB.
        params_two=self.fresh_core_parameters()
        for field in ("preview_parameters","offline_install_parameters",
                      "expected_source_commit"):
            del params_two[field]
        real_runner={
            "runner_binary":binary,
            "expected_original_runner_sha256":sha,
            "runner_private_directory":Path(ipc2.name),
            "startup_signed_wit_identity":identity,
            "tls_cert_file":cert,"tls_key_file":key,
            "external_anchor_root":outside_root,
            "external_anchor_host_key":outside_key,
            "explicit_development_opt_in":True,
        }
        # The trusted host cannot be tricked into using a caller-supplied
        # stale or future HEAD even if an attacker knows the live SHA format.
        with self.assertRaises(V10BothModesOriginalHostDenied):
            assemble_original_v10_both_modes_core_runner_by_host(
                mode="fresh",
                preview_parameters=self.preview,
                offline_install_parameters=self.install,
                expected_source_commit="a"*40,
                fresh_core_parameters={
                    **params_two,
                    "externally_pinned_fresh_head_sha256":"f"*64,
                    "expected_prior_clean_fresh_generation":1,
                },
                fresh_runner_parameters=real_runner,
                explicit_development_opt_in=True,
            )
        second=assemble_original_v10_both_modes_core_runner_by_host(
            mode="fresh",
            preview_parameters=self.preview,
            offline_install_parameters=self.install,
            expected_source_commit="a"*40,
            fresh_core_parameters=params_two,
            fresh_runner_parameters=real_runner,
            explicit_development_opt_in=True,
        )
        self.addCleanup(second.core.close)
        self.assertEqual(
            second.core.recheck_by_host()["fresh_signed_prior_clean_generation"],1,
        )
        self.assertEqual(
            second.core.recheck_by_host()["fresh_native_knowledge_signed_atomic_event_count"],1,
        )
        self.assertEqual(
            second.core.recheck_by_host()["fresh_native_scheduler_signed_atomic_event_count"],1,
        )
        async def live_two():
            service=asyncio.create_task(second.serve())
            port=await asyncio.wait_for(second.wait_until_ready(),timeout=30)
            self.assertIsNotNone(second.runner_pid)
            verify=ssl.create_default_context(cafile=str(ca))
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                knowledge=await self.rpc(client,"v10_core_knowledge",{
                    "action":"search","query":"native fresh TLS",
                },headers,8221)
                self.assertEqual(knowledge.status_code,200,knowledge.text[:240])
                self.assertIn("Real native fresh TLS Knowledge",knowledge.text)
                jobs=await self.rpc(client,"v10_core_projects_tasks",{
                    "action":"jobs",
                },headers,8222)
                self.assertEqual(jobs.status_code,200,jobs.text[:240])
                self.assertIn("Native fresh Rust signed manual reminder",jobs.text)
                second.request_shutdown_by_host("operator")
            return await asyncio.wait_for(service,timeout=22)
        receipt_two=asyncio.run(live_two())
        self.assertEqual(receipt_two["clean_signed_fresh_generation"],2)
        self.assertTrue(receipt_two["fresh_host_outside_durable_head_published"])
        confirmed=FreshOutsideHostHead(
            anchor_root=outside_root,private_core_root=host.private_root,
            expected_source_commit="a"*40,
            expected_archive_sha256=host.signed_archive_sha256,
            host_key=outside_key,
        )
        try:
            self.assertEqual(confirmed.prior(),(
                2,receipt_two["trusted_independent_host_generation_head_sha256"]
            ))
        finally:
            confirmed.close()
        self.assertNotEqual(
            receipt_two["trusted_independent_host_generation_head_sha256"],
            head_one,
        )
        self.assertTrue(second.core._closed)
        self.assertIsNone(second.runner_pid)
        # No SQLite reads after HEAD2 sealed; a third Core must first
        # verify exact externally pinned physical bytes and HMAC chain.
        self.assertFalse(receipt_two["production_ready"])
        self.assertEqual(
            verify_original_v10_complete_offline_install(**self.install)[
                "original_pending_mail_in_core_full_wal_held"
            ],0,
        )
        self.signed.base.assert_original_untouched()

    def test_original_first_party_knowledge_and_reminder_rollback_on_event_failure(self):
        host=self.build()
        self.addCleanup(host.close)
        identity=self.sdk.fixture.bridge.authenticate_headers(self.sdk.headers)
        scope=(identity.caller.principal_id,identity.caller.tenant_id)
        knowledge=host.knowledge.knowledge
        scheduler=host.projects.scheduler
        self.assertEqual(
            host.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ],0,
        )
        self.assertEqual(
            host.projects.event_journal.audit_all()[
                "actual_signed_manual_only_job_events"
            ],0,
        )
        # REAL original KnowledgeStore._audit is invoked after native
        # FTS5/chunks/revision writes but BEFORE their same WAL COMMIT.
        with patch.object(
            host.knowledge.event_journal,
            "append_under_first_party_sql_transaction",
            side_effect=V10FreshAtomicEventDenied("injected WAL failure"),
        ):
            with knowledge._v10_signed_event_guard(identity,scope):
                with self.assertRaises(V10FreshAtomicEventDenied):
                    knowledge.create_item(
                        kind="memory",owner_id=scope[0],project_id=scope[1],
                        title="MUST-NOT-COMMIT-KNOWLEDGE",
                        content="original FTS5 revision rollback",
                        actor="signed-core-mcp",
                    )
        with knowledge._conn(read_only=True) as db:
            for table in (
                "knowledge_items","knowledge_audit","knowledge_revisions",
                "knowledge_chunks","knowledge_fts",
            ):
                self.assertEqual(
                    db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0],0,
                    table,
                )
        with scheduler._v10_signed_event_guard(identity,scope):
            scheduler.create_project(
                owner_id=scope[0],project_id=scope[1],
                name="Signed first-party atomic event project",
            )
        # REAL original SchedulerEngine._record is invoked after native
        # job INSERT but BEFORE COMMIT, without a mail worker/provider.
        with patch.object(
            host.projects.event_journal,
            "append_under_first_party_sql_transaction",
            side_effect=V10FreshAtomicEventDenied("injected WAL failure"),
        ):
            with scheduler._v10_signed_event_guard(identity,scope):
                with self.assertRaises(V10FreshAtomicEventDenied):
                    scheduler.create_job(
                        owner_id=scope[0],project_id=scope[1],
                        title="MUST-NOT-COMMIT-SCHEDULER",description="",
                        action_type="reminder",execution_profile_id=None,
                        payload={},schedule_type="once",
                        schedule_value="2035-02-01T10:00:00+00:00",
                        timezone="UTC",approval_mode="manual_only",
                    )
        with scheduler._connect(read_only=True) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0],0)
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM job_history").fetchone()[0],0,
            )
        self.assertFalse(scheduler.status()["autonomous_execution"])
        self.assertEqual(
            host.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ],0,
        )
        self.assertEqual(
            host.projects.event_journal.audit_all()[
                "actual_signed_manual_only_job_events"
            ],0,
        )
        with knowledge._v10_signed_event_guard(identity,scope):
            knowledge.create_item(
                kind="memory",owner_id=scope[0],project_id=scope[1],
                title="ATOMIC-NATIVE-KNOWLEDGE",
                content="HMAC event after original FTS5 in same WAL",
                actor="signed-core-mcp",
            )
        with scheduler._v10_signed_event_guard(identity,scope):
            scheduler.create_job(
                owner_id=scope[0],project_id=scope[1],
                title="ATOMIC-NATIVE-REMINDER",description="",
                action_type="reminder",execution_profile_id=None,payload={},
                schedule_type="once",schedule_value="2035-02-02T10:00:00+00:00",
                timezone="UTC",approval_mode="manual_only",
            )
        self.assertEqual(
            host.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ],1,
        )
        self.assertEqual(
            host.projects.event_journal.audit_all()[
                "actual_signed_manual_only_job_events"
            ],1,
        )
        self.signed.base.assert_original_untouched()

    def test_fresh_core_keeps_sqlite_sidecars_and_blobs_private_until_close(self):
        # The ambient CI process may have a public 0022 umask. SQLite's
        # -wal/-shm and FileStore blobs can appear AFTER constructor chmod.
        # Core must guard their creation for its entire live lifetime.
        before=os.umask(0o077)
        os.umask(before)
        host=self.build()
        self.addCleanup(host.close)
        live_mask=os.umask(0o077)
        os.umask(live_mask)
        self.assertEqual(live_mask,0o077)
        host.files.store.save_bytes(
            owner_id=self.sdk.fixture.admin_principal,
            project_id="tenant-a",
            filename="private-blob-during-signed-fresh-host.bin",
            data=b"private and independently sealed",
        )
        files=[p for p in host.private_root.rglob("*") if p.is_file()]
        self.assertGreaterEqual(len(files),4)
        for file in files:
            self.assertEqual(
                stat.S_IMODE(file.lstat().st_mode),0o600,
                "fresh Core created a group/world-readable SQLite sidecar or blob",
            )
        host.close()
        restored=os.umask(0o077)
        os.umask(restored)
        self.assertEqual(restored,before)

    def test_fresh_first_party_original_mail_accounts_and_analytics_are_native_empty_encrypted_and_inert(self):
        host=self.build()
        self.addCleanup(host.close)
        native=host.mail_native
        self.assertIsInstance(native,FreshNativeMailAnalytics)
        self.assertIsInstance(native.accounts,MailAccountStore)
        self.assertIsInstance(native.analytics,EmailAnalyticsStore)
        self.assertEqual(native.accounts.list_accounts(),[])
        proof=native.audit_empty_source_free_by_host()
        self.assertTrue(proof["actual_first_party_encrypted_MailAccountStore_bound"])
        self.assertTrue(proof["actual_first_party_EmailAnalyticsStore_bound"])
        self.assertFalse(proof["original_v9_mail_accounts_or_credentials_imported"])
        self.assertFalse(proof["real_IMAP_SMTP_provider_or_public_tracking_started"])
        self.assertEqual(proof["native_email_accounts"],0)
        self.assertEqual(proof["native_email_campaigns"],0)
        self.assertFalse(host.recheck_by_host()[
            "native_email_account_owner_provisioning_enabled"
        ])
        for name in (
            "mail_accounts.db","mail_accounts.key",
            "email_analytics.db","email_analytics.key",
        ):
            file=host.private_root/name
            self.assertTrue(file.is_file())
            self.assertFalse(file.is_symlink())
            self.assertEqual(stat.S_IMODE(file.lstat().st_mode),0o600)
            self.assertEqual(file.lstat().st_nlink,1)
        self.assertEqual(len((host.private_root/"email_analytics.key").read_bytes()),32)
        self.assertEqual(len((host.private_root/"mail_accounts.key").read_bytes()),45)
        self.assertNotEqual(
            (host.private_root/"email_analytics.key").read_bytes(),
            (host.private_root/"mail_accounts.key").read_bytes()[:32],
        )
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            native.accounts.save_account(account_id="legacy-forbidden")
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            native.analytics.record_open("nonexistent")
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            native.analytics.create_campaign(account_id="forbidden")
        self.assertEqual(native.accounts.list_accounts(),[])
        self.signed.base.assert_original_untouched()

    def test_fresh_encrypted_keys_and_native_mail_analytics_SQLite_survive_two_signed_generations(self):
        host=self.build()
        self.addCleanup(host.close)
        # Exercise the actual source-free Core, including the real strict
        # wire guard and JWT session. No private test-only SDK app.
        headers={**self.sdk.headers,"Host":HOST}
        async def structured_roundtrip(core,*,create):
            import json
            async with core.original_app.router.lifespan_context(core.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=core.app),
                    base_url=ORIGIN,trust_env=False,timeout=30.0,
                ) as client:
                    ident=9100
                    async def call(name,args):
                        nonlocal ident
                        ident+=1
                        result=await self.rpc(client,name,args,headers,ident)
                        self.assertEqual(result.status_code,200,result.text[:180])
                        result=result.json()["result"]
                        self.assertFalse(result.get("isError"),str(result)[:180])
                        return result.get("structuredContent") or json.loads(next(
                            x["text"] for x in result["content"] if x["type"]=="text"))
                    if create:
                        initial=await call("postmaster_catalog",{})
                        create_project=next(x for x in initial["operations"] if x["operation_id"]=="projects.create")
                        await call("postmaster_execute",{"operation_id":"projects.create",
                            "expected_schema_digest":create_project["schema_digest"],
                            "arguments":{"name":"Native database project"}})
                    catalog=await call("postmaster_catalog",{})
                    self.assertTrue(catalog["complete"])
                    operations={x["operation_id"]:x for x in catalog["operations"]}
                    self.assertIn("database.db_create_table",operations)
                    self.assertNotIn("database.db_delete",operations)
                    self.assertFalse(catalog["full_v9_product_parity_verified"])
                    self.assertEqual(catalog["native_attachment_import_direct_tool"],"v10_core_files")
                    self.assertTrue({"knowledge.create","knowledge.search","tasks.create_reminder",
                        "tasks.list","files.list","files.inspect","mail_accounts.list","events.knowledge",
                        "events.scheduler"}<=set(operations))
                    self.assertNotIn("mail.messages",operations)
                    async def native(op,**args):
                        self.assertNotIn("action",operations[op]["input_schema"]["properties"])
                        return await call("postmaster_execute",{"operation_id":op,
                            "expected_schema_digest":operations[op]["schema_digest"],"arguments":args})
                    if create:
                        created=await native("knowledge.create",kind="memory",title="Progressive native memory",content="persisted memory")
                        iid=created["item"]["id"]
                        await native("knowledge.update",item_id=iid,expected_revision=1,content="updated content")
                        history=await native("knowledge.history",item_id=iid)
                        self.assertEqual([r["revision"] for r in history["revisions"]],[2,1])
                        restored=await native("knowledge.restore",item_id=iid,revision=1,expected_revision=2)
                        self.assertEqual(restored["item"]["revision"],3)
                        self.assertEqual(restored["item"]["content"],"persisted memory")
                        audit=await native("knowledge.audit",item_id=iid)
                        self.assertEqual(len(audit["events"]),3)
                        await native("tasks.create_reminder",title="Progressive native reminder",when_utc="2035-01-03T10:00:00+00:00")
                    self.assertIn("Progressive native memory",str(await native("knowledge.search",query="persisted memory")))
                    self.assertEqual((await native("knowledge.status"))["memories"],1)
                    bundle=await native("knowledge.export",limit=1)
                    self.assertTrue(bundle["complete"])
                    self.assertEqual(bundle["items"][0]["revision"],3)
                    from urllib.parse import urlencode
                    for params,marker in (
                        ({"section":"knowledge","tab":"memories"},"Progressive native memory"),
                        ({"section":"knowledge","tab":"memories","q":"persisted memory"},"Progressive native memory"),
                        ({"section":"knowledge","tab":"memories","record_id":bundle["items"][0]["id"]},"persisted memory"),
                        ({"section":"knowledge","tab":"memories","record_id":bundle["items"][0]["id"],"view":"history"},"updated content"),
                    ):
                        browser=await client.get("/workspace/v10?"+urlencode(params),headers=headers)
                        self.assertEqual(browser.status_code,200,browser.text[:200])
                        self.assertIn(marker,browser.text)
                    jobs=await native("tasks.list",status="scheduled")
                    job=next(j for j in jobs["jobs"] if j["title"]=="Progressive native reminder")
                    jid=job["id"]
                    self.assertEqual((await native("tasks.inspect",job_id=jid))["job"]["id"],jid)
                    self.assertEqual((await native("tasks.history",job_id=jid))["events"][0]["event_type"],"created")
                    calendar=await native("tasks.calendar",start_utc="2035-01-03T00:00:00Z",end_utc="2035-01-04T00:00:00Z")
                    self.assertEqual([j["id"] for j in calendar["jobs"]],[jid])
                    from urllib.parse import urlencode
                    for params,marker in (
                        ({"section":"tasks","tab":"agenda"},"Progressive native reminder"),
                        ({"section":"tasks","tab":"calendar","mode":"week","day":"2035-01-03","tz":"Europe/Rome"},"Progressive native reminder"),
                        ({"section":"tasks","tab":"calendar","mode":"month","day":"2035-01-03"},"Progressive native reminder"),
                        ({"section":"tasks","tab":"agenda","job_id":jid},"created"),
                    ):
                        browser=await client.get("/workspace/v10?"+urlencode(params),headers=headers)
                        self.assertEqual(browser.status_code,200,browser.text[:200])
                        self.assertIn(marker,browser.text)
                        self.assertNotIn("payload_json",browser.text)
                    self.assertEqual((await native("tasks.status"))["total"],1)
                    self.assertFalse((await native("tasks.due"))["execution_enabled"])
                    preview=await native("tasks.preview_schedule",schedule_type="once",schedule_value="2035-01-03T10:00:00Z",timezone="UTC")
                    self.assertEqual(len(preview["occurrences_utc"]),1)
                    self.assertIn("files",await native("files.list"))
                    self.assertEqual((await native("mail_accounts.list"))["count"],0)
                    await native("events.knowledge")
                    forged_action=await self.rpc(client,"postmaster_execute",{
                        "operation_id":"knowledge.list",
                        "expected_schema_digest":operations["knowledge.list"]["schema_digest"],
                        "arguments":{"action":"delete","item_id":"foreign"}},headers,9190)
                    self.assertEqual(forged_action.status_code,200)
                    self.assertTrue(forged_action.json().get("error") or forged_action.json().get("result",{}).get("isError"))
                    async def execute(name,**args):
                        op="database."+name
                        return await call("postmaster_execute",{"operation_id":op,
                            "expected_schema_digest":operations[op]["schema_digest"],
                            "arguments":{"project_id":"tenant-a","table":"inventory",**args}})
                    if create:
                        await execute("db_create_table",columns=[{"name":"amount","type":"integer"}])
                        await execute("db_insert",values={"amount":29})
                    result=await execute("db_query")
                    self.assertEqual(result["rows"][0]["amount"],29)
                    db_url="/workspace/v10?section=knowledge&tab=database"
                    for suffix,marker in (("","inventory"),("&q=inventory","inventory"),
                                          ("&table=inventory","<td>29</td>")):
                        browser=await client.get(db_url+suffix,headers=headers)
                        self.assertEqual(browser.status_code,200,browser.text[:200])
                        self.assertIn(marker,browser.text)
                        self.assertNotIn("physical_name",browser.text)
                    forbidden=await client.get(db_url+"&table=inventory&sql=SELECT",headers=headers)
                    self.assertEqual(forbidden.status_code,400)
                    forged=await self.rpc(client,"postmaster_catalog",{"owner_id":"foreign"},headers,9191)
                    self.assertEqual(forged.status_code,403)
                    hidden=await self.rpc(client,"db_query",{"project_id":"tenant-a","table":"inventory"},headers,9192)
                    self.assertEqual(hidden.status_code,403)
                    return result["rows"][0]["_row_id"]
        initial_row=asyncio.run(structured_roundtrip(host,create=True))
        self.assertEqual(host.recheck_by_host()["fresh_native_structured_data_rows"],1)
        names=(
            "mail_accounts.db","mail_accounts.key",
            "email_analytics.db","email_analytics.key","structured-data.db",
        )
        before={n:hashlib.sha256((host.private_root/n).read_bytes()).hexdigest()
                for n in names}
        first=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=host,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=host.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        head=first["trusted_external_head_sha256_for_next_process"]
        self.assertEqual(first["clean_signed_fresh_generation"],1)
        host.close()
        resumed=self.build(
            externally_pinned_fresh_head_sha256=head,
            expected_prior_clean_fresh_generation=1,
        )
        self.addCleanup(resumed.close)
        self.assertEqual(
            resumed.recheck_by_host()["fresh_signed_prior_clean_generation"],1,
        )
        self.assertEqual(resumed.mail_native.accounts.list_accounts(),[])
        self.assertEqual(asyncio.run(structured_roundtrip(resumed,create=False)),initial_row)
        self.assertEqual(resumed.recheck_by_host()["fresh_native_structured_data_rows"],1)
        self.assertEqual(resumed.mail_native.audit_empty_source_free_by_host()[
            "native_email_tracking_events"
        ],0)
        for name in ("mail_accounts.key","email_analytics.key"):
            self.assertEqual(
                hashlib.sha256((resumed.private_root/name).read_bytes()).hexdigest(),
                before[name],
            )
        second=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=resumed,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=resumed.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        self.assertEqual(second["clean_signed_fresh_generation"],2)
        resumed.close()
        self.signed.base.assert_original_untouched()

    def test_fresh_original_encrypted_key_tamper_refuses_second_signed_Core_before_any_SQL(self):
        host=self.build()
        self.addCleanup(host.close)
        first=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=host,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=host.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        prior=first["trusted_external_head_sha256_for_next_process"]
        host.close()
        target=host.private_root/"mail_accounts.key"
        with target.open("ab") as out:
            out.write(b"altered-original-credential-key")
            out.flush()
            os.fsync(out.fileno())
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(
                externally_pinned_fresh_head_sha256=prior,
                expected_prior_clean_fresh_generation=1,
            )
        self.assertTrue(target.exists())
        self.signed.base.assert_original_untouched()

    def test_fresh_mail_analytics_unknown_legacy_import_and_tracking_env_are_refused(self):
        root=self.install["workspace"]/(
            "fresh-first-party-native-core-"+self.install["job_id"]
        )
        with patch.dict(os.environ,{
            "MAIL_EMAIL":"unapproved@source.invalid",
            "MAIL_PASSWORD":"never-import-this-legacy-secret",
        }):
            with self.assertRaises(V10FirstFreshNativeCoreDenied):
                self.build()
        self.assertFalse(root.exists())
        with patch.dict(os.environ,{
            "PUBLIC_EMAIL_BASE_URL":"https://unapproved.invalid",
        }):
            with self.assertRaises(V10FirstFreshNativeCoreDenied):
                self.build()
        self.assertFalse(root.exists())
        self.signed.base.assert_original_untouched()

    def test_fresh_loaded_encryption_keys_cannot_be_replaced_with_valid_same_size_bytes_while_core_is_live(self):
        host=self.build()
        self.addCleanup(host.close)
        account_key=host.private_root/"mail_accounts.key"
        analytic_key=host.private_root/"email_analytics.key"
        original_account=account_key.read_bytes()
        original_analytics=analytic_key.read_bytes()
        replacement=Fernet.generate_key()+b"\n"
        self.assertNotEqual(replacement,original_account)
        self.assertEqual(len(replacement),len(original_account))
        with account_key.open("wb") as out:
            out.write(replacement)
            out.flush()
            os.fsync(out.fileno())
        self.assertEqual(stat.S_IMODE(account_key.lstat().st_mode),0o600)
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            host.recheck_by_host()
        # Restore ONLY the independent disposable test key in the same
        # active Core; no auto-replay or outside authority is created.
        with account_key.open("wb") as out:
            out.write(original_account)
            out.flush()
            os.fsync(out.fileno())
        self.assertEqual(host.mail_native.audit_empty_source_free_by_host()[
            "native_email_accounts"
        ],0)
        swap=os.urandom(32)
        self.assertNotEqual(swap,original_analytics)
        with analytic_key.open("wb") as out:
            out.write(swap)
            out.flush()
            os.fsync(out.fileno())
        self.assertEqual(stat.S_IMODE(analytic_key.lstat().st_mode),0o600)
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            host.recheck_by_host()
        self.assertEqual(host.mail_native.accounts.list_accounts(),[])
        self.signed.base.assert_original_untouched()

    def test_fresh_complete_eight_original_store_schemas_are_empty_and_private(self):
        host=self.build()
        self.addCleanup(host.close)
        native=host.mail_native
        self.assertIsInstance(native.mailbox,MailboxCacheStore)
        self.assertIsInstance(native.contacts,ContactBook)
        self.assertIsInstance(native.tracking_approvals,TrackingApprovalStore)
        inventory=native.audit_empty_source_free_by_host()
        self.assertTrue(inventory[
            "original_first_party_eight_native_store_schemas_bound"
        ])
        self.assertTrue(inventory["actual_first_party_MailboxCacheStore_bound"])
        self.assertTrue(inventory["actual_first_party_ContactBook_bound"])
        self.assertTrue(inventory["actual_first_party_TrackingApprovalStore_bound"])
        self.assertEqual(native.mailbox.list_mailboxes("not-configured"),[])
        self.assertEqual(native.contacts.list()["count"],0)
        self.assertTrue(host.recheck_by_host()[
            "original_first_party_eight_native_store_schemas_bound"
        ])
        for name in (
            "files.db","knowledge.db","scheduler.db",
            "mail_accounts.db","email_analytics.db",
            "mailbox_cache.db","contacts.db","tracking_approvals.db","structured-data.db",
        ):
            target=host.private_root/name
            self.assertTrue(target.is_file(),name)
            self.assertFalse(target.is_symlink(),name)
            self.assertEqual(target.lstat().st_nlink,1)
            self.assertEqual(stat.S_IMODE(target.lstat().st_mode),0o600)
            with closing(sqlite3.connect(
                target.as_uri()+"?mode=ro",uri=True,
            )) as db:
                db.execute("PRAGMA query_only=ON")
                self.assertEqual(db.execute(
                    "PRAGMA quick_check(1)"
                ).fetchone()[0],"ok")
        self.signed.base.assert_original_untouched()

    def test_fresh_eight_original_stores_refuse_mail_cache_contacts_and_tracking_side_effects(self):
        host=self.build()
        self.addCleanup(host.close)
        native=host.mail_native
        for callback in (
            lambda:native.mailbox.replace_mailboxes(
                "first-source-free",[],"2035-01-01"
            ),
            lambda:native.mailbox.store_body(
                "fresh","INBOX","1",b"untrusted",truncated=False,
            ),
            lambda:native.contacts.save(
                email="unconsented@invalid.example",
            ),
            lambda:native.contacts.set_ignored(
                email="unconsented@invalid.example",
            ),
            lambda:native.tracking_approvals.create(
                operation="send",intent={"email":"unapproved"},
            ),
            lambda:native.tracking_approvals.consume(
                "unapproved",operation="send",intent={"email":"unapproved"},
            ),
        ):
            with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
                callback()
        receipt=native.audit_empty_source_free_by_host()
        for key in (
            "native_email_cached_mailboxes",
            "native_email_cached_messages",
            "native_contacts","native_tracking_approvals",
        ):
            self.assertEqual(receipt[key],0)
        self.assertFalse(receipt[
            "original_v9_reliability_mail_or_network_started"
        ])
        self.signed.base.assert_original_untouched()

    def test_fresh_original_mailbox_or_tracking_SQLite_tamper_before_reopen_refuses_signed_generation(self):
        host=self.build()
        self.addCleanup(host.close)
        first=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=host,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=host.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        expected_head=first["trusted_external_head_sha256_for_next_process"]
        host.close()
        target=host.private_root/"tracking_approvals.db"
        with target.open("ab") as out:
            out.write(b"altered-original-one-use-approvals-after-clean-head")
            out.flush()
            os.fsync(out.fileno())
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(
                externally_pinned_fresh_head_sha256=expected_head,
                expected_prior_clean_fresh_generation=1,
            )
        self.assertTrue(target.exists())
        self.signed.base.assert_original_untouched()

    def test_fresh_rejects_external_cache_or_approval_db_paths_before_creating_eight_native_stores(self):
        root=self.install["workspace"]/(
            "fresh-first-party-native-core-"+self.install["job_id"]
        )
        for name in (
            "MAILBOX_CACHE_DB_PATH",
            "POSTMASTER_MCP_PENDING_APPROVAL_DB_PATH",
        ):
            with self.subTest(name=name):
                with patch.dict(os.environ,{
                    name:"/data/old-legacy-v9-must-not-be-imported.db",
                }):
                    with self.assertRaises(V10FirstFreshNativeCoreDenied):
                        self.build()
                self.assertFalse(root.exists())
        self.signed.base.assert_original_untouched()

    @staticmethod
    def dormant_fields():
        return {
            "label":"Native first owner mail",
            "email_address":"source-free-new@invalid.example",
            "imap_host":"imap.invalid.example",
            "imap_port":"993",
            "imap_security":"ssl",
            "imap_username":"source-free-new@invalid.example",
            "imap_password":"not-real-imap-secret-111",
            "smtp_host":"smtp.invalid.example",
            "smtp_port":"465",
            "smtp_security":"ssl",
            "smtp_username":"source-free-new@invalid.example",
            "smtp_password":"not-real-smtp-secret-222",
        }

    async def signed_owner_account_flow(
        self,host,*,attempts:tuple[str,...]=("valid",),
    ):
        result=[]
        async with host.original_app.router.lifespan_context(host.original_app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=host.app),
                base_url=ORIGIN,trust_env=False,
                timeout=httpx.Timeout(30.0),
            ) as client:
                headers={"Cf-Access-Jwt-Assertion":self.sdk.fixture.token}
                home=await client.get("/owner/v10/accounts",headers=headers)
                self.assertEqual(home.status_code,200,home.text[:240])
                self.assertEqual(home.headers["cache-control"].split(",")[0],"no-store")
                self.assertNotIn(self.dormant_fields()["imap_password"],home.text)
                token_match=re.search(
                    r'name="csrf" value="([A-Za-z0-9_-]{43})"',home.text,
                )
                self.assertIsNotNone(token_match,home.text[:240])
                csrf=token_match.group(1)
                for attempt in attempts:
                    payload={"csrf":csrf,**self.dormant_fields()}
                    if attempt=="bad-csrf":
                        payload["csrf"]="A"*43
                    if attempt=="duplicate-parameter":
                        payload["unknown_mail_egress"]="yes"
                    origin=("https://another-origin.invalid"
                            if attempt=="bad-origin" else ORIGIN)
                    response=await client.post(
                        "/owner/v10/accounts",
                        headers={**headers,"Origin":origin},
                        data=payload,
                    )
                    result.append((attempt,response))
                foreign_token=self.sdk.fixture.sign(subject="person-2")
                foreign=await client.get(
                    "/owner/v10/accounts",
                    headers={"Cf-Access-Jwt-Assertion":foreign_token},
                )
                forged=await client.get(
                    "/owner/v10/accounts",
                    headers={"Cf-Access-Jwt-Assertion":"forged-JWT"},
                )
                self.assertEqual(foreign.status_code,200,foreign.text[:200])
                self.assertEqual(forged.status_code,403)
                result.append(("foreign",foreign))
                result.append(("forged",forged))
        return result

    def test_fresh_actual_signed_HTTPS_owner_enrolls_encrypted_dormant_account_same_original_SQLite_WAL(self):
        host=self.build()
        self.addCleanup(host.close)
        outcomes=asyncio.run(self.signed_owner_account_flow(
            host,attempts=("valid",),
        ))
        submitted=outcomes[0][1]
        self.assertEqual(submitted.status_code,200,submitted.text[:260])
        self.assertIn("Encrypted dormant account saved",submitted.text)
        self.assertIn("source-free-new@invalid.example",submitted.text)
        for secret in (
            self.dormant_fields()["imap_password"],
            self.dormant_fields()["smtp_password"],
        ):
            self.assertNotIn(secret,submitted.text)
            self.assertNotIn(secret,(
                host.private_root/"mail_accounts.db"
            ).read_bytes().decode("latin-1"))
        self.assertNotIn("source-free-new@invalid.example",outcomes[1][1].text)
        self.assertEqual(outcomes[2][1].status_code,403)
        proof=host.mail_native.enrollment.audit_by_host()
        self.assertEqual(proof["signed_original_owner_dormant_accounts"],1)
        self.assertTrue(proof["every_account_owner_tenant_bound_same_WAL_HMAC"])
        self.assertTrue(proof["every_account_disabled_without_SMTP_or_IMAP"])
        self.assertEqual(host.recheck_by_host()["fresh_encrypted_mail_accounts"],1)
        with host.mail_native.accounts._connect(read_only=True) as db:
            row=db.execute(
                "SELECT enabled,is_default,tracking_default,amp_enabled,"
                "amp_registered FROM mail_accounts"
            ).fetchone()
            self.assertEqual(tuple(row),(0,0,0,0,0))
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_fresh_account_owner_events"
            ).fetchone()[0],1)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.assertFalse(host.mail_native.public_tracking_allowed)
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            host.mail_native.accounts.list_accounts()
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            host.mail_native.accounts.get_account(
                include_secrets=True,
            )
        owner=host.mail_native.enrollment.list_own(headers={
            "Cf-Access-Jwt-Assertion":self.sdk.fixture.token,
        })
        self.assertEqual(len(owner),1)
        self.assertEqual(owner[0]["state"],"encrypted-dormant-no-provider")
        self.signed.base.assert_original_untouched()

    def test_fresh_owner_CSFR_origin_and_extra_fields_refused_without_creating_account(self):
        host=self.build()
        self.addCleanup(host.close)
        outcomes=asyncio.run(self.signed_owner_account_flow(
            host,attempts=(
                "bad-csrf","bad-origin","duplicate-parameter","valid","valid",
            ),
        ))
        self.assertEqual(
            [x.status_code for _,x in outcomes[:5]],
            [403,403,403,200,403],
        )
        self.assertEqual(host.mail_native.enrollment.audit_by_host()[
            "signed_original_owner_dormant_accounts"
        ],1)
        self.assertEqual(host.recheck_by_host()["fresh_encrypted_mail_accounts"],1)
        self.signed.base.assert_original_untouched()

    def test_fresh_signed_owner_dormant_credential_survives_two_clean_HMAC_HEAD_generations(self):
        host=self.build()
        self.addCleanup(host.close)
        result=asyncio.run(self.signed_owner_account_flow(host))
        self.assertEqual(result[0][1].status_code,200)
        key_before=(host.private_root/"mail_accounts.key").read_bytes()
        first=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=host,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=host.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        prior=first["trusted_external_head_sha256_for_next_process"]
        host.close()
        resumed=self.build(
            externally_pinned_fresh_head_sha256=prior,
            expected_prior_clean_fresh_generation=1,
        )
        self.addCleanup(resumed.close)
        self.assertEqual(resumed.recheck_by_host()["fresh_encrypted_mail_accounts"],1)
        self.assertEqual(
            resumed.mail_native.enrollment.audit_by_host()[
                "signed_original_owner_dormant_accounts"
            ],1,
        )
        self.assertEqual((resumed.private_root/"mail_accounts.key").read_bytes(),key_before)
        second=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=resumed,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=resumed.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        self.assertEqual(second["clean_signed_fresh_generation"],2)
        resumed.close()
        self.signed.base.assert_original_untouched()

    def test_fresh_owner_first_party_HMAC_auth_binding_tamper_fails_closed_before_any_provider(self):
        host=self.build()
        self.addCleanup(host.close)
        result=asyncio.run(self.signed_owner_account_flow(host))
        self.assertEqual(result[0][1].status_code,200)
        with host.mail_native.accounts._connect() as db:
            db.execute(
                "UPDATE v10_fresh_account_owner_events SET event_mac=?"
                " WHERE seq=1",("f"*64,),
            )
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            host.recheck_by_host()
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()

    def test_fresh_owner_atomic_SQLite_account_and_tenant_HMAC_rolls_back_on_partial_error(self):
        host=self.build()
        self.addCleanup(host.close)
        owner=host.mail_native.enrollment
        # The original MCP SDK StreamableHTTP session manager has ONE
        # lifespan for each signed Core host. Do NOT start a second event
        # loop/lifespan on the SAME app after the intentionally failed
        # account POST. Instead retry under the SAME genuine active
        # RS256 owner HTTPS connection with a NEW single-use CSRF.
        async def original_one_host_lifetime():
            headers={"Cf-Access-Jwt-Assertion":self.sdk.fixture.token}
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    async def one_csrf()->str:
                        home=await client.get("/owner/v10/accounts",headers=headers)
                        self.assertEqual(home.status_code,200,home.text[:240])
                        found=re.search(
                            r'name="csrf" value="([A-Za-z0-9_-]{43})"',
                            home.text,
                        )
                        self.assertIsNotNone(found,home.text[:240])
                        return found.group(1)
                    first=await one_csrf()
                    with patch.object(
                        owner,"_mac",
                        side_effect=RuntimeError("test-only HMAC event refusal"),
                    ):
                        failed=await client.post(
                            "/owner/v10/accounts",
                            headers={**headers,"Origin":ORIGIN},
                            data={"csrf":first,**self.dormant_fields()},
                        )
                    self.assertEqual(failed.status_code,403)
                    with host.mail_native.accounts._connect(read_only=True) as db:
                        for table in (
                            "mail_accounts","v10_fresh_account_owners",
                            "v10_fresh_account_owner_events",
                        ):
                            self.assertEqual(
                                db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0],
                                0,table,
                            )
                    self.assertEqual(owner.audit_by_host()[
                        "signed_original_owner_dormant_accounts"
                    ],0)
                    self.assertEqual(
                        host.recheck_by_host()["fresh_encrypted_mail_accounts"],0,
                    )
                    # A failed HMAC commits no original account, cannot
                    # reuse its consumed CSRF and cannot silently retry
                    # any SMTP. New explicit signed owner GET+POST only.
                    stale=await client.post(
                        "/owner/v10/accounts",
                        headers={**headers,"Origin":ORIGIN},
                        data={"csrf":first,**self.dormant_fields()},
                    )
                    self.assertEqual(stale.status_code,403)
                    next_csrf=await one_csrf()
                    self.assertNotEqual(first,next_csrf)
                    passed=await client.post(
                        "/owner/v10/accounts",
                        headers={**headers,"Origin":ORIGIN},
                        data={"csrf":next_csrf,**self.dormant_fields()},
                    )
                    self.assertEqual(passed.status_code,200,passed.text[:240])
                    self.assertIn("Encrypted dormant account saved",passed.text)
                    self.assertNotIn(
                        self.dormant_fields()["smtp_password"],passed.text,
                    )
        asyncio.run(original_one_host_lifetime())
        self.assertEqual(owner.audit_by_host()[
            "signed_original_owner_dormant_accounts"
        ],1)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()

    def test_fresh_owner_cannot_promote_disabled_account_through_original_legacy_store_or_client(self):
        host=self.build()
        self.addCleanup(host.close)
        result=asyncio.run(self.signed_owner_account_flow(host))
        self.assertEqual(result[0][1].status_code,200)
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            host.mail_native.accounts.save_account(
                account_id="native-alias",label="forbidden",
            )
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            host.mail_native.accounts.get_account(
                include_secrets=True,
            )
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            host.mail_native.accounts.resolve_id()
        with host.mail_native.accounts._connect() as db:
            db.execute("UPDATE mail_accounts SET enabled=1")
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            host.recheck_by_host()
        self.assertEqual(self.sdk.fixture.bridge,host.access_bridge)
        self.signed.base.assert_original_untouched()


    def test_signed_owner_HTTPS_rotates_only_own_dormant_passwords_without_mail(self):
        host=self.build()
        self.addCleanup(host.close)
        owner=host.mail_native.enrollment
        headers={"Cf-Access-Jwt-Assertion":self.sdk.fixture.token}
        record=owner.create_dormant(
            headers=headers,csrf=owner.issue_one_use_csrf(headers=headers),
            fields=self.dormant_fields(),
        )
        account_id=record["id"]
        rotated_imap="new-imap-secret-only-11"
        rotated_smtp="new-smtp-secret-only-22"
        async def live():
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    page=await client.get("/owner/v10/accounts",headers=headers)
                    self.assertEqual(page.status_code,200,page.text[:200])
                    found=re.search(
                        r'name="csrf" value="([A-Za-z0-9_-]{43})"',page.text,
                    )
                    self.assertIsNotNone(found)
                    token=found.group(1)
                    data={
                        "csrf":token,"account_id":account_id,
                        "imap_password":rotated_imap,
                        "smtp_password":rotated_smtp,
                    }
                    saved=await client.post(
                        "/owner/v10/accounts/rotate",
                        headers={**headers,"Origin":ORIGIN},data=data,
                    )
                    self.assertEqual(saved.status_code,200,saved.text[:240])
                    self.assertIn("credentials rotated",saved.text)
                    self.assertNotIn(rotated_imap,saved.text)
                    self.assertNotIn(rotated_smtp,saved.text)
                    replay=await client.post(
                        "/owner/v10/accounts/rotate",
                        headers={**headers,"Origin":ORIGIN},data=data,
                    )
                    self.assertEqual(replay.status_code,403)
                    foreign={"Cf-Access-Jwt-Assertion":
                             self.sdk.fixture.sign(subject="person-2")}
                    foreign_page=await client.get(
                        "/owner/v10/accounts",headers=foreign,
                    )
                    self.assertEqual(foreign_page.status_code,200)
                    self.assertNotIn(account_id,foreign_page.text)
                    foreign_csrf=re.search(
                        r'name="csrf" value="([A-Za-z0-9_-]{43})"',
                        foreign_page.text,
                    ).group(1)
                    denied=await client.post(
                        "/owner/v10/accounts/rotate",
                        headers={**foreign,"Origin":ORIGIN},
                        data={**data,"csrf":foreign_csrf},
                    )
                    self.assertEqual(denied.status_code,403)
                    rejected=await client.post(
                        "/owner/v10/accounts/rotate",
                        headers={**headers,"Origin":ORIGIN},
                        data={**data,"csrf":token,"enabled":"1"},
                    )
                    self.assertEqual(rejected.status_code,403)
        asyncio.run(live())
        with host.mail_native.accounts._connect(read_only=True) as db:
            row=db.execute(
                "SELECT * FROM mail_accounts WHERE id=?",(account_id,),
            ).fetchone()
            self.assertEqual((
                row["enabled"],row["is_default"],row["tracking_default"],
            ),(0,0,0))
            self.assertEqual(
                host.mail_native.accounts._fernet.decrypt(
                    row["imap_password_enc"].encode("ascii"),
                ).decode("utf-8"),rotated_imap,
            )
            self.assertEqual(
                host.mail_native.accounts._fernet.decrypt(
                    row["smtp_password_enc"].encode("ascii"),
                ).decode("utf-8"),rotated_smtp,
            )
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_fresh_account_credential_rotations"
            ).fetchone()[0],1)
        self.assertEqual(owner.audit_by_host()[
            "signed_original_owner_dormant_accounts"
        ],1)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()

    def test_owner_credential_rotation_HMAC_failure_rolls_back_original_SQLite_credentials(self):
        host=self.build()
        self.addCleanup(host.close)
        owner=host.mail_native.enrollment
        headers={"Cf-Access-Jwt-Assertion":self.sdk.fixture.token}
        account_id=owner.create_dormant(
            headers=headers,csrf=owner.issue_one_use_csrf(headers=headers),
            fields=self.dormant_fields(),
        )["id"]
        def ciphertext():
            with host.mail_native.accounts._connect(read_only=True) as db:
                row=db.execute(
                    "SELECT imap_password_enc,smtp_password_enc FROM mail_accounts WHERE id=?",
                    (account_id,),
                ).fetchone()
                return tuple(row)
        before=ciphertext()
        csrf=owner.issue_one_use_csrf(headers=headers)
        with patch.object(
            owner,"_rotation_mac",side_effect=RuntimeError("test-only failpoint"),
        ):
            with self.assertRaises(FreshDormantAccountDenied):
                owner.rotate_dormant_credentials(
                    headers=headers,csrf=csrf,account_id=account_id,
                    imap_password="replace-imap-password-888",
                    smtp_password="replace-smtp-password-999",
                )
        self.assertEqual(ciphertext(),before)
        with host.mail_native.accounts._connect(read_only=True) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_fresh_account_credential_rotations"
            ).fetchone()[0],0)
        self.assertEqual(owner.audit_by_host()[
            "signed_original_owner_dormant_accounts"
        ],1)
        with self.assertRaises(FreshDormantAccountDenied):
            owner.rotate_dormant_credentials(
                headers=headers,csrf=csrf,account_id=account_id,
                imap_password="replace-imap-password-888",
                smtp_password="replace-smtp-password-999",
            )
        owner.rotate_dormant_credentials(
            headers=headers,csrf=owner.issue_one_use_csrf(headers=headers),
            account_id=account_id,
            imap_password="replace-imap-password-888",
            smtp_password="replace-smtp-password-999",
        )
        self.assertNotEqual(ciphertext(),before)
        self.assertEqual(host.recheck_by_host()["fresh_encrypted_mail_accounts"],1)
        self.signed.base.assert_original_untouched()

    def test_signed_owner_dormant_rotation_HMAC_tamper_and_clean_restart(self):
        host=self.build()
        self.addCleanup(host.close)
        owner=host.mail_native.enrollment
        headers={"Cf-Access-Jwt-Assertion":self.sdk.fixture.token}
        account_id=owner.create_dormant(
            headers=headers,csrf=owner.issue_one_use_csrf(headers=headers),
            fields=self.dormant_fields(),
        )["id"]
        for n in range(2):
            owner.rotate_dormant_credentials(
                headers=headers,csrf=owner.issue_one_use_csrf(headers=headers),
                account_id=account_id,
                imap_password="secret-imap-rotation-"+str(n),
                smtp_password="secret-smtp-rotation-"+str(n),
            )
        self.assertEqual(host.recheck_by_host()["fresh_encrypted_mail_accounts"],1)
        sealed=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=host,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=host.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        host.close()
        resumed=self.build(
            externally_pinned_fresh_head_sha256=sealed[
                "trusted_external_head_sha256_for_next_process"
            ],
            expected_prior_clean_fresh_generation=1,
        )
        self.addCleanup(resumed.close)
        self.assertEqual(
            resumed.mail_native.enrollment.audit_by_host()[
                "signed_original_owner_dormant_accounts"
            ],1)
        with resumed.mail_native.accounts._connect() as db:
            db.execute(
                "UPDATE v10_fresh_account_credential_rotations "
                "SET event_mac=? WHERE seq=1",("f"*64,),
            )
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            resumed.recheck_by_host()
        self.assertFalse(resumed.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()


    def test_fresh_actual_signed_MCP_lists_ONLY_own_encrypted_dormant_mail_metadata(self):
        host=self.build()
        self.addCleanup(host.close)
        owner=host.mail_native.enrollment
        jwt_headers={"Cf-Access-Jwt-Assertion":self.sdk.fixture.token}
        account=owner.create_dormant(
            headers=jwt_headers,csrf=owner.issue_one_use_csrf(headers=jwt_headers),
            fields=self.dormant_fields(),
        )
        account_id=account["id"]
        headers={**self.sdk.headers,"Host":HOST}

        async def live():
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    result=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"list",
                    },headers,8510)
                    self.assertEqual(result.status_code,200,result.text[:250])
                    self.assertIn(account_id,result.text)
                    self.assertIn("encrypted-dormant-no-provider",result.text)
                    self.assertNotIn(
                        self.dormant_fields()["imap_password"],result.text,
                    )
                    self.assertNotIn(
                        self.dormant_fields()["smtp_password"],result.text,
                    )
                    inspect=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"inspect","account_id":account_id,
                    },headers,8511)
                    self.assertEqual(inspect.status_code,200,inspect.text[:250])
                    self.assertIn(account_id,inspect.text)
                    foreign={**headers,"Cf-Access-Jwt-Assertion":
                             self.sdk.fixture.sign(subject="person-2")}
                    other=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"list",
                    },foreign,8512)
                    self.assertEqual(other.status_code,200,other.text[:240])
                    self.assertNotIn(account_id,other.text)
                    denied=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"inspect","account_id":account_id,
                    },foreign,8513)
                    self.assertNotIn(account_id,denied.text)
                    forged=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"list","principal_id":"forged",
                    },headers,8514)
                    self.assertEqual(forged.status_code,403)
                    forbidden=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"activate","account_id":account_id,
                    },headers,8515)
                    self.assertNotIn(account_id,forbidden.text)
                    self.assertNotIn("imap_password_enc",result.text)
                    self.assertNotIn("smtp_password_enc",result.text)
        asyncio.run(live())
        self.assertEqual(owner.audit_by_host()[
            "signed_original_owner_dormant_accounts"
        ],1)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()

    def test_fresh_MCP_mail_metadata_requires_original_host_and_never_grants_transport(self):
        host=self.build()
        self.addCleanup(host.close)
        headers={**self.sdk.headers,"Host":HOST}
        async def live():
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    all_tools=await client.post("/mcp",headers=headers,json={
                        "jsonrpc":"2.0","id":8600,"method":"tools/list",
                    })
                    self.assertEqual(all_tools.status_code,200)
                    names={entry["name"] for entry in
                           all_tools.json()["result"]["tools"]}
                    self.assertIn("v10_core_mail_accounts",names)
                    self.assertNotIn("v10_core_mail_send",names)
                    self.assertNotIn("v10_core_mail_activate",names)
                    invalid=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"list","smtp_password":"forbidden",
                    },headers,8601)
                    self.assertEqual(invalid.status_code,403)
                    bad=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"inspect","account_id":"../../mail_accounts.db",
                    },headers,8602)
                    self.assertEqual(bad.status_code,403)
                    self.assertEqual(bad.text,"Forbidden")
                    self.assertNotIn("mail_accounts.db",bad.text)
                    unsigned=await self.rpc(client,"v10_core_mail_accounts",{
                        "action":"list",
                    },{"Host":HOST},8603)
                    self.assertEqual(unsigned.status_code,403)
        asyncio.run(live())
        with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
            host.mail_native.accounts.get_account(include_secrets=True)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.assertFalse(host.mail_native.public_tracking_allowed)
        self.signed.base.assert_original_untouched()



    def native_event_materializer(self,host):
        """One original signed Core and its independent generic HMAC WAL."""
        root=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-real-native-generic-materialization-",
        )
        self.addCleanup(root.cleanup)
        signed=self.sdk.fixture.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":self.sdk.fixture.token,
        })
        surfaces=SurfaceRegistry(
            [
                Surface(
                    "knowledge.create","event",1,"after_commit",
                    "a"*64,"knowledge.read",
                ),
                Surface(
                    "scheduler.reminder.created","event",1,"after_commit",
                    "b"*64,"scheduler.read",
                ),
            ],
            can_publish=lambda *_:False,
            can_view=lambda caller,_:caller==signed.caller,
        )
        source=CoreGenericTransactionalEventOutboxV10(
            root=Path(root.name),host_hmac_key=b"A"*32,
            surfaces=surfaces,explicit_development_opt_in=True,
            initialize_new_database=True,
        )
        materializer=NativeCoreSourceEventMaterializer(
            host=host,outbox=source,
            independent_host_hmac_key=b"B"*32,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        return signed,source,materializer

    def test_native_source_events_to_generic_core_outbox_are_real_and_idempotent(self):
        host=self.build()
        self.addCleanup(host.close)
        headers={**self.sdk.headers,"Host":HOST}

        async def original_native_mutation():
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    p=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_project","name":"Native generic bridge",
                    },headers,8860)
                    self.assertEqual(p.status_code,200)
                    k=await self.rpc(client,"v10_core_knowledge",{
                        "action":"create","kind":"memory",
                        "title":"DO-NOT-MATERIALIZE-TITLE",
                        "content":"DO-NOT-MATERIALIZE-PRIVATE-CONTENT",
                    },headers,8861)
                    self.assertEqual(k.status_code,200)
                    j=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_reminder",
                        "title":"DO-NOT-MATERIALIZE-JOB-TITLE",
                        "when_utc":"2035-02-02T10:00:00+00:00",
                    },headers,8862)
                    self.assertEqual(j.status_code,200)
        asyncio.run(original_native_mutation())
        signed,outbox,bridge=self.native_event_materializer(host)
        self.assertEqual(outbox.audit_all()["event_count"],0)
        knowledge=bridge.forward_page_by_host(
            identity=signed,domain="knowledge",
            explicit_owner_approval=True,
        )
        self.assertEqual(len(knowledge.forwarded),1)
        self.assertTrue(knowledge.original_native_source_HMAC_verified)
        self.assertFalse(knowledge.guest_execution_or_provider_egress_enabled)
        self.assertEqual(outbox.audit_all()["event_count"],1)
        again=bridge.forward_page_by_host(
            identity=signed,domain="knowledge",
            explicit_owner_approval=True,
        )
        self.assertEqual(again.forwarded,knowledge.forwarded)
        self.assertEqual(outbox.audit_all()["event_count"],1)
        scheduler=bridge.forward_page_by_host(
            identity=signed,domain="scheduler",
            explicit_owner_approval=True,
        )
        self.assertEqual(len(scheduler.forwarded),1)
        self.assertEqual(outbox.audit_all()["event_count"],2)
        self.assertEqual(
            bridge.audit_by_host()["signed_original_source_link_count"],2,
        )
        with closing(outbox._connect(readonly=True)) as db:
            rows=db.execute(
                "SELECT * FROM v10_extension_events ORDER BY seq"
            ).fetchall()
            self.assertEqual(len(rows),2)
            payload=str([dict(row) for row in rows])
            self.assertNotIn("DO-NOT-MATERIALIZE-TITLE",payload)
            self.assertNotIn("DO-NOT-MATERIALIZE-PRIVATE-CONTENT",payload)
            self.assertNotIn("DO-NOT-MATERIALIZE-JOB-TITLE",payload)
        foreign=self.sdk.fixture.bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":
                self.sdk.fixture.sign(subject="person-2"),
        })
        other=bridge.forward_page_by_host(
            identity=foreign,domain="knowledge",
            explicit_owner_approval=True,
        )
        self.assertEqual(other.forwarded,())
        self.assertEqual(outbox.audit_all()["event_count"],2)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()


    def test_native_to_generic_materialization_rollback_revoke_and_HMAC_tamper(self):
        host=self.build()
        self.addCleanup(host.close)
        headers={**self.sdk.headers,"Host":HOST}

        async def original_native_mutation():
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    result=await self.rpc(client,"v10_core_knowledge",{
                        "action":"create","kind":"memory",
                        "title":"One original first-party audited source",
                        "content":"Original SQL mutation survives generic rollback",
                    },headers,8890)
                    self.assertEqual(result.status_code,200)
        asyncio.run(original_native_mutation())
        identity,outbox,bridge=self.native_event_materializer(host)
        with self.assertRaises(NativeCoreOutboxMaterializationDenied):
            bridge.forward_page_by_host(
                identity=identity,domain="knowledge",
                explicit_owner_approval=False,
            )
        with patch.object(
            outbox,"append_under_domain_transaction",
            side_effect=RuntimeError("CI fault inside generic WAL"),
        ):
            with self.assertRaises(NativeCoreOutboxMaterializationDenied):
                bridge.forward_page_by_host(
                    identity=identity,domain="knowledge",
                    explicit_owner_approval=True,
                )
        self.assertEqual(outbox.audit_all()["event_count"],0)
        self.assertEqual(
            bridge.audit_by_host()["signed_original_source_link_count"],0,
        )
        self.assertEqual(host.knowledge.event_journal.audit_all()[
            "fresh_native_atomic_signed_event_count"
        ],1)
        retried=bridge.forward_page_by_host(
            identity=identity,domain="knowledge",
            explicit_owner_approval=True,
        )
        self.assertEqual(len(retried.forwarded),1)
        self.assertEqual(outbox.audit_all()["event_count"],1)
        authority=self.sdk.fixture.bridge._authority
        authority.revoke_session_by_host(
            identity.host_session_id,
            authorized_actor=identity.caller.principal_id,
            user_confirmed=True,
        )
        with self.assertRaises(NativeCoreOutboxMaterializationDenied):
            bridge.forward_page_by_host(
                identity=identity,domain="knowledge",
                explicit_owner_approval=True,
            )
        self.assertEqual(outbox.audit_all()["event_count"],1)
        with outbox._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE v10_native_source_links SET payload_sha256=? "
                "WHERE seq=1",("0"*64,),
            )
        with self.assertRaises(NativeCoreOutboxMaterializationDenied):
            bridge.audit_by_host()
        self.signed.base.assert_original_untouched()

    def test_native_signed_MCP_events_are_real_first_party_WAL_and_scoped(self):
        host=self.build()
        self.addCleanup(host.close)
        headers={**self.sdk.headers,"Host":HOST}
        async def live():
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    p=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_project","name":"Real event project",
                    },headers,8710)
                    self.assertEqual(p.status_code,200)
                    k=await self.rpc(client,"v10_core_knowledge",{
                        "action":"create","kind":"memory",
                        "title":"PRIVATE-KNOWLEDGE-NO-EVENT-TEXT",
                        "content":"MUST-NOT-BE-IN-EVENT-RESULT",
                    },headers,8711)
                    self.assertEqual(k.status_code,200)
                    j=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_reminder",
                        "title":"PRIVATE-JOB-NO-EVENT-TEXT",
                        "when_utc":"2035-02-01T10:00:00+00:00",
                    },headers,8712)
                    self.assertEqual(j.status_code,200)
                    ke=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge",
                    },headers,8713)
                    self.assertEqual(ke.status_code,200,ke.text[:250])
                    self.assertIn("knowledge.create",ke.text)
                    self.assertIn("source_first_party_HMAC_audited",ke.text)
                    self.assertNotIn("PRIVATE-KNOWLEDGE-NO-EVENT-TEXT",ke.text)
                    self.assertNotIn("MUST-NOT-BE-IN-EVENT-RESULT",ke.text)
                    se=await self.rpc(client,"v10_core_events",{
                        "domain":"scheduler",
                    },headers,8714)
                    self.assertEqual(se.status_code,200,se.text[:250])
                    self.assertIn("scheduler.reminder.created",se.text)
                    self.assertNotIn("PRIVATE-JOB-NO-EVENT-TEXT",se.text)
                    url="/workspace/v10?section=analytics&tab=overview"
                    browser=await client.get(url,headers=headers)
                    self.assertEqual(browser.status_code,200,browser.text[:250])
                    self.assertIn("knowledge.create",browser.text)
                    self.assertIn("scheduler.reminder.created",browser.text)
                    for secret in ("PRIVATE-KNOWLEDGE-NO-EVENT-TEXT","MUST-NOT-BE-IN-EVENT-RESULT",
                                   "PRIVATE-JOB-NO-EVENT-TEXT"):
                        self.assertNotIn(secret,browser.text)
                    events="/workspace/v10?section=analytics&tab=events"
                    scheduler=await client.get(events+"&event_domain=scheduler",headers=headers)
                    self.assertEqual(scheduler.status_code,200,scheduler.text[:250])
                    self.assertIn("scheduler.reminder.created",scheduler.text)
                    self.assertNotIn("knowledge.create",scheduler.text)
                    filtered=await client.get(events+"&event_domain=knowledge&q=nomatch",headers=headers)
                    self.assertEqual(filtered.status_code,200,filtered.text[:250])
                    self.assertNotIn("knowledge.create",filtered.text)
                    for suffix in ("&event_domain=mail","&event_cursor=v1.1."+"0"*64,
                                   "&event_domain=knowledge&owner_id=forged"):
                        self.assertEqual((await client.get(events+suffix,headers=headers)).status_code,400)
                    forged=await client.get(events+"&event_domain=knowledge&event_cursor=v1.1."+"0"*64,headers=headers)
                    self.assertEqual(forged.status_code,403)
                    foreign={**headers,"Cf-Access-Jwt-Assertion":
                             self.sdk.fixture.sign(subject="person-2")}
                    other=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge",
                    },foreign,8715)
                    self.assertEqual(other.status_code,200)
                    self.assertNotIn("knowledge.create",other.text)
                    other_job=await self.rpc(client,"v10_core_events",{
                        "domain":"scheduler",
                    },foreign,8716)
                    self.assertEqual(other_job.status_code,200)
                    self.assertNotIn("scheduler.reminder.created",other_job.text)
                    foreign_page=await client.get(url,headers=foreign)
                    self.assertEqual(foreign_page.status_code,200,foreign_page.text[:250])
                    self.assertNotIn("knowledge.create",foreign_page.text)
                    self.assertNotIn("scheduler.reminder.created",foreign_page.text)
                    spoof=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge","principal_id":"forged",
                    },headers,8717)
                    self.assertEqual(spoof.status_code,403)
        asyncio.run(live())
        self.assertEqual(host.knowledge.event_journal.audit_all()[
            "fresh_native_atomic_signed_event_count"
        ],1)
        self.assertEqual(host.projects.event_journal.audit_all()[
            "fresh_native_atomic_signed_event_count"
        ],1)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()


    def test_native_signed_MCP_events_cursor_scoped_one_page_no_dispatch(self):
        host=self.build()
        self.addCleanup(host.close)
        headers={**self.sdk.headers,"Host":HOST}
        async def live():
            async with host.original_app.router.lifespan_context(host.original_app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=host.app),
                    base_url=ORIGIN,trust_env=False,
                    timeout=httpx.Timeout(30.0),
                ) as client:
                    for n in range(1,22):
                        created=await self.rpc(client,"v10_core_knowledge",{
                            "action":"create","kind":"memory",
                            "title":f"Private cursor event {n}",
                            "content":f"Never transmit original body {n}",
                        },headers,8800+n)
                        self.assertEqual(created.status_code,200)
                    first=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge","limit":1,
                    },headers,8723)
                    self.assertEqual(first.status_code,200,first.text[:230])
                    self.assertIn("has_more",first.text)
                    self.assertIn("knowledge.create",first.text)
                    matches=re.findall(
                        r"v1\.[1-9][0-9]{0,5}\.[a-f0-9]{64}",first.text,
                    )
                    self.assertTrue(matches,first.text[:450])
                    follow=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge","limit":1,"cursor":matches[0],
                    },headers,8724)
                    self.assertEqual(follow.status_code,200)
                    self.assertIn("knowledge.create",follow.text)
                    self.assertNotEqual(first.text,follow.text)
                    foreign={**headers,"Cf-Access-Jwt-Assertion":
                             self.sdk.fixture.sign(subject="person-2")}
                    rejected=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge","cursor":matches[0],
                    },foreign,8725)
                    self.assertNotIn("knowledge.create",rejected.text)
                    forged=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge","cursor":"v1.1."+"0"*64,
                    },headers,8726)
                    self.assertNotIn("knowledge.create",forged.text)
                    overflow=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge","limit":1000,
                    },headers,8727)
                    self.assertEqual(overflow.status_code,403)
                    extraneous=await self.rpc(client,"v10_core_events",{
                        "domain":"knowledge","dispatch":True,
                    },headers,8728)
                    self.assertEqual(extraneous.status_code,403)
                    url="/workspace/v10?section=analytics&tab=events&event_domain=knowledge"
                    browser=await client.get(url,headers=headers)
                    self.assertEqual(browser.status_code,200,browser.text[:250])
                    self.assertEqual(browser.text.count("<td>knowledge.create</td>"),20)
                    cursors=re.findall(r"event_cursor=(v1\.[1-9][0-9]{0,5}\.[a-f0-9]{64})",browser.text)
                    self.assertEqual(len(cursors),1)
                    self.assertIn("Next events",browser.text)
                    more=await client.get(url+"&event_cursor="+cursors[0],headers=headers)
                    self.assertEqual(more.status_code,200,more.text[:250])
                    self.assertEqual(more.text.count("<td>knowledge.create</td>"),1)
                    self.assertNotIn("Next events",more.text)
                    self.assertNotIn("Never transmit original body",more.text)
                    denied=await client.get(url+"&event_cursor="+cursors[0],headers=foreign)
                    self.assertEqual(denied.status_code,403)
                    cross=await client.get(url.replace("=knowledge","=scheduler")+"&event_cursor="+cursors[0],headers=headers)
                    self.assertEqual(cross.status_code,403)
        asyncio.run(live())
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()

    def test_fresh_actual_ninth_original_reliability_first_party_schema_shares_analytics_and_is_empty(self):
        host=self.build()
        self.addCleanup(host.close)
        native=host.mail_native
        self.assertIsInstance(native.reliability,ReliabilityStore)
        self.assertEqual(native.reliability.db_path,native.analytics.db_path)
        self.assertFalse((host.private_root/"reliability.db").exists())
        self.assertEqual(native.reliability.list_suppressions(),[])
        self.assertEqual(native.reliability.list_attempts(),[])
        with native.reliability._connect(read_only=True) as db:
            tables={
                row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            self.assertTrue({
                "delivery_attempts","recipient_suppressions",
                "suppression_events","conversation_events",
                "tracking_deliveries",
            }<=tables)
            columns={
                row[1] for row in db.execute(
                    "PRAGMA table_info(tracking_deliveries)"
                )
            }
            self.assertTrue(
                set(ReliabilityStore.DELIVERY_COLUMNS)<=columns,
            )
        status=native.audit_empty_source_free_by_host()
        self.assertTrue(status[
            "original_first_party_ninth_ReliabilityStore_shares_analytics_SQLite"
        ])
        for name in (
            "native_delivery_reliability_attempts",
            "native_recipient_suppressions",
            "native_bounce_and_conversation_events",
        ):
            self.assertEqual(status[name],0)
        self.assertFalse(status["native_legacy_SMTP_retry_or_transport_authorized"])
        self.assertEqual(host.recheck_by_host()[
            "fresh_native_SMTP_attempts_suppression_and_DSN_events"
        ],0)
        self.signed.base.assert_original_untouched()

    def test_fresh_original_ninth_reliability_disallows_attempt_retry_suppress_bounce_DSN_and_inbound(self):
        host=self.build()
        self.addCleanup(host.close)
        rel=host.mail_native.reliability
        for action in (
            lambda:rel.record_attempt(
                operation_id="no-send",delivery_id="fake",account_id="none",
                recipient="fake@example.invalid",attempt_number=1,
                state="sent",message_id="none",idempotency_key="fake",
            ),
            lambda:rel.suppress(
                "fake@example.invalid",reason="unauthorized",
            ),
            lambda:rel.unsuppress(
                "fake@example.invalid",
            ),
            lambda:rel.record_bounce(
                recipient="fake@example.invalid",classification="hard",
            ),
            lambda:rel.correlate_delivery({}),
            lambda:rel.process_inbound(
                b"From: fake@example.invalid\r\n\r\n",
            ),
        ):
            with self.assertRaises(V10FreshNativeMailAnalyticsDenied):
                action()
        self.assertEqual(rel.list_attempts(),[])
        self.assertEqual(rel.list_suppressions(),[])
        self.assertEqual(host.mail_native.audit_empty_source_free_by_host()[
            "native_bounce_and_conversation_events"
        ],0)
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()

    def test_fresh_ninth_reliability_tamper_refuses_signed_Core_although_no_old_v9_data(self):
        host=self.build()
        self.addCleanup(host.close)
        self.assertEqual(host.mail_native.reliability.list_suppressions(),[])
        with host.mail_native.reliability._connect() as db:
            db.execute(
                "INSERT INTO recipient_suppressions("
                "recipient,active,reason,source,created_at,updated_at)"
                "VALUES(?,?,?,?,?,?)",
                (
                    "unconsented@invalid.example",1,"test-only",
                    "malicious-bypass","2035-01-01","2035-01-01",
                ),
            )
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            host.recheck_by_host()
        self.assertFalse(host.mail_native.smtp_imap_transport_allowed)
        self.signed.base.assert_original_untouched()

    def test_outside_host_HEAD_is_append_only_exclusive_and_tamper_fails_closed(self):
        outside=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-outside-fresh-head-",
        )
        self.addCleanup(outside.cleanup)
        root=Path(outside.name)
        key=os.urandom(32)
        receipt=verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=self.preview,
            offline_install_parameters=self.install,
        )
        def new_anchor():
            return FreshOutsideHostHead(
                anchor_root=root,
                private_core_root=self.install["workspace"]/(
                    "fresh-first-party-native-core-"+self.install["job_id"]
                ),
                expected_source_commit="a"*40,
                expected_archive_sha256=receipt["signed_archive_sha256"],
                host_key=key,
            )
        first=new_anchor()
        self.assertIsNone(first.prior())
        self.assertTrue(first.publish(
            generation=1,head_sha256="1"*64,
            expected_previous_head_sha256=None,
        )["external_host_append_only_head_published"])
        self.assertEqual(first.prior(),(1,"1"*64))
        # Two competing host processes/leases may not publish two HEADs.
        with self.assertRaises(V10OutsideFreshHeadDenied):
            new_anchor()
        with self.assertRaises(V10OutsideFreshHeadDenied):
            first.publish(
                generation=3,head_sha256="2"*64,
                expected_previous_head_sha256="1"*64,
            )
        first.close()
        reopened=new_anchor()
        self.assertEqual(reopened.prior(),(1,"1"*64))
        self.assertEqual(reopened.publish(
            generation=2,head_sha256="2"*64,
            expected_previous_head_sha256="1"*64,
        )["trusted_host_anchor_generation"],2)
        reopened.close()
        # A local tamper or torn receipt is never silently skipped.
        target=root/"host-head-00000001.json"
        with target.open("ab") as out:
            out.write(b"altered-after-fsync")
            out.flush()
            os.fsync(out.fileno())
        with self.assertRaises(V10OutsideFreshHeadDenied):
            new_anchor()
        self.signed.base.assert_original_untouched()

    def test_unsealed_fresh_crash_cannot_be_restarted_or_destroyed(self):
        host=self.build()
        self.addCleanup(host.close)
        host.close()
        root=host.private_root
        self.assertTrue(root.exists())
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build()
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(
                externally_pinned_fresh_head_sha256="0"*64,
                expected_prior_clean_fresh_generation=1,
            )
        self.assertTrue(root.exists())
        self.signed.base.assert_original_untouched()

    def test_fresh_signed_head_wrong_pin_and_sqlite_byte_tamper_block_reboot(self):
        host=self.build()
        self.addCleanup(host.close)
        first=seal_fresh_clean_host_head_under_core_lock_by_host(
            core=host,host_key=self.fresh_witness_key,
            expected_source_commit="a"*40,
            expected_archive_sha256=host.signed_archive_sha256,
            verified_no_further_sdk_writes=True,
            verified_runner_still_healthy=True,
        )
        head=first["trusted_external_head_sha256_for_next_process"]
        self.assertEqual(first["clean_signed_fresh_generation"],1)
        host.close()
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(
                externally_pinned_fresh_head_sha256="f"*64,
                expected_prior_clean_fresh_generation=1,
            )
        target=host.private_root/"knowledge.db"
        with target.open("ab") as out:
            out.write(b"v10-first-party-undisclosed-tamper")
            out.flush()
            os.fsync(out.fileno())
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(
                externally_pinned_fresh_head_sha256=head,
                expected_prior_clean_fresh_generation=1,
            )
        self.assertTrue(target.exists())
        self.signed.base.assert_original_untouched()

    def test_wrong_archive_source_or_upgrade_cannot_initialize_new_fresh_core(self):
        target=self.install["workspace"]/(
            "fresh-first-party-native-core-"+self.install["job_id"]
        )
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(expected_source_commit="b"*40)
        self.assertFalse(target.exists())
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(offline_install_parameters={
                **self.install,"job_id":"unrelated-signed-fresh",
            })
        self.assertFalse(target.exists())
        with self.assertRaises(V10FirstFreshNativeCoreDenied):
            self.build(preview_parameters={**self.preview,"mode":"upgrade"})
        self.assertFalse(target.exists())
        self.signed.base.assert_original_untouched()


if __name__=="__main__":
    unittest.main()
