"""Real original v9→v10 private SchedulerEngine manual reminder atomic event.

Three mandatory source-backed nonroot offline cases. NO scheduler worker,
SMTP/IMAP/network or fabricated replacement DB. Original source and
independent v9 rollback must remain immutable.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest

import httpx

from test_v10_actual_original_three_domain_signed_core_runtime import (
    RealOriginalThreeDomainSignedCoreIntegrationTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from v10_original_scheduler_atomic_manual_event_journal import (
    OriginalV10SchedulerAtomicManualEventJournal,
    OriginalV10SchedulerEventDenied,
)
from v10_original_first_working_scheduler_registry import (
    OriginalV10WorkingSchedulerDenied,
)
from v10_original_mutable_generation_recovery import (
    load_original_clean_mutable_generation_by_host,
)
from v10_original_three_domain_loopback_tls_host import (
    OriginalV10MutableCoreLoopbackTLS,
)


class RealOriginalSchedulerAtomicManualEventTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalThreeDomainSignedCoreIntegrationTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real source migrated private Scheduler atomic WAL mandatory")
        fixture=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        self.fixture=fixture
        self.key=os.urandom(32)
        original_open=fixture.open_core

        def signed_open(**changes):
            changes.setdefault("approved_original_scheduler_event_host_key",self.key)
            return original_open(**changes)

        fixture.open_core=signed_open
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.assertIsNotNone(fixture.runtime.projects.event_journal)
        status=fixture.runtime.recheck_by_host()
        self.assertTrue(status[
            "original_scheduler_same_SQLite_signed_manual_job_events"
        ])
        self.assertEqual(self.event_count(),0)
        self.assertFalse(status["legacy_smtp_and_automatic_worker_allowed"])
        self.assertFalse(fixture.runtime.projects.scheduler.status()["worker_alive"])
        self.assertFalse(fixture.runtime.projects.scheduler.status()["autonomous_execution"])

    def event_count(self):
        return self.fixture.runtime.projects.event_journal.audit_all()[
            "first_party_signed_manual_job_events"
        ]

    @staticmethod
    async def rpc(client,name,args,headers,ident):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def prepare_owner(self):
        scheduler=self.fixture.runtime.projects.scheduler
        principal=self.fixture.sdk.fixture.admin_principal
        scheduler.create_owner(principal,"Original signed Core Scheduler owner")
        return principal

    async def create_project(self,client,*,tls:bool=False):
        headers=(
            {**self.fixture.headers,"Host":HOST}
            if tls else self.fixture.headers
        )
        result=await self.rpc(client,"v10_core_projects_tasks",{
            "action":"create_project","name":"Real original signed Scheduler group",
        },headers,1700)
        self.assertEqual(result.status_code,200,result.text[:220])

    def test_signed_Scheduler_manual_reminder_in_same_original_SQL_WAL_as_HMAC_job_history(self):
        f=self.fixture
        owner=self.prepare_owner()
        async def run(client):
            await self.create_project(client)
            result=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"create_reminder",
                "title":"Private original Scheduler manual reminder",
                "when_utc":"2034-01-01T10:00:00+00:00",
            },f.headers,1701)
            self.assertEqual(result.status_code,200,result.text[:250])
            self.assertIn("Private original Scheduler manual reminder",result.text)
            self.assertEqual(self.event_count(),1)
            self.assertFalse(f.runtime.projects.event_journal.audit_all()[
                "automatic_mail_or_plugin_delivery_allowed"
            ])
            with f.runtime.projects.scheduler._connect(read_only=True) as db:
                rows=db.execute(
                    "SELECT h.job_id,h.event_type,h.result_json,"
                    "j.owner_id,j.project_id,j.action_type,j.approval_mode "
                    "FROM job_history h JOIN jobs j ON h.job_id=j.id "
                    "WHERE h.event_type='created' AND j.owner_id=?",
                    (owner,),
                ).fetchall()
                self.assertEqual(len(rows),1)
                row=rows[0]
                self.assertEqual(row["action_type"],"reminder")
                self.assertEqual(row["approval_mode"],"manual_only")
                payload=json.loads(row["result_json"])
                self.assertIn("_v10_signed_original_scheduler_event",payload)
                envelope=payload["_v10_signed_original_scheduler_event"]
                self.assertEqual(envelope["seq"],1)
                self.assertEqual(envelope["schema"],
                                 "postmaster.v10.preproduction.original-scheduler-manual-event.v1")
                self.assertNotIn("title",envelope)
                self.assertNotIn("description",envelope)
                self.assertNotIn("Private original Scheduler",json.dumps(envelope))
            listed=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"jobs",
            },f.headers,1702)
            self.assertEqual(listed.status_code,200,listed.text[:200])
            self.assertIn("Private original Scheduler manual reminder",listed.text)
            self.assertNotIn("_v10_signed_original_scheduler_event",listed.text)
            self.assertNotIn("payload_json",listed.text)
            self.assertTrue(f.runtime.recheck_by_host()[
                "original_scheduler_same_SQLite_signed_manual_job_events"
            ])
        f.run_http(run)
        f.untouched()

    def test_direct_unapproved_original_scheduler_job_ROLLBACK_and_HMAC_tamper_revokes_all_MCP(self):
        f=self.fixture
        owner=self.prepare_owner()
        async def run(client):
            await self.create_project(client)
            job=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"create_reminder",
                "title":"Approved before HMAC tampering",
                "when_utc":"2034-01-01T10:00:00+00:00",
            },f.headers,1711)
            self.assertEqual(job.status_code,200,job.text[:220])
            self.assertEqual(self.event_count(),1)
            with self.assertRaises(OriginalV10WorkingSchedulerDenied):
                f.runtime.projects.scheduler.create_job(
                    owner_id=owner,project_id="tenant-a",
                    title="MUST-NOT-COMMIT-DIRECT-UNAPPROVED-JOB",
                    description="",
                    action_type="reminder",execution_profile_id=None,
                    payload={},schedule_type="once",
                    schedule_value="2034-01-02T10:00:00+00:00",
                    timezone="UTC",approval_mode="manual_only",
                )
            self.assertEqual(self.event_count(),1)
            jobs=f.runtime.projects.scheduler.list_jobs(
                owner_id=owner,project_id="tenant-a",limit=50,
            )
            self.assertFalse(any(
                j["title"]=="MUST-NOT-COMMIT-DIRECT-UNAPPROVED-JOB"
                for j in jobs
            ))
            with f.runtime.projects.scheduler._connect() as db:
                db.execute(
                    "UPDATE job_history SET result_json='{}' "
                    "WHERE event_type='created' AND job_id IN "
                    "(SELECT id FROM jobs WHERE owner_id=?)",(owner,),
                )
            with self.assertRaises(OriginalV10SchedulerEventDenied):
                self.event_count()
            for name,args in (
                ("v10_core_files",{"action":"list"}),
                ("v10_core_knowledge",{"action":"list"}),
                ("v10_core_projects_tasks",{"action":"jobs"}),
            ):
                denied=await self.rpc(client,name,args,f.headers,1712)
                self.assertEqual(denied.status_code,503,denied.text[:220])
        f.run_http(run)
        f.untouched()

    def test_true_signed_TLS_original_Scheduler_event_sealed_and_reopened_in_a_new_Core(self):
        f=self.fixture
        self.prepare_owner()
        workspace=f.original.stage.signed.base.workspace
        gen={
            "source":f.original.file_store,
            "root_db":workspace/"candidate-derived-v10-sqlite",
            "root_blobs":workspace/"candidate-derived-v10-blobs",
            "journal":workspace/"candidate-mutable-generation-journal",
            "candidate":f.original.stage.candidate,
            "host_key":os.urandom(32),
            "explicit_development_opt_in":True,
        }
        temp=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-real-original-scheduler-event-",
        )
        self.addCleanup(temp.cleanup)
        ca,cert,key=_make_ephemeral_tls(Path(temp.name))
        host=OriginalV10MutableCoreLoopbackTLS(
            core=f.runtime,tls_cert_file=cert,tls_key_file=key,
            generation_seal_host_parameters={
                k:v for k,v in gen.items()
                if k not in ("source","explicit_development_opt_in")
            },
            explicit_development_opt_in=True,
        )
        async def run():
            await host.start()
            verify=ssl.create_default_context(cafile=str(ca))
            try:
                async with httpx.AsyncClient(
                    verify=verify,trust_env=False,
                    base_url=f"https://127.0.0.1:{host.bound_port}",
                    timeout=httpx.Timeout(30.0),http2=False,
                ) as client:
                    await self.create_project(client,tls=True)
                    result=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_reminder",
                        "title":"Recover original private Scheduler HMAC event",
                        "when_utc":"2034-01-03T10:00:00+00:00",
                    },{**f.headers,"Host":HOST},1721)
                    self.assertEqual(result.status_code,200,result.text[:220])
                    self.assertEqual(self.event_count(),1)
            finally:
                await host.stop()
        asyncio.run(run())
        sealed=host.clean_generation_receipt
        self.assertIsNotNone(sealed)
        self.assertEqual(sealed["generation"],1)
        self.assertFalse(f.runtime.files.lease.active)
        f.untouched()
        recovered=load_original_clean_mutable_generation_by_host(
            **gen,expected_sha256=sealed["sha256"],
        )
        revived=f.open_core(recovered_clean_generation_by_host=recovered)
        self.addCleanup(revived.close)
        self.assertTrue(recovered.spent)
        self.assertEqual(revived.projects.event_journal.audit_all()[
            "first_party_signed_manual_job_events"
        ],1)
        self.assertTrue(revived.recheck_by_host()[
            "original_scheduler_same_SQLite_signed_manual_job_events"
        ])
        with self.assertRaises(OriginalV10SchedulerEventDenied):
            OriginalV10SchedulerAtomicManualEventJournal(
                scheduler=revived.projects.scheduler,
                original_scheduler_sha256=
                    f.original.file_store._mount._stores["scheduler"].physical_sha256,
                host_event_key=os.urandom(32),
                initialize_new_journal=False,
                explicit_development_opt_in=True,
            )
        self.assertTrue(any(
            row["title"]=="Recover original private Scheduler HMAC event"
            for row in revived.projects.scheduler.list_jobs(
                owner_id=f.sdk.fixture.admin_principal,
                project_id="tenant-a",limit=50,
            )
        ))
        self.assertFalse(revived.projects.scheduler.status()["autonomous_execution"])
        f.untouched()


if __name__=="__main__":
    unittest.main()
