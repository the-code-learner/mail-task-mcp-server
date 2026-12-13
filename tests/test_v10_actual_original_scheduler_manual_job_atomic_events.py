"""ACTUAL original nine-service v9→v10 SchedulerEngine signed manual jobs.

The true first-party native job insert, job_history._record and host-HMAC
source event live inside one SQLite scheduler.db WAL FULL transaction.
Original source/historical email jobs/rollback never change, no SMTP or
autonomous scheduler, and no WIT/guest event delivery.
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
from v10_original_scheduler_manual_job_atomic_events import (
    OriginalV10SchedulerEventDenied,
    OriginalV10SchedulerManualJobEventJournal,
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


class RealOriginalSchedulerManualJobAtomicEventTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalThreeDomainSignedCoreIntegrationTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot original v9 Scheduler/SMTP-held OCI mandatory")
        f=RealOriginalThreeDomainSignedCoreIntegrationTests(
            "test_one_host_assembles_all_three_real_original_writable_domains"
        )
        self.fixture=f
        self.key=os.urandom(32)
        original_open=f.open_core
        def signed_open(**changes):
            changes.setdefault("approved_original_scheduler_event_host_key",self.key)
            return original_open(**changes)
        f.open_core=signed_open
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.assertIsNotNone(f.runtime.projects.event_journal)
        status=f.runtime.recheck_by_host()
        self.assertTrue(status[
            "original_scheduler_same_SQLite_signed_manual_job_events"
        ])
        self.assertEqual(self.count(),0)
        self.assertFalse(status["legacy_smtp_and_automatic_worker_allowed"])
        self.assertFalse(f.runtime.projects.scheduler.status()["autonomous_execution"])

    @staticmethod
    async def rpc(client,name,args,headers,ident):
        return await client.post("/mcp",headers=headers,json={
            "jsonrpc":"2.0","id":ident,"method":"tools/call",
            "params":{"name":name,"arguments":args},
        })

    def count(self):
        return self.fixture.runtime.projects.event_journal.audit_all()[
            "actual_signed_manual_only_job_events"
        ]

    def source_owner(self):
        f=self.fixture
        owner=f.sdk.fixture.admin_principal
        f.runtime.projects.scheduler.create_owner(
            owner,"Original v10 host-authenticated manual reminder owner",
        )
        return owner

    async def make_project(self,client,headers,ident):
        made=await self.rpc(client,"v10_core_projects_tasks",{
            "action":"create_project","name":"Real original source manual job events",
        },headers,ident)
        self.assertEqual(made.status_code,200,made.text[:250])
        return made

    def test_signed_access_original_Scheduler_reminder_AND_event_same_WAL_not_email(self):
        f=self.fixture
        owner=self.source_owner()
        async def run(client):
            await self.make_project(client,f.headers,1711)
            created=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"create_reminder",
                "title":"Private original manual source reminder event",
                "when_utc":"2033-01-01T10:00:00+00:00",
            },f.headers,1712)
            self.assertEqual(created.status_code,200,created.text[:250])
            self.assertEqual(self.count(),1)
            self.assertFalse(f.runtime.projects.scheduler.status()["autonomous_execution"])
            with f.runtime.projects.scheduler._connect(read_only=True) as db:
                rows=db.execute(
                    "SELECT id,job_id,result_json FROM job_history "
                    "WHERE event_type='created' "
                    "AND id>(SELECT id FROM job_history "
                    "WHERE event_type='v10_manual_job_event_anchor') "
                    "ORDER BY id"
                ).fetchall()
                self.assertEqual(len(rows),1)
                envelope=json.loads(rows[0]["result_json"])[
                    "_v10_signed_manual_job_event"
                ]
                self.assertEqual(envelope["seq"],1)
                self.assertEqual(envelope["history_id"],rows[0]["id"])
                self.assertNotIn("title",envelope)
                self.assertNotIn("payload_json",envelope)
                self.assertNotIn("recipient",json.dumps(envelope))
                job=db.execute("SELECT * FROM jobs WHERE id=?",(
                    rows[0]["job_id"],
                )).fetchone()
                self.assertIsNotNone(job)
                self.assertEqual(job["owner_id"],owner)
                self.assertEqual(job["project_id"],"tenant-a")
                self.assertEqual(job["action_type"],"reminder")
                self.assertEqual(job["approval_mode"],"manual_only")
                self.assertEqual(job["status"],"scheduled")
            found=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"jobs",
            },f.headers,1713)
            self.assertEqual(found.status_code,200,found.text[:250])
            self.assertIn("Private original manual source reminder event",found.text)
            self.assertNotIn("payload_json",found.text)
        f.run_http(run)
        f.untouched()

    def test_direct_unapproved_original_scheduler_job_ROLLBACK_then_HMAC_tamper_revokes_Core(self):
        f=self.fixture
        owner=self.source_owner()
        f.runtime.projects.scheduler.create_project(
            owner_id=owner,project_id="tenant-a",
            name="Trusted host creates project before signed reminder",
        )
        with self.assertRaises(OriginalV10WorkingSchedulerDenied):
            f.runtime.projects.scheduler.create_job(
                owner_id=owner,project_id="tenant-a",
                title="MUST-NOT-COMMIT-DIRECT-REMINDER",
                description="no verified signed original Core JWT",
                action_type="reminder",execution_profile_id=None,payload={},
                schedule_type="once",schedule_value="2033-01-01T11:00:00+00:00",
                timezone="UTC",approval_mode="manual_only",
            )
        self.assertEqual(self.count(),0)
        self.assertFalse(any(
            r["title"]=="MUST-NOT-COMMIT-DIRECT-REMINDER"
            for r in f.runtime.projects.scheduler.list_jobs(
                owner_id=owner,project_id="tenant-a",
            )
        ))
        async def run(client):
            made=await self.rpc(client,"v10_core_projects_tasks",{
                "action":"create_reminder",
                "title":"Original signed before scheduler event HMAC tampering",
                "when_utc":"2033-01-01T12:00:00+00:00",
            },f.headers,1721)
            self.assertEqual(made.status_code,200,made.text[:250])
            self.assertEqual(self.count(),1)
            # Changing original native scheduler SQL directly would bypass
            # job_history HMAC while altering the irreversible date of a
            # manual reminder. Reject it even when the audit MAC is intact.
            with f.runtime.projects.scheduler._connect() as db:
                changed=db.execute(
                    "UPDATE jobs SET schedule_value=? WHERE title=?",
                    ("2034-01-01T10:00:00+00:00",
                     "Original signed before scheduler event HMAC tampering"),
                ).rowcount
                self.assertEqual(changed,1)
            with self.assertRaises(OriginalV10SchedulerEventDenied):
                self.count()
            with f.runtime.projects.scheduler._connect() as db:
                db.execute(
                    "UPDATE jobs SET schedule_value=? WHERE title=?",
                    ("2033-01-01T12:00:00+00:00",
                     "Original signed before scheduler event HMAC tampering"),
                )
            self.assertEqual(self.count(),1)
            with f.runtime.projects.scheduler._connect() as db:
                db.execute(
                    "UPDATE job_history SET result_json='{}' "
                    "WHERE event_type='created' "
                    "AND id>(SELECT id FROM job_history "
                    "WHERE event_type='v10_manual_job_event_anchor')"
                )
            with self.assertRaises(OriginalV10SchedulerEventDenied):
                self.count()
            for name,args in (
                ("v10_core_files",{"action":"list"}),
                ("v10_core_knowledge",{"action":"list"}),
                ("v10_core_projects_tasks",{"action":"jobs"}),
            ):
                denied=await self.rpc(client,name,args,f.headers,1722)
                self.assertEqual(denied.status_code,503,denied.text[:220])
        f.run_http(run)
        f.untouched()

    def test_actual_original_TLS_Scheduler_job_HMAC_clean_generation_restart_and_wrong_key_rejected(self):
        f=self.fixture
        owner=self.source_owner()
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
            dir="/tmp",prefix="v10-real-original-scheduler-event-TLS-",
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
                    await self.make_project(
                        client,{**f.headers,"Host":HOST},1731,
                    )
                    made=await self.rpc(client,"v10_core_projects_tasks",{
                        "action":"create_reminder",
                        "title":"Original manual Scheduler source event survives reboot",
                        "when_utc":"2033-02-01T11:00:00+00:00",
                    },{**f.headers,"Host":HOST},1732)
                    self.assertEqual(made.status_code,200,made.text[:250])
                    self.assertEqual(self.count(),1)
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
        resumed=f.open_core(recovered_clean_generation_by_host=recovered)
        self.addCleanup(resumed.close)
        self.assertEqual(
            resumed.projects.event_journal.audit_all()[
                "actual_signed_manual_only_job_events"
            ],1,
        )
        self.assertEqual(resumed.recheck_by_host()[
            "original_scheduler_same_SQLite_signed_manual_job_events"
        ],True)
        rows=resumed.projects.scheduler.list_jobs(
            owner_id=owner,project_id="tenant-a",
        )
        self.assertTrue(any(x["title"]==
            "Original manual Scheduler source event survives reboot" for x in rows))
        with self.assertRaises(OriginalV10SchedulerEventDenied):
            OriginalV10SchedulerManualJobEventJournal(
                scheduler=resumed.projects.scheduler,
                original_scheduler_sha256=
                    f.original.file_store._mount._stores["scheduler"].physical_sha256,
                host_event_key=os.urandom(32),
                initialize_new_journal=False,
                explicit_development_opt_in=True,
            )
        f.untouched()


if __name__=="__main__":
    unittest.main()
