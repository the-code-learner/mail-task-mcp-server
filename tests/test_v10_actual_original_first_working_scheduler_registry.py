"""Third authentic v9→v10 writable Core service: original owner/project scheduler.

Nonroot, network-disabled, source-signed real nine-service original DATA+
CODE, original HMAC-held SMTP jobs, private eight SQLite and StoredFile
blobs, real FileStore+Knowledge writable services share one kernel lease.
"""
from __future__ import annotations

import os
from pathlib import Path
import unittest

from test_v10_actual_original_first_working_knowledge_runtime import (
    RealOriginalFirstWorkingKnowledgeRuntimeTests,
)
from v10_original_first_working_file_runtime import OriginalV10WorkingFileRuntimeDenied
from v10_original_first_working_scheduler_registry import (
    OriginalV10WorkingSchedulerDenied,
    attach_original_v10_private_scheduler_registry,
)


class RealOriginalFirstWorkingSchedulerRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalFirstWorkingKnowledgeRuntimeTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory genuine v9 source-migrated signed registry CI")
        parent=RealOriginalFirstWorkingKnowledgeRuntimeTests(
            "test_historical_first_party_knowledge_skills_scopes_preserved_exactly"
        )
        parent.setUp()
        self.addCleanup(parent.doCleanups)
        self.parent=parent
        self.runtime=attach_original_v10_private_scheduler_registry(
            knowledge_runtime=parent.runtime,
            explicit_development_opt_in=True,
        )
        self.old_rows=self.source_rows()

    def source_rows(self):
        return [
            tuple(row) for row in self.parent.original.original.stage.mount._stores[
                "scheduler"
            ].connection.execute(
                "SELECT id,owner_id,project_id,action_type,status,"
                "approval_mode,payload_json FROM jobs ORDER BY id"
            )
        ]

    def unchanged(self):
        self.assertEqual(self.old_rows,self.source_rows())
        self.parent.unchanged()

    def test_existing_original_owner_projects_scheduler_and_held_jobs_preserved(self):
        state=self.runtime.host_status()
        self.assertTrue(state["actual_original_scheduler_sqlite_writable_on_private_clone"])
        self.assertTrue(state["actual_first_party_owner_project_registry_mutable"])
        self.assertTrue(state["original_historical_email_jobs_readonly_and_held"])
        self.assertFalse(state["autonomous_scheduler_or_mail_worker_started"])
        self.assertFalse(state["live_owner_approval_or_smtp_transport_allowed"])
        self.assertFalse(state["production_ready"])
        old_ids={r[0] for r in self.old_rows}
        self.assertTrue(old_ids)
        scheduler=self.runtime.scheduler
        for row in self.old_rows:
            job=scheduler.get_job(row[0])
            self.assertEqual(
                (job["owner_id"],job["project_id"],job["action_type"],
                 job["status"],job["approval_mode"]),
                row[1:6],
            )
        self.assertEqual(state["original_job_ids_retained"],len(old_ids))
        # The approved single-tenant preview uses the same real immutable
        # original source mount. It retains all source resource IDs, including
        # historical held jobs and secondary knowledge scopes, without
        # inventing a security identity or activating the staged model.
        from v10_original_project_organization_preview import preview_from_verified_original_mount
        mount=self.parent.original.original.stage.mount
        plan=preview_from_verified_original_mount(mount,explicit_development_opt_in=True)
        self.assertEqual(plan,preview_from_verified_original_mount(mount,explicit_development_opt_in=True))
        self.assertEqual({r["resource_id"] for r in plan["resources"] if r["kind"]=="task"},old_ids)
        for db,table,kinds in (("knowledge","knowledge_items",("memory","skill")),("files","stored_files",("file",))):
            original_ids={r[0] for r in mount._stores[db].connection.execute("SELECT id FROM "+table)}
            self.assertEqual({r["resource_id"] for r in plan["resources"] if r["kind"] in kinds},original_ids)
        scopes=mount._stores["knowledge"].connection.execute("SELECT COUNT(*) FROM knowledge_item_scopes").fetchone()[0]
        self.assertEqual(sum(r["origin"]=="knowledge_scope" for r in plan["legacy_scopes"]),scopes)
        for db,table,idcol,kinds in (("contacts","contacts_v984","email",("contact",)),("analytics","generic_tracking_links","id",("tracked_url","tracked_file"))):
            conn=mount._stores[db].connection
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
                original_ids={r[0] for r in conn.execute("SELECT "+idcol+" FROM "+table)}
                self.assertEqual({r["resource_id"] for r in plan["resources"] if r["kind"] in kinds},original_ids)
        self.assertEqual(plan["source_coverage"]["structured_data"],"not_supplied")
        self.assertEqual(plan["source_coverage"]["email"],"not_mapped")
        self.assertEqual(plan["source_coverage"]["calendar_event"],"not_mapped")
        self.assertFalse(plan["full_migration_verified"])
        self.assertFalse(plan["live_cutover_authorized"])
        self.unchanged()

    def test_real_private_owner_and_project_crud_preserve_original_v9(self):
        engine=self.runtime.scheduler
        created=engine.create_owner("v10-demo-owner","New v10 owner")
        self.assertEqual(created["owner_id"],"v10-demo-owner")
        p=engine.create_project(
            owner_id="v10-demo-owner",
            project_id="v10-demo-project",
            name="Original v10 project storage",
            description="Safe private source-migrated project group",
        )
        self.assertEqual(p["project_id"],"v10-demo-project")
        self.assertIn("v10-demo-owner",{
            x["id"] for x in engine.list_owners()
        })
        self.assertIn("v10-demo-project",{
            x["id"] for x in engine.list_projects("v10-demo-owner")
        })
        self.assertEqual(
            self.runtime.host_status()["original_job_ids_retained"],len(self.old_rows)
        )
        self.unchanged()

    def test_real_first_party_manual_reminder_job_creation_without_autonomous_send(self):
        engine=self.runtime.scheduler
        engine.create_owner("v10-task-owner","Task owner")
        engine.create_project(
            owner_id="v10-task-owner",project_id="v10-task-project",
            name="Tasks",description="Test migrated v10 tasks",
        )
        job=engine.create_job(
            owner_id="v10-task-owner",project_id="v10-task-project",
            title="Demo manual future task",description="No worker and no mail",
            action_type="reminder",execution_profile_id=None,
            payload={"note":"v10 private registry only"},
            schedule_type="once",schedule_value="2032-01-01T10:00:00+00:00",
            timezone="UTC",approval_mode="manual_only",
        )
        self.assertEqual(job["action_type"],"reminder")
        self.assertEqual(job["approval_mode"],"manual_only")
        self.assertEqual(job["status"],"scheduled")
        self.assertIn(job["id"],[x["id"] for x in engine.list_jobs(
            owner_id="v10-task-owner",project_id="v10-task-project",
        )])
        self.assertFalse(engine.status()["autonomous_execution"])
        self.assertFalse(engine.status()["worker_alive"])
        self.assertEqual(
            self.runtime.host_status()["current_private_scheduler_jobs"],
            len(self.old_rows)+1,
        )
        self.unchanged()

    def test_original_email_approvals_and_autonomous_smtp_never_start(self):
        engine=self.runtime.scheduler
        with self.assertRaises(OriginalV10WorkingSchedulerDenied):
            engine.start()
        with self.assertRaises(OriginalV10WorkingSchedulerDenied):
            engine._process_due_jobs()
        with self.assertRaises(OriginalV10WorkingSchedulerDenied):
            engine.approve_job("untrusted-original-email")
        with self.assertRaises(OriginalV10WorkingSchedulerDenied):
            engine.create_job(
                owner_id="x",project_id="x",title="not allowed",
                description="no transport",action_type="email",
                execution_profile_id=None,payload={},
                schedule_type="once",schedule_value="2032-01-01T10:00:00+00:00",
                timezone="UTC",approval_mode="manual_only",
            )
        if self.old_rows:
            with self.assertRaises(OriginalV10WorkingSchedulerDenied):
                engine.delete_job(self.old_rows[0][0])
        self.unchanged()

    def test_shared_owner_lease_closed_prevents_all_scheduler_private_writes(self):
        self.parent.original.runtime.close()
        with self.assertRaises((OriginalV10WorkingSchedulerDenied,
                                OriginalV10WorkingFileRuntimeDenied)):
            self.runtime.host_status()
        with self.assertRaises(OriginalV10WorkingFileRuntimeDenied):
            self.runtime.scheduler.create_owner(
                "denied-after-close","No owner may be written",
            )
        self.unchanged()

    def test_original_scheduler_private_clone_tamper_and_missing_optin_denied(self):
        with self.assertRaises(OriginalV10WorkingSchedulerDenied):
            attach_original_v10_private_scheduler_registry(
                knowledge_runtime=self.parent.runtime,
                explicit_development_opt_in=False,
            )
        path=Path(self.runtime.scheduler.settings.db_path)
        with path.open("ab") as output:
            output.write(b"v10-only modified private scheduler; no original")
        with self.assertRaises(OriginalV10WorkingSchedulerDenied):
            attach_original_v10_private_scheduler_registry(
                knowledge_runtime=self.parent.runtime,
                explicit_development_opt_in=True,
            )
        self.unchanged()


if __name__=="__main__":
    unittest.main()
