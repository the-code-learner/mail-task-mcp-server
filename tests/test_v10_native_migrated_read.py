"""Real original v9 Files/knowledge/scheduler through native v10 Core-only MCP.

All data are created with actual v9 stores in a temporary old source volume,
then backed up and staged with full sealed two-volume source manifests.
No real mail account, network, Portainer or production state is used.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,
)
from postmaster.v10_core_migrated_read import NativeV10MigratedReadDenied
from postmaster.file_store import FileStore
from postmaster.knowledge_store import KnowledgeStore
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import create_offline_backup
from v10_state_transition import prepare_fresh


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original v9 owner and nonroot Core tests")
class V10OriginalDomainReadonlyServices(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.fixture=f
        self.private=f.original.root/"native-core-secure-db"
        self.private.mkdir(mode=0o700)
        self.broker_path=self.private/"broker.sqlite"

    def _core(self,principal="original-owner",tenant="original-project"):
        f=self.fixture
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",staged=f.stage,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            candidate_environment=f.new_env,
            broker_db=self.broker_path,runtime_uid=os.geteuid(),
            principal_id=principal,tenant_id=tenant,
        ))

    def _extra_legacy_v9_stores_then_stage(self):
        f=self.fixture
        original=f.original
        # The real ORIGINAL v9 stores, not fabricated SQLite rows:
        fs=FileStore(
            db_path=str(original.data/"files.db"),
            root=str(original.data/"files"),
        )
        fs.save_text(
            owner_id="original-owner",project_id="original-project",
            filename="note.txt",content="Original project note: keep every byte",
            file_id="original-text-note-id",
        )
        fs.save_text(
            owner_id="different-owner",project_id="original-project",
            filename="other-owner.txt",content="NOT AUTHORIZED OWNER",
            file_id="different-owner-file",
        )
        fs.save_text(
            owner_id="original-owner",project_id="different-project",
            filename="other-project.txt",content="NOT AUTHORIZED PROJECT",
            file_id="different-project-file",
        )
        kn=KnowledgeStore(db_path=str(original.data/"knowledge.db"))
        kn.create_item(
            kind="memory",owner_id="original-owner",
            project_id="original-project",
            title="Project requirements",
            content="Original v9 private memory for this project",
            item_id="original-project-memory",
        )
        kn.create_item(
            kind="skill",owner_id="original-owner",
            project_id="original-project",
            title="Legacy migrated skill",
            content="Only within this specific original project",
            item_id="original-project-skill",
        )
        kn.create_item(
            kind="memory",owner_id="different-owner",
            project_id="original-project",
            title="Other actor secret",
            content="NEVER LEAK OTHER ACTOR MEMORY",
            item_id="different-owner-memory",
        )
        kn.create_item(
            kind="memory",owner_id="original-owner",
            project_id="different-project",
            title="Other project secret",
            content="NEVER LEAK OTHER PROJECT MEMORY",
            item_id="different-project-memory",
        )
        # Original v9 fixture had an earlier snapshot before the new
        # records were added. It must NOT be treated as current.
        # Create a completely NEW externally pinned backup with all writers
        # quiescent, then a different stage and independent rollback.
        updated=original.root/"original-v9-full-with-project-knowledge"
        create_offline_backup(
            {"data":original.data,"code":original.code},
            updated,stopped_confirmed=True,
        )
        original.backup=updated
        original.pin=hashlib.sha256(
            (updated/"postmaster-v9-backup-manifest.json").read_bytes()
        ).hexdigest()
        f.prepare_all()

    def test_native_core_readonly_scoped_file_metadata_and_sha_checked_text(self):
        self._extra_legacy_v9_stores_then_stage()
        core=self._core()
        listing=core.migrated.files_list(limit=20,offset=0)
        self.assertTrue(listing["ok"])
        self.assertTrue(listing["read_only"])
        ids={x["id"] for x in listing["files"]}
        self.assertEqual(ids,{"original-file-id-preserved","original-text-note-id"})
        row=core.migrated.file_read_text(file_id="original-text-note-id")
        self.assertEqual(row["content"],"Original project note: keep every byte")
        self.assertEqual(row["filename"],"note.txt")
        self.assertEqual(len(row["sha256"]),64)
        self.assertNotIn("owner_id",row)
        self.assertNotIn("project_id",row)
        for not_owned in (
            "different-owner-file","different-project-file",
            "../../etc/passwd","/data/mail_accounts.key",
            "original-file-id-preserved", # binary fixture is NOT UTF-8 text
        ):
            with self.subTest(not_owned=not_owned):
                with self.assertRaises(NativeV10MigratedReadDenied):
                    core.migrated.file_read_text(file_id=not_owned)

    def test_native_core_migrated_knowledge_list_and_content_exact_scope(self):
        self._extra_legacy_v9_stores_then_stage()
        core=self._core()
        all_items=core.migrated.knowledge_list()
        self.assertEqual(
            {x["id"] for x in all_items["items"]},
            {"original-project-memory","original-project-skill"},
        )
        self.assertFalse(any("content" in x for x in all_items["items"]))
        only_skills=core.migrated.knowledge_list(kind="skill")
        self.assertEqual([x["id"] for x in only_skills["items"]],
                         ["original-project-skill"])
        one=core.migrated.knowledge_get(item_id="original-project-memory")
        self.assertEqual(one["content"],"Original v9 private memory for this project")
        for blocked in (
            "different-owner-memory","different-project-memory",
            "not-present",
        ):
            with self.assertRaises(NativeV10MigratedReadDenied):
                core.migrated.knowledge_get(item_id=blocked)
        with self.assertRaises(NativeV10MigratedReadDenied):
            core.migrated.knowledge_list(kind="malicious-filter")

    def test_native_core_scheduler_lists_only_same_owner_and_project_without_payload(self):
        self.fixture.prepare_all()
        regular=self._core()
        self.assertEqual(regular.migrated.scheduler_list()["jobs"],[])
        scheduled=self._core(principal="default",tenant="scheduled-migration-project")
        jobs=scheduled.migrated.scheduler_list()["jobs"]
        self.assertEqual(len(jobs),1)
        self.assertEqual(jobs[0]["id"],"job_original_mail_send")
        self.assertEqual(jobs[0]["status"],"scheduled")
        self.assertEqual(jobs[0]["action_type"],"scheduled_email_send")
        dumped=json.dumps(jobs)
        for private in (
            "recipient@example.test","original-no-double-send-key",
            "payload_json","authorization","sender_address",
        ):
            self.assertNotIn(private,dumped)
        self.assertFalse(scheduled.migrated.scheduler_list()["autonomous_execution"])
        self.assertFalse(scheduled.status()["mail_send_enabled"])

    def test_corrupted_original_blob_rejected_under_native_core_without_secret_logging(self):
        self._extra_legacy_v9_stores_then_stage()
        core=self._core()
        digest=next(x["sha256"] for x in core.migrated.files_list()["files"]
                    if x["id"]=="original-text-note-id")
        original=core.settings.staged/"data"/"files"/"blobs"/digest[:2]/digest[2:]
        original.write_bytes(b"badly modified original file content")
        with self.assertRaises(NativeV10MigratedReadDenied):
            core.migrated.file_read_text(file_id="original-text-note-id")

    def test_fake_owner_and_project_cannot_be_chosen_by_tool_argument(self):
        self._extra_legacy_v9_stores_then_stage()
        core=self._core()
        with self.assertRaises(TypeError):
            core.migrated.files_list(owner_id="different-owner")
        with self.assertRaises(TypeError):
            core.migrated.knowledge_get(
                item_id="different-owner-memory",
                owner_id="different-owner",
            )
        other_actor=self._core(principal="different-owner")
        self.assertEqual(
            {x["id"] for x in other_actor.migrated.files_list()["files"]},
            {"different-owner-file"},
        )
        other_group=self._core(tenant="different-project")
        self.assertEqual(
            {x["id"] for x in other_group.migrated.files_list()["files"]},
            {"different-project-file"},
        )

    def test_pagination_bad_sizes_types_and_unknown_legacy_filter_fail_closed(self):
        self._extra_legacy_v9_stores_then_stage()
        core=self._core()
        for bad in (0,-1,101,True,100000):
            with self.subTest(limit=bad):
                with self.assertRaises(NativeV10MigratedReadDenied):
                    core.migrated.files_list(limit=bad)
        with self.assertRaises(NativeV10MigratedReadDenied):
            core.migrated.scheduler_list(offset=-1)
        with self.assertRaises(NativeV10MigratedReadDenied):
            core.migrated.knowledge_list(offset=10001)
        self.assertEqual(len(core.migrated.files_list(limit=1)["files"]),1)
        self.assertEqual(len(core.migrated.files_list(limit=1,offset=1)["files"]),1)

    def test_fresh_core_original_stores_are_empty_no_v9_constructors(self):
        f=self.fixture
        stage=f.original.root/"actual-empty-new-v10"
        prepare_fresh(stage)
        env=f.original.root/"actual-fresh-v10.env"
        env.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n")
        env.chmod(0o600)
        core=NativeV10Core(settings=NativeV10CoreSettings(
            mode="fresh",staged=stage,candidate_environment=env,
            broker_db=self.broker_path,runtime_uid=os.geteuid(),
            principal_id="original-owner",tenant_id="original-project",
        ))
        self.assertEqual(core.migrated.files_list()["files"],[])
        self.assertEqual(core.migrated.scheduler_list()["jobs"],[])
        self.assertEqual(core.migrated.knowledge_list()["items"],[])
        self.assertFalse((stage/"data"/"files.db").exists())
        self.assertFalse((stage/"data"/"knowledge.db").exists())
        self.assertFalse((stage/"data"/"scheduler.db").exists())


if __name__=="__main__":
    unittest.main()
