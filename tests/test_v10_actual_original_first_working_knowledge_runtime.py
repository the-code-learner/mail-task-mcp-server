"""Real original v9 DATA → first-party writable v10 Knowledge + scope integration.

This uses the exact private eight-SQLite signed derivative and live
FileStore kernel owner lease, not an isolated in-memory Knowledge mock.
No SMTP, IMAP, plugin execution, Portainer or original source writes.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import unittest

from test_v10_actual_original_first_working_file_runtime import (
    RealOriginalFirstWorkingFileRuntimeTests,
)
from v10_original_first_working_file_runtime import (
    OriginalV10WorkingFileRuntimeDenied,
)
from v10_original_first_working_knowledge_runtime import (
    OriginalV10WorkingKnowledgeDenied,
    attach_original_v10_private_working_knowledge,
)


class RealOriginalFirstWorkingKnowledgeRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalFirstWorkingFileRuntimeTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory source-backed nonroot original Knowledge Core")
        original=RealOriginalFirstWorkingFileRuntimeTests(
            "test_all_original_storedfile_ids_metadata_and_blob_bytes_remain_readable"
        )
        original.setUp()
        self.addCleanup(original.doCleanups)
        self.original=original
        self.runtime=attach_original_v10_private_working_knowledge(
            file_runtime=original.runtime,
            explicit_development_opt_in=True,
        )
        self.old_rows=self.source_rows()

    def source_rows(self):
        return [
            tuple(row) for row in self.original.original.stage.mount._stores[
                "knowledge"
            ].connection.execute(
                "SELECT id,owner_id,project_id,kind,title,content,revision "
                "FROM knowledge_items ORDER BY id"
            )
        ]

    def unchanged(self):
        self.assertEqual(self.old_rows,self.source_rows())
        self.original.untouched()

    def test_historical_first_party_knowledge_skills_scopes_preserved_exactly(self):
        proof=self.runtime.host_status()
        self.assertTrue(proof["actual_first_party_knowledge_writable_on_v10_private_clone"])
        self.assertTrue(proof["actual_first_party_knowledge_scope_writable_on_same_sqlite"])
        self.assertTrue(proof["first_party_fts5_revisions_and_scopes_available"])
        self.assertEqual(
            proof["historical_knowledge_items_before_writes"],len(self.old_rows),
        )
        self.assertFalse(proof["signed_mcp_knowledge_mutation_routes_active"])
        self.assertFalse(proof["production_ready"])
        for id,owner,project,kind,title,content,revision in self.old_rows:
            item=self.runtime.knowledge.get_item(id)
            self.assertEqual(
                (item["owner_id"],item["project_id"],item["kind"],item["title"],
                 item["content"],item["revision"]),
                (owner,project,kind,title,content,revision),
            )
        self.unchanged()

    def test_real_private_memory_skill_fts5_revision_crud_without_original_write(self):
        knowledge=self.runtime.knowledge
        first=knowledge.create_item(
            kind="memory",owner_id="v10-real-owner",project_id="v10-project",
            title="private blueorbit reference",content="blueorbit original v10 functional test",
            tags=["migration","verified"],
            actor="v10-host",
        )
        self.assertEqual(first["revision"],1)
        self.assertGreaterEqual(first["chunk_count"],1)
        found=knowledge.lexical_search(
            "blueorbit",owner_id="v10-real-owner",project_id="v10-project",
        )
        self.assertIn(first["id"],[x["item_id"] for x in found])
        skill=knowledge.create_item(
            kind="skill",owner_id="v10-real-owner",project_id="v10-project",
            title="new private v10 skill",content="new functional knowledge",
            actor="v10-host",
        )
        changed=knowledge.update_item(
            first["id"],title="updated private blueorbit",
            content="updated blueorbit revision two",actor="v10-host",
        )
        self.assertEqual(changed["revision"],2)
        self.assertEqual(changed["owner_id"],"v10-real-owner")
        self.assertIn(skill["id"],[x["id"] for x in knowledge.list_items(
            kind="skill",owner_id="v10-real-owner",project_id="v10-project",
        )])
        deleted=knowledge.delete_item(skill["id"],actor="v10-host")
        self.assertEqual(deleted["deleted"],skill["id"])
        self.assertEqual(
            self.runtime.host_status()["v10_private_knowledge_items_now"],
            len(self.old_rows)+1,
        )
        self.unchanged()

    def test_real_project_scope_change_stays_in_private_knowledge_db(self):
        item=self.runtime.knowledge.create_item(
            kind="memory",owner_id="v10-owner-A",project_id="group-A",
            title="shared scope memory",content="new private scope state",
        )
        scopes=self.runtime.scopes
        scopes.sync_primary(
            item["id"],owner_id="v10-owner-A",project_id="group-A",
        )
        rows=scopes.set_scopes(
            item["id"],
            [
                {"owner_id":"v10-owner-A","project_id":"group-A"},
                {"owner_id":"v10-owner-A","project_id":"group-B"},
            ],
            primary_owner_id="v10-owner-A",primary_project_id="group-A",
        )
        self.assertEqual(
            {(row["owner_id"],row["project_id"]) for row in rows},
            {("v10-owner-A","group-A"),("v10-owner-A","group-B")},
        )
        self.assertEqual(
            len(self.runtime.scopes.scopes_for(item["id"])),2,
        )
        self.unchanged()

    def test_closed_original_file_runtime_lease_disables_all_knowledge_writers(self):
        self.original.runtime.close()
        with self.assertRaises((OriginalV10WorkingFileRuntimeDenied,
                                OriginalV10WorkingKnowledgeDenied)):
            self.runtime.knowledge.create_item(
                kind="memory",owner_id="v10-owner-A",project_id="g1",
                title="must be denied",content="no mutation",
            )
        with self.assertRaises((OriginalV10WorkingFileRuntimeDenied,
                                OriginalV10WorkingKnowledgeDenied)):
            self.runtime.scopes.sync_primary(
                "fake-record",owner_id="v10-owner-A",project_id="g1",
            )
        self.unchanged()

    def test_knowledge_copy_tamper_or_missing_optin_refused_without_original_loss(self):
        with self.assertRaises(OriginalV10WorkingKnowledgeDenied):
            attach_original_v10_private_working_knowledge(
                file_runtime=self.original.runtime,
                explicit_development_opt_in=False,
            )
        db=self.runtime.knowledge.db_path
        with open(db,"ab") as output:
            output.write(b"only cloned v10 SQLite working knowledge was altered")
        # A second host cannot silently re-adopt changed candidate bytes.
        with self.assertRaises(OriginalV10WorkingKnowledgeDenied):
            attach_original_v10_private_working_knowledge(
                file_runtime=self.original.runtime,
                explicit_development_opt_in=True,
            )
        self.unchanged()


if __name__=="__main__":
    unittest.main()
