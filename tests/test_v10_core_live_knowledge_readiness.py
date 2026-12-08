"""Real original v9 KnowledgeStore memory/skill/FTS/embedding + scope verifier.

This tests the ACTUAL original Postmaster knowledge components on isolated
disposable SQLite, then joins them to the genuine signed Core Access,
PermissionBroker, FastMCP SDK and FileStore candidate. It also tests original
offline knowledge source→target preservation without changing production.
"""
from __future__ import annotations

import asyncio
from contextlib import closing,contextmanager
import hashlib
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
import unittest

from postmaster.core_v10_live_knowledge_readiness import (
    CoreV10KnowledgeReadinessDenied,
    CoreV10LiveKnowledgeReadiness,
    prove_frozen_knowledge_migration_v10,
    snapshot_actual_knowledge_v10,
)
from postmaster.core_v10_live_readiness import CoreV10LiveReadinessDenied
from postmaster.knowledge_store import KnowledgeStore
from postmaster.knowledge_scopes import KnowledgeScopeStore
import test_v10_core_live_broker_readiness as broker_fixture


def _copy_db(source:Path,target:Path)->None:
    with closing(sqlite3.connect(source)) as live:
        with closing(sqlite3.connect(target)) as backup:
            live.backup(backup)
            backup.execute("PRAGMA journal_mode=DELETE")


@contextmanager
def _edit_db(path:Path):
    with closing(sqlite3.connect(path)) as db:
        try:
            yield db
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.execute("PRAGMA journal_mode=DELETE")
        except BaseException:
            db.rollback()
            raise


class RealKnowledgeAndCoreAccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        broker_fixture.RealCoreBrokerServiceReadinessTests.setUpClass()

    def setUp(self):
        original=broker_fixture.RealCoreBrokerServiceReadinessTests(
            "test_exact_four_actual_services_mcp_sdk_and_source_file"
        )
        original.setUp()
        self.original=original
        self.addCleanup(original.doCleanups)
        self.root=original.original.store.root.parent
        self.db=Path(self.root)/"original-knowledge.db"
        self.store=KnowledgeStore(db_path=str(self.db),chunk_chars=300,chunk_overlap=60)
        self.scopes=KnowledgeScopeStore(db_path=str(self.db))
        self.memory=self.store.create_item(
            kind="memory",owner_id="host-original",project_id="project-a",
            title="Architectural history",
            content=(
                "Remember the original v9 architecture and all prior "
                "migration obligations. Keep authorization scoped. "
                "Long-lived remembered context must never be discarded."
            )*6,
            tags=["architecture","migration"],priority=0.93,
            always_include=True,actor="original-host",
        )
        self.skill=self.store.create_item(
            kind="skill",owner_id="host-original",project_id=None,
            title="Mail workflow skill",
            content="Original v9 execution notes for review and safe drafts.",
            tags=["workflow","mail"],actor="original-host",
        )
        self.disabled=self.store.create_item(
            kind="memory",owner_id="host-original",project_id="project-b",
            title="Disabled legacy memory",
            content="Disabled history is still user data and must persist.",
            enabled=False,actor="original-host",
        )
        # Legacy runtime_v960_knowledge normally synchronizes primary
        # scopes AFTER KnowledgeStore.create_item. Reproduce that genuine
        # two-store orchestration here, not just the bare store constructor.
        for item in (self.memory,self.skill,self.disabled):
            self.scopes.sync_primary(
                item["id"],owner_id=item["owner_id"],
                project_id=item["project_id"],
            )
        self.store.update_item(
            self.memory["id"],content=self.memory["content"]+
            " Subsequent edited history matters.",
            tags=["architecture","migration","history"],
            actor="original-host",
        )
        self.scopes.set_scopes(
            self.memory["id"],
            [
                {"owner_id":"host-original","project_id":"project-a"},
                {"owner_id":"host-original","project_id":"project-b"},
            ],
            primary_owner_id="host-original",primary_project_id="project-a",
        )
        chunks=self.store.chunks_for_embedding(
            item_id=self.memory["id"],limit=100,
        )
        self.embedded_chunk=chunks[0]["chunk_id"]
        self.vector=struct.pack("<fff",0.125,-0.5,0.75)
        self.store.save_embedding(self.embedded_chunk,self.vector,3,"v9-original-embed")
        self.baseline=snapshot_actual_knowledge_v10(database=self.db)
        self.knowledge_policy=self.new_knowledge_policy()
        parent=original.original
        self.policy=parent.new_policy(
            verified_broker_by_host=original.broker_policy,
            verified_knowledge_by_host=self.knowledge_policy,
        )
        parent.policy=self.policy
        parent.app=parent.app_with(self.policy)
        self.app=parent.app
        self.headers=original.headers
        self.backup=self.db.with_name("original-knowledge-frozen.db")
        self.staged=self.db.with_name("staged-knowledge.db")

    def new_knowledge_policy(self,**changes):
        kwargs={
            "knowledge_store":self.store,
            "original_scope_store":self.scopes,
            "expected_logical_sha256":self.baseline.original_logical_sha256,
            "expected_items":self.baseline.original_items,
            "expected_embedded_chunks":self.baseline.original_embedded_chunks,
            "expected_scoped_links":self.baseline.original_scoped_links,
            "explicit_development_opt_in":True,
        }
        kwargs.update(changes)
        return CoreV10LiveKnowledgeReadiness(**kwargs)

    def visit(self,fn):
        return self.original.original.run_http(fn)

    def frozen(self):
        _copy_db(self.db,self.backup)
        shutil.copyfile(self.backup,self.staged)
        return hashlib.sha256(self.backup.read_bytes()).hexdigest()

    def parity(self,pin):
        return prove_frozen_knowledge_migration_v10(
            original=self.backup,staged=self.staged,
            expected_original_database_sha256=pin,
        )

    def test_real_fifth_service_starts_with_exact_original_memory_skill_and_scope(self):
        async def exercise(client):
            receipt=self.app.state.v10_core_live_readiness_receipt
            self.assertEqual(receipt.service_count,5)
            self.assertTrue(receipt.real_knowledge_verified)
            self.assertTrue(receipt.real_core_broker_verified)
            self.assertEqual(
                receipt.original_knowledge_sha256,
                self.baseline.original_logical_sha256,
            )
            self.assertEqual(receipt.original_knowledge_items,3)
            self.assertEqual(receipt.original_knowledge_embedded_chunks,1)
            self.assertFalse(receipt.production_ready)
            self.assertNotIn("Long-lived remembered",repr(receipt))
            self.assertNotIn("Original v9 execution",repr(receipt))
            browser=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(browser.status_code,200)
            listing=await client.post(
                "/mcp",headers=self.headers,json={
                    "jsonrpc":"2.0","id":4,"method":"tools/call",
                    "params":{"name":"v10_core_files","arguments":{"action":"list"}},
                },
            )
            self.assertEqual(listing.status_code,200,listing.text[:250])
        self.visit(exercise)
        self.assertFalse(self.policy.active)

    def test_original_memory_disabled_items_multiscope_revision_and_embedding_present(self):
        self.assertEqual(self.baseline.original_items,3)
        self.assertGreaterEqual(self.baseline.original_revision_rows,4)
        self.assertGreaterEqual(self.baseline.original_scoped_links,4)
        self.assertEqual(self.baseline.original_embedded_chunks,1)
        self.assertGreaterEqual(self.baseline.original_chunks,3)
        self.assertTrue(any(
            r["item_id"]==self.memory["id"]
            for r in self.store.lexical_search(
                "migration",owner_id="host-original",project_id="project-a",
            )
        ))
        self.assertTrue(self.store.get_item(self.disabled["id"])["enabled"] is False)
        self.assertEqual(
            self.store.chunks_for_embedding(item_id=self.memory["id"])[0]["embedding"],
            self.vector,
        )
        self.assertEqual(
            snapshot_actual_knowledge_v10(database=self.db),self.baseline,
        )

    def test_updating_original_memory_content_revokes_http(self):
        async def exercise(client):
            self.store.update_item(
                self.memory["id"],content="new still valid memory",
                actor="synthetic-host",
            )
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
            self.assertFalse(self.policy.active)
        self.visit(exercise)

    def test_original_skill_deleted_revokes_but_does_not_restore_as_blank(self):
        async def exercise(client):
            self.store.delete_item(self.skill["id"],actor="synthetic-host")
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
        self.visit(exercise)

    def test_original_disabled_memory_tampering_is_not_ignored(self):
        async def exercise(client):
            self.store.update_item(
                self.disabled["id"],enabled=True,actor="synthetic-host",
            )
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
        self.visit(exercise)

    def test_original_secondary_project_scope_removal_revokes(self):
        async def exercise(client):
            self.scopes.set_scopes(
                self.memory["id"],
                [{"owner_id":"host-original","project_id":"project-a"}],
                primary_owner_id="host-original",primary_project_id="project-a",
            )
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
        self.visit(exercise)

    def test_embedding_model_and_vector_byte_mutation_revokes(self):
        async def exercise(client):
            self.store.save_embedding(
                self.embedded_chunk,
                struct.pack("<fff",0.125,-0.5,1.0),3,"v9-original-embed",
            )
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
        self.visit(exercise)

    def test_original_ftsvector_index_corruption_revokes_even_with_chunks_intact(self):
        async def exercise(client):
            with closing(sqlite3.connect(self.db)) as db:
                db.execute(
                    "DELETE FROM knowledge_fts WHERE item_id=?",
                    (self.skill["id"],),
                )
                db.commit()
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
        self.visit(exercise)

    def test_missing_original_current_revision_snapshot_refuses(self):
        async def exercise(client):
            with closing(sqlite3.connect(self.db)) as db:
                db.execute(
                    "DELETE FROM knowledge_revisions "
                    "WHERE item_id=? AND revision=2",
                    (self.memory["id"],),
                )
                db.commit()
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
        self.visit(exercise)

    def test_raw_changing_original_primary_scope_refuses_even_if_original_contents_exist(self):
        async def exercise(client):
            with closing(sqlite3.connect(self.db)) as db:
                db.execute(
                    "UPDATE knowledge_item_scopes SET is_primary=0"
                    " WHERE item_id=?",(self.memory["id"],),
                )
                db.commit()
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
        self.visit(exercise)

    def test_synthetic_guest_cannot_request_knowledge_write_through_files_mcp(self):
        async def exercise(client):
            response=await client.post("/mcp",headers=self.headers,json={
                "jsonrpc":"2.0","id":18,"method":"tools/call",
                "params":{
                    "name":"v10_core_files",
                    "arguments":{
                        "action":"knowledge.update",
                        "item_id":self.memory["id"],
                        "expected_logical_sha256":"0"*64,
                    },
                },
            })
            self.assertEqual(response.status_code,403)
            self.assertTrue(self.policy.active)
        self.visit(exercise)

    def test_all_original_knowledge_and_fts5_shadow_rows_migrate_exactly(self):
        pin=self.frozen()
        before=self.backup.read_bytes()
        result=self.parity(pin)
        self.assertTrue(result.source_pinned_offline_only)
        self.assertFalse(result.production_migration_authorized)
        self.assertEqual(result.original_items,3)
        self.assertEqual(result.original_embedded_chunks,1)
        self.assertGreaterEqual(result.original_scoped_links,4)
        self.assertGreaterEqual(result.compared_original_tables,10)
        self.assertGreater(result.compared_original_rows,10)
        self.assertEqual(len(result.logical_sha256),64)
        self.assertEqual(result,self.parity(pin))
        self.assertEqual(self.backup.read_bytes(),before)
        self.assertNotIn("Long-lived remembered",repr(result))

    def test_proposed_migration_loses_one_scope_without_losing_memory(self):
        pin=self.frozen()
        with _edit_db(self.staged) as db:
            db.execute(
                "DELETE FROM knowledge_item_scopes WHERE item_id=? "
                "AND project_id='project-b'",(self.memory["id"],),
            )
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity(pin)

    def test_proposed_migration_alters_vector_bytes_but_retains_dims(self):
        pin=self.frozen()
        with _edit_db(self.staged) as db:
            db.execute(
                "UPDATE knowledge_chunks SET embedding=? WHERE id=?",
                (sqlite3.Binary(struct.pack("<fff",0.2,0.3,0.4)),
                 self.embedded_chunk),
            )
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity(pin)

    def test_proposed_migration_drops_old_revision_or_fts_segment(self):
        pin=self.frozen()
        with _edit_db(self.staged) as db:
            db.execute(
                "DELETE FROM knowledge_revisions "
                "WHERE item_id=? AND revision=1",
                (self.memory["id"],),
            )
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity(pin)
        shutil.copyfile(self.backup,self.staged)
        with _edit_db(self.staged) as db:
            db.execute(
                "DELETE FROM knowledge_fts WHERE item_id=?",
                (self.skill["id"],),
            )
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity(pin)

    def test_source_original_tampering_is_denied_even_if_copied_to_target(self):
        pin=self.frozen()
        with _edit_db(self.backup) as db:
            db.execute(
                "UPDATE knowledge_items SET content='tampered source' WHERE id=?",
                (self.memory["id"],),
            )
        shutil.copyfile(self.backup,self.staged)
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity(pin)

    def test_exact_original_columns_survive_additive_v10_extension(self):
        pin=self.frozen()
        with _edit_db(self.staged) as db:
            db.execute("CREATE TABLE v10_extra_knowledge(id TEXT PRIMARY KEY)")
            db.execute("ALTER TABLE knowledge_items ADD COLUMN v10_optional_note TEXT")
        result=self.parity(pin)
        self.assertEqual(result.original_items,3)

    def test_missing_old_scope_or_fts_requires_explicit_legacy_adapter(self):
        pin=self.frozen()
        with _edit_db(self.staged) as db:
            db.execute("DROP TABLE knowledge_item_scopes")
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity(pin)

    def test_uncheckpointed_knowledge_wal_is_not_a_valid_original(self):
        pin=self.frozen()
        self.staged.with_name(self.staged.name+"-wal").write_bytes(b"pending")
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity(pin)

    def test_wrong_expected_source_pin_or_partial_row_budget_denied(self):
        pin=self.frozen()
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.parity("0"*64)
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            prove_frozen_knowledge_migration_v10(
                original=self.backup,staged=self.staged,
                expected_original_database_sha256=pin,
                max_rows=3,
            )

    def test_host_invalid_knowledge_instance_or_unlinked_db_refused(self):
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.new_knowledge_policy(
                expected_logical_sha256="bad",
            )
        other=Path(self.root)/"different-scopes.db"
        # The original KnowledgeScopeStore expects the legacy
        # KnowledgeStore tables to exist before its backfill initializer.
        KnowledgeStore(db_path=str(other))
        other_store=KnowledgeScopeStore(db_path=str(other))
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            self.new_knowledge_policy(original_scope_store=other_store)
        link=self.db.with_name("symlinked-knowledge.db")
        link.symlink_to(self.db)
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            snapshot_actual_knowledge_v10(database=link)
        with self.assertRaises(CoreV10KnowledgeReadinessDenied):
            snapshot_actual_knowledge_v10(database=Path("/etc/passwd"))

    def test_broker_cannot_fake_missing_real_knowledge_service(self):
        # The host may omit this service in the legacy four-service stage,
        # but the receipt then explicitly says it is NOT verified.
        parent=self.original.original
        policy=parent.new_policy(
            verified_broker_by_host=self.original.broker_policy,
        )
        app=parent.app_with(policy)
        async def check():
            async with app.router.lifespan_context(app):
                receipt=app.state.v10_core_live_readiness_receipt
                self.assertEqual(receipt.service_count,4)
                self.assertFalse(receipt.real_knowledge_verified)
                self.assertIsNone(receipt.original_knowledge_sha256)
                self.assertFalse(receipt.production_ready)
        asyncio.run(check())


if __name__=="__main__":
    unittest.main()
