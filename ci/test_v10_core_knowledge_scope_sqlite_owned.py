"""15 real SQLite knowledge memory/skill scope owner and WAL regressions.

Only disposable private synthetic knowledge.db, never original user
memories, connected credentials, live plugins, SMTP or third parties.
"""
from __future__ import annotations

import gc
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.knowledge_store import KnowledgeStore,KnowledgeError
from postmaster.knowledge_scopes import KnowledgeScopeStore
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10CoreKnowledgeScopeSQLiteOwnerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-knowledge-scopes-owned-wal-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"knowledge.db"
        self.store=KnowledgeStore(str(self.db),chunk_chars=400,chunk_overlap=40)
        self.scopes=KnowledgeScopeStore(str(self.db))

    def item(self, *, kind="memory",owner="synthetic-owner",project="synthetic-project"):
        item=self.store.create_item(
            kind=kind,owner_id=owner,project_id=project,
            title="Synthetic knowledge only",
            content="Synthetic scoped source and WAL migration protection.",
            tags=["synthetic","knowledge"],always_include=True,
        )
        # The primary scope relation is maintained by its separate
        # service/adapter; adding a knowledge item alone does not backfill
        # the already constructed scope store automatically.
        self.scopes.sync_primary(
            item["id"],owner_id=owner,project_id=project,
        )
        return item

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def db_fds(self):
        info=self.db.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                meta=fd.stat()
            except FileNotFoundError:
                continue
            count+=(info.st_dev,info.st_ino)==(meta.st_dev,meta.st_ino)
        return count

    def test_both_schema_initializers_retire_sqlite_source_fds(self):
        self.assertTrue(self.db.is_file())
        self.assertEqual(self.db_fds(),0)

    def test_both_stores_share_owned_sqlite_context_type(self):
        with self.store._conn() as conn:
            self.assertIsInstance(conn,OwnedSQLiteConnection)
        with self.scopes._connect() as scoped:
            self.assertIsInstance(scoped,OwnedSQLiteConnection)
        with self.assertRaises(sqlite3.ProgrammingError):
            scoped.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_both_query_only_modes_refuse_mutation(self):
        for open_read in (
            lambda:self.store._conn(read_only=True),
            lambda:self.scopes._connect(read_only=True),
        ):
            with open_read() as conn:
                self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
                with self.assertRaises(sqlite3.OperationalError):
                    conn.execute(
                        "INSERT INTO knowledge_scope_audit"
                        "(item_id,action,details_json,created_at)"
                        " VALUES('synthetic','hostile','{}','now')"
                    )
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_missing_original_knowledge_source_is_never_created_by_read(self):
        for obj,attr,method in (
            (self.store,"db_path","_conn"),
            (self.scopes,"db_path","_connect"),
        ):
            before=obj.db_path
            missing=self.root/("absent-"+type(obj).__name__+".db")
            obj.db_path=str(missing)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    getattr(obj,method)(read_only=True)
                self.assertFalse(missing.exists())
            finally:
                obj.db_path=before
        self.assertEqual(self.db_fds(),0)

    def test_knowledge_transaction_rollback_retains_no_partial_item(self):
        with self.assertRaisesRegex(RuntimeError,"abort synthetic"):
            with self.store._conn() as conn:
                conn.execute(
                    "INSERT INTO knowledge_items"
                    "(id,owner_id,kind,title,content,created_at,updated_at)"
                    " VALUES('abort','synthetic','memory','x','x','now','now')"
                )
                raise RuntimeError("abort synthetic")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        with self.store._conn(read_only=True) as reader:
            self.assertIsNone(reader.execute(
                "SELECT 1 FROM knowledge_items WHERE id='abort'"
            ).fetchone())
        self.assertEqual(self.db_fds(),0)

    def test_scope_transaction_rollback_retains_no_partial_owner(self):
        entry=self.item()
        with self.assertRaisesRegex(RuntimeError,"abort synthetic"):
            with self.scopes._connect() as conn:
                conn.execute(
                    "INSERT INTO knowledge_item_scopes"
                    "(item_id,owner_id,project_id,is_primary,created_at)"
                    " VALUES(?,'hostile-synthetic','steal',0,'now')",
                    (entry["id"],),
                )
                raise RuntimeError("abort synthetic")
        self.assertFalse(self.scopes.has_scope(
            entry["id"],owner_id="hostile-synthetic",
            project_id="steal",include_global=False,
        ))
        self.assertEqual(self.db_fds(),0)

    def test_memory_creation_preserves_tags_chunks_and_scope(self):
        entry=self.item()
        self.assertEqual(entry["revision"],1)
        self.assertIn("synthetic",entry["tags"])
        self.assertGreaterEqual(entry["chunk_count"],1)
        scopes=self.scopes.scopes_for(entry["id"])
        self.assertEqual(scopes[0]["owner_id"],"synthetic-owner")
        self.assertEqual(self.db_fds(),0)

    def test_get_item_with_tags_is_readonly_and_closes(self):
        item=self.item()
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            found=self.store.get_item(item["id"])
        self.assertEqual(found["id"],item["id"])
        self.assertEqual(found["tags"],["knowledge","synthetic"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_fts_lexical_search_is_readonly_and_preserves_owner_filter(self):
        entry=self.item()
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            hits=self.store.lexical_search(
                "migration protection",owner_id="synthetic-owner",
                project_id="synthetic-project",
            )
        self.assertTrue(any(x["item_id"]==entry["id"] for x in hits))
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_chunk_and_always_include_queries_are_readonly(self):
        entry=self.item()
        self.assertTrue(self.store.chunks_for_embedding(item_id=entry["id"]))
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            result=self.store.always_items(
                owner_id="synthetic-owner",project_id="synthetic-project",
            )
        self.assertEqual(result[0]["id"],entry["id"])
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_revisions_and_audit_queries_remain_readonly(self):
        entry=self.item()
        self.store.update_item(entry["id"],content="synthetic second revision")
        with patch.object(self.store,"_conn",wraps=self.store._conn) as opened:
            revisions=self.store.revisions(entry["id"])
            audit=self.store.audit(entry["id"])
        self.assertGreaterEqual(len(revisions),2)
        self.assertTrue(audit)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_scope_filters_preserve_explicit_owner_project_access(self):
        entry=self.item()
        self.scopes.set_scopes(
            entry["id"],
            [
                {"owner_id":"synthetic-owner","project_id":"synthetic-project"},
                {"owner_id":"another-owner","project_id":"other-project"},
            ],
            primary_owner_id="synthetic-owner",
            primary_project_id="synthetic-project",
        )
        with patch.object(self.scopes,"_connect",wraps=self.scopes._connect) as opened:
            result=self.scopes.item_ids_for(
                owner_id="another-owner",project_ids=["other-project"],
                include_global=False,
            )
            denied=self.scopes.has_scope(
                entry["id"],owner_id="unknown-owner",
                project_id="other-project",include_global=False,
            )
            history=self.scopes.audit(entry["id"])
        self.assertIn(entry["id"],result)
        self.assertFalse(denied)
        self.assertTrue(history)
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_readonly_memory_scope_reads_never_checkpoint_other_wal_writer(self):
        entry=self.item()
        writer=sqlite3.connect(self.db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"knowledge.db-wal").is_file())
            baseline=self.sha()
            for _ in range(5):
                self.store.get_item(entry["id"])
                self.store.list_items(owner_id="synthetic-owner")
                self.store.lexical_search("migration",owner_id="synthetic-owner")
                self.store.always_items(
                    owner_id="synthetic-owner",project_id="synthetic-project",
                )
                self.store.revisions(entry["id"])
                self.store.audit(entry["id"])
                self.store.status()
                self.scopes.scopes_for(entry["id"])
                self.scopes.has_scope(
                    entry["id"],owner_id="synthetic-owner",
                    project_id="synthetic-project",include_global=False,
                )
            self.assertEqual(self.sha(),baseline)
            self.assertTrue((self.root/"knowledge.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(),0)

    def test_revision_restore_uses_real_writer_after_query_only_snapshot(self):
        entry=self.item()
        updated=self.store.update_item(
            entry["id"],content="synthetic changed version",
        )
        restored=self.store.restore_revision(
            entry["id"],revision=1,actor="synthetic-ci",
        )
        self.assertNotEqual(updated["content"],restored["content"])
        self.assertEqual(restored["content"],entry["content"])
        self.assertEqual(self.db_fds(),0)

    def test_final_source_pin_stable_across_garbage_collection(self):
        entry=self.item()
        self.scopes.scopes_for(entry["id"])
        self.store.status()
        self.assertEqual(self.db_fds(),0)
        before=self.sha()
        sidecars=tuple(
            (self.root/name).exists()
            for name in ("knowledge.db-wal","knowledge.db-shm")
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(self.sha(),before)
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in ("knowledge.db-wal","knowledge.db-shm")
        ))


if __name__=="__main__":
    unittest.main()
