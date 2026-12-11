"""14 actual SQLite original outbound logical delivery correlation WAL regressions.

Only disposable offline source; zero real SMTP, IMAP, recipients, network,
user credentials or production installed v9 DATA.
"""
from __future__ import annotations

import gc
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.outbound_operations_v969 import OutboundOperationStore
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10OutboundCorrelationOwnedSQLiteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-outbound-correlation-owned-wal-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"outbound_operations_v969.db"
        self.store=OutboundOperationStore(self.db)

    def record(self,*,op="synthetic-operation",mid="<synthetic@example.test>",deliveries=None,mappings=None,account="synthetic-account"):
        return self.store.record_operation(
            operation_id=op,
            account_id=account,
            canonical_message_id=mid,
            canonical_sent_archived=True,
            to=["to@example.test"],cc=["cc@example.test"],bcc=[],
            deliveries=deliveries or [],
            recipient_mappings=mappings or [],
        )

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

    def test_schema_init_retires_owned_sqlite_source(self):
        self.assertTrue(self.db.is_file())
        self.assertEqual(self.db_fds(),0)

    def test_owned_sqlite_writer_commits_then_closes(self):
        with self.store._connect() as conn:
            self.assertIsInstance(conn,OwnedSQLiteConnection)
            self.assertGreater(self.db_fds(),0)
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_query_only_operation_view_refuses_mutation(self):
        with self.store._connect(read_only=True) as conn:
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM outbound_operations_v969")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_missing_original_db_query_only_never_creates_source(self):
        before=self.store.db_path
        missing=self.root/"absent-original-correlation.db"
        self.store.db_path=missing
        try:
            with self.assertRaises(sqlite3.OperationalError):
                self.store._connect(read_only=True)
            self.assertFalse(missing.exists())
        finally:
            self.store.db_path=before

    def test_real_tracking_delivery_keeps_only_real_id(self):
        result=self.record(
            deliveries=[{
                "delivery_id":"dlv_synthetic-real",
                "message_id":"<tracked@example.test>",
                "recipient":"tracked@example.test","role":"to",
            }],
        )
        self.assertEqual(result["deliveries"][0]["delivery_id"],"dlv_synthetic-real")
        self.assertEqual(
            self.store.delivery_by_message_id(
                "synthetic-account","<tracked@example.test>",
            )["delivery_id"],"dlv_synthetic-real",
        )
        self.assertEqual(self.db_fds(),0)

    def test_group_send_does_not_invent_public_delivery_id(self):
        result=self.record(mappings=[
            {"message_id":"<synthetic@example.test>","recipient":"to@example.test","role":"to"},
            {"message_id":"<synthetic@example.test>","recipient":"cc@example.test","role":"cc"},
        ])
        self.assertEqual(result["deliveries"],[])
        self.assertEqual(len(result["recipient_mappings"]),2)
        self.assertEqual(
            self.store.deliveries_by_message_id(
                "synthetic-account","<synthetic@example.test>",
            ),[],
        )
        self.assertEqual(self.db_fds(),0)

    def test_delivery_lookup_does_not_cross_account_owner(self):
        self.record(deliveries=[{
            "delivery_id":"dlv_synthetic",
            "message_id":"<tracking@example.test>",
            "recipient":"a@example.test","role":"to",
        }])
        self.assertEqual(
            self.store.deliveries_by_message_id(
                "unrelated-owner","<tracking@example.test>",
            ),[],
        )
        self.assertIsNone(self.store.by_message_id(
            "unrelated-owner","<synthetic@example.test>",
        ))
        self.assertEqual(self.db_fds(),0)

    def test_ambiguous_shared_message_id_must_not_map_to_one_delivery(self):
        self.record(deliveries=[
            {"delivery_id":"dlv_a","message_id":"<shared@example.test>","recipient":"a@example.test","role":"to"},
            {"delivery_id":"dlv_b","message_id":"<shared@example.test>","recipient":"b@example.test","role":"to"},
        ])
        self.assertIsNone(self.store.delivery_by_message_id(
            "synthetic-account","<shared@example.test>",
        ))
        self.assertEqual(
            len(self.store.deliveries_by_message_id(
                "synthetic-account","<shared@example.test>",
            )),2,
        )
        self.assertEqual(self.db_fds(),0)

    def test_updated_operation_replaces_only_its_stale_mapping_rows(self):
        self.record(mappings=[
            {"message_id":"<old@example.test>","recipient":"old@example.test","role":"to"},
        ])
        self.record(mappings=[
            {"message_id":"<new@example.test>","recipient":"new@example.test","role":"to"},
        ])
        self.assertEqual(
            self.store.recipient_mappings_by_message_id(
                "synthetic-account","<old@example.test>",
            ),[],
        )
        result=self.store.get_operation("synthetic-operation")
        self.assertEqual(len(result["recipient_mappings"]),1)
        self.assertEqual(result["recipient_mappings"][0]["recipient"],"new@example.test")
        self.assertEqual(self.db_fds(),0)

    def test_transaction_exception_rolls_back_without_partial_mapping(self):
        with self.assertRaisesRegex(RuntimeError,"abort synthetic"):
            with self.store._connect() as conn:
                conn.execute(
                    "INSERT INTO outbound_operations_v969"
                    "(operation_id,account_id,created_at,updated_at)"
                    " VALUES('aborted','synthetic','now','now')"
                )
                raise RuntimeError("abort synthetic")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertIsNone(self.store.get_operation("aborted"))
        self.assertEqual(self.db_fds(),0)

    def test_canonical_message_lookup_returns_persisted_op_without_synthetic_delivery(self):
        self.record(mappings=[
            {"message_id":"<synthetic@example.test>","recipient":"to@example.test","role":"to"},
        ])
        result=self.store.by_message_id(
            "synthetic-account","<synthetic@example.test>",
        )
        self.assertEqual(result["operation_id"],"synthetic-operation")
        self.assertEqual(result["deliveries"],[])
        self.assertEqual(self.db_fds(),0)

    def test_all_lookup_paths_are_query_only_and_close(self):
        self.record(mappings=[
            {"message_id":"<synthetic@example.test>","recipient":"to@example.test","role":"to"},
        ])
        with patch.object(self.store,"_connect",wraps=self.store._connect) as opened:
            self.store.get_operation("synthetic-operation")
            self.store.deliveries_by_message_id(
                "synthetic-account","<synthetic@example.test>",
            )
            self.store.recipient_mappings_by_message_id(
                "synthetic-account","<synthetic@example.test>",
            )
            self.store.by_message_id(
                "synthetic-account","<synthetic@example.test>",
            )
        self.assertTrue(opened.call_args.kwargs["read_only"])
        self.assertEqual(self.db_fds(),0)

    def test_read_only_correlations_do_not_checkpoint_other_unfinished_wal(self):
        self.record(mappings=[
            {"message_id":"<synthetic@example.test>","recipient":"to@example.test","role":"to"},
        ])
        writer=sqlite3.connect(self.db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"outbound_operations_v969.db-wal").is_file())
            baseline=self.sha()
            for _ in range(6):
                self.store.get_operation("synthetic-operation")
                self.store.deliveries_by_message_id(
                    "synthetic-account","<synthetic@example.test>",
                )
                self.store.recipient_mappings_by_message_id(
                    "synthetic-account","<synthetic@example.test>",
                )
                self.store.by_message_id(
                    "synthetic-account","<synthetic@example.test>",
                )
            self.assertEqual(self.sha(),baseline)
            self.assertTrue((self.root/"outbound_operations_v969.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(),0)

    def test_no_deferred_wal_checkpoint_after_gc_source_pin(self):
        self.record()
        self.store.get_operation("synthetic-operation")
        self.assertEqual(self.db_fds(),0)
        baseline=self.sha()
        sidecars=tuple(
            (self.root/name).exists()
            for name in (
                "outbound_operations_v969.db-wal",
                "outbound_operations_v969.db-shm",
            )
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(self.sha(),baseline)
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in (
                "outbound_operations_v969.db-wal",
                "outbound_operations_v969.db-shm",
            )
        ))


if __name__=="__main__":
    unittest.main()
