"""14 mandatory real SQLite outbound SMTP owner and no-replay regressions.

All callbacks are local synthetic call-count sentinels. No SMTP, IMAP,
network, operator accounts, v9 DATA or external execution is performed.
"""
from __future__ import annotations

import gc
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.outbound_safety import OutboundSafetyStore,OutboundSafetyError
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10OutboundSafetyOwnedSqliteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-outbound-no-replay-owned-wal-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"analytics.db"
        self.owner=OutboundSafetyStore(
            db_path=str(self.db),
            duplicate_window_seconds=120,
            clock=lambda:1760000000.0,
        )
        self.calls=0

    def fake_send(self):
        self.calls+=1
        return {"ok":True,"message_id":"<synthetic@example.test>"}

    def execute(self, *, payload=None, key=None, force=False, callback=None):
        return self.owner.execute(
            account_id="synthetic-account",
            action="send_email",
            payload=payload or {"to":"synthetic@example.test","body":"only CI"},
            duplicate_payload={"to":"synthetic@example.test","body":"only CI"},
            callback=callback or self.fake_send,
            idempotency_key=key,
            force_send=force,
        )

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def db_fds(self):
        ident=self.db.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                meta=fd.stat()
            except FileNotFoundError:
                continue
            count+=(ident.st_dev,ident.st_ino)==(meta.st_dev,meta.st_ino)
        return count

    def test_schema_init_retires_original_sqlite_fds(self):
        self.assertTrue(self.db.is_file())
        self.assertEqual(self.db_fds(),0)

    def test_write_connection_preserves_explicit_autocommit_contract(self):
        with self.owner._connect() as conn:
            self.assertIsInstance(conn,OwnedSQLiteConnection)
            self.assertIsNone(conn.isolation_level)
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0],"wal")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_query_only_operation_lookup_denies_sql_mutations(self):
        with self.owner._connect(read_only=True) as conn:
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM outbound_operations")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_missing_source_query_only_does_not_create_database(self):
        previous=self.owner.db_path
        missing=self.root/"absent-original-analytics.db"
        self.owner.db_path=str(missing)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                self.owner._connect(read_only=True)
            self.assertFalse(missing.exists())
        finally:
            self.owner.db_path=previous
        self.assertEqual(self.db_fds(),0)

    def test_first_synthetic_send_records_terminal_state_only_once(self):
        result=self.execute(key="synthetic-idem-1")
        self.assertEqual(self.calls,1)
        self.assertEqual(result["smtp_send_performed"],True)
        row=self.owner.get_operation(result["outbound_operation_id"])
        self.assertEqual(row["state"],"sent")
        self.assertEqual(self.db_fds(),0)

    def test_same_idempotency_key_is_replayed_without_second_callback(self):
        original=self.execute(key="synthetic-idem-1")
        replay=self.execute(key="synthetic-idem-1",force=True)
        self.assertEqual(self.calls,1)
        self.assertFalse(replay["smtp_send_performed"])
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(
            replay["outbound_operation_id"],
            original["outbound_operation_id"],
        )
        self.assertEqual(self.db_fds(),0)

    def test_heuristic_duplicate_is_replayed_without_second_callback(self):
        self.execute()
        replay=self.execute()
        self.assertEqual(self.calls,1)
        self.assertFalse(replay["smtp_send_performed"])
        self.assertTrue(replay["duplicate_guard_replay"])
        self.assertEqual(self.db_fds(),0)

    def test_changed_payload_same_key_rejected_before_send(self):
        self.execute(key="synthetic-key-fixed")
        with self.assertRaises(OutboundSafetyError):
            self.execute(
                key="synthetic-key-fixed",
                payload={"to":"different@example.test","body":"different"},
                force=True,
            )
        self.assertEqual(self.calls,1)
        self.assertEqual(self.db_fds(),0)

    def test_in_progress_previously_reserved_blocks_second_submission(self):
        payload={"to":"synthetic@example.test","body":"only CI"}
        from postmaster.outbound_safety import payload_hash
        h=payload_hash(payload)
        operation_id,row,_=self.owner._reserve(
            account_id="synthetic-account",action="send_email",
            key="synthetic-in-progress",
            full_hash=h,fingerprint=h,force_send=False,
        )
        self.assertIsNone(row)
        with self.assertRaises(OutboundSafetyError):
            self.execute(key="synthetic-in-progress")
        self.assertEqual(self.calls,0)
        self.assertEqual(
            self.owner.get_operation(operation_id)["state"],"in_progress",
        )
        self.assertEqual(self.db_fds(),0)

    def test_uncertain_callback_result_blocks_all_automatic_retries(self):
        def uncertain():
            self.calls+=1
            return {"delivery_state":"delivery_uncertain","ok":False}
        with self.assertRaises(OutboundSafetyError):
            self.execute(key="synthetic-uncertain",callback=uncertain)
        with self.assertRaises(OutboundSafetyError):
            self.execute(key="synthetic-uncertain",force=True)
        self.assertEqual(self.calls,1)
        self.assertEqual(self.db_fds(),0)

    def test_uncertain_exception_persists_blocking_state(self):
        def uncertain():
            self.calls+=1
            raise RuntimeError("delivery_uncertain after synthetic DATA")
        with self.assertRaises(RuntimeError):
            self.execute(key="synthetic-error",callback=uncertain)
        with self.assertRaises(OutboundSafetyError):
            self.execute(key="synthetic-error")
        self.assertEqual(self.calls,1)
        self.assertEqual(self.db_fds(),0)

    def test_failed_attempt_does_not_resend_same_explicit_key(self):
        def fail():
            self.calls+=1
            raise RuntimeError("synthetic transport failed before completion")
        with self.assertRaises(RuntimeError):
            self.execute(key="synthetic-failure",callback=fail)
        with self.assertRaises(OutboundSafetyError):
            self.execute(key="synthetic-failure",force=True)
        self.assertEqual(self.calls,1)
        self.assertEqual(self.db_fds(),0)

    def test_readonly_idempotency_audit_preserves_main_sha_with_live_wal_writer(self):
        result=self.execute(key="synthetic-stable")
        writer=sqlite3.connect(self.db,timeout=5)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
            writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
            writer.commit()
            self.assertTrue((self.root/"analytics.db-wal").is_file())
            baseline=self.sha()
            with patch.object(self.owner,"_connect",wraps=self.owner._connect) as opened:
                for _ in range(8):
                    row=self.owner.get_operation(result["outbound_operation_id"])
                    self.assertEqual(row["state"],"sent")
            self.assertTrue(opened.call_args.kwargs["read_only"])
            self.assertEqual(self.sha(),baseline)
            self.assertTrue((self.root/"analytics.db-wal").is_file())
        finally:
            writer.close()
        self.assertEqual(self.db_fds(),0)

    def test_no_deferred_owner_close_checkpoint_after_gc_source_pin(self):
        result=self.execute(key="synthetic-gc")
        self.owner.get_operation(result["outbound_operation_id"])
        self.assertEqual(self.db_fds(),0)
        baseline=self.sha()
        sidecars=tuple(
            (self.root/name).exists()
            for name in ("analytics.db-wal","analytics.db-shm")
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(self.sha(),baseline)
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in ("analytics.db-wal","analytics.db-shm")
        ))


if __name__=="__main__":
    unittest.main()
