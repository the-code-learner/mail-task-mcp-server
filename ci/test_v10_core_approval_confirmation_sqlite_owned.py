"""15 real SQLite one-use approval/confirmation WAL source regressions.

Solely synthetic private tokens, keys and SQLite files. Never operates
on actual v9 credentials, runtime installations, SMTP or networks.
"""
from __future__ import annotations

import gc
import hashlib
from pathlib import Path
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch

from postmaster.pending_approval_v969 import (
    AmbiguousPendingPreviewError,PendingApprovalStore,
)
from postmaster.confirmation_v967 import PersistentConfirmationTokens
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10ApprovalConfirmationSQLiteOwnedTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-one-use-approval-sqlite-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.pending_db=self.root/"pending.db"
        self.confirm_db=self.root/"confirmation.db"
        self.key=self.root/"confirmation.key"
        self.time=[1760000000.0]
        self.pending=PendingApprovalStore(
            self.pending_db,ttl_seconds=300,clock=lambda:self.time[0],
        )
        self.confirm=PersistentConfirmationTokens(
            scope="synthetic_sensitive_action",
            db_path=self.confirm_db,key_path=self.key,
            ttl_seconds=300,clock=lambda:self.time[0],
        )
        self.binding={
            "action":"synthetic-sensitive-action",
            "secret_redacted":"only-a-digest-stored",
            "state":{"version":"v10-ci"},
        }

    def sha(self,path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def db_fds(self,path):
        stat=path.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                meta=fd.stat()
            except FileNotFoundError:
                continue
            count+=(stat.st_dev,stat.st_ino)==(meta.st_dev,meta.st_ino)
        return count

    def assert_closed(self):
        self.assertEqual(self.db_fds(self.pending_db),0)
        self.assertEqual(self.db_fds(self.confirm_db),0)

    def test_schema_initialization_closes_both_sqlite_source_descriptors(self):
        self.assertTrue(self.key.is_file())
        self.assert_closed()

    def test_both_owners_preserve_explicit_autocommit_sqlite_contract(self):
        for store in (self.pending,self.confirm):
            with store._connect() as conn:
                self.assertIsInstance(conn,OwnedSQLiteConnection)
                self.assertIsNone(conn.isolation_level)
                self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0],"wal")
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        self.assert_closed()

    def test_both_query_only_audit_connections_reject_mutation(self):
        for store in (self.pending,self.confirm):
            with store._connect(read_only=True) as conn:
                self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],1)
                with self.assertRaises(sqlite3.OperationalError):
                    conn.execute("CREATE TABLE forbidden_source_write(x INTEGER)")
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")
        self.assert_closed()

    def test_missing_original_sqlite_source_is_not_created_by_audit(self):
        for store in (self.pending,self.confirm):
            old=store.db_path
            missing=self.root/("missing-"+type(store).__name__+".db")
            store.db_path=missing
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    store._connect(read_only=True)
                self.assertFalse(missing.exists())
            finally:
                store.db_path=old
        self.assert_closed()

    def test_pending_exact_binding_consumes_once_and_no_replay(self):
        handle=self.pending.issue("synthetic_sensitive_action",self.binding)
        self.assertTrue(self.pending.consume_matching(
            "synthetic_sensitive_action",self.binding,preview_id=handle,
        ))
        self.assertFalse(self.pending.consume_matching(
            "synthetic_sensitive_action",self.binding,preview_id=handle,
        ))
        self.assertEqual(self.pending.pending_count(),0)
        self.assert_closed()

    def test_pending_wrong_binding_never_grants_approval_or_consumes_handle(self):
        handle=self.pending.issue("synthetic_sensitive_action",self.binding)
        self.assertFalse(self.pending.consume_matching(
            "synthetic_sensitive_action",{"action":"altered"},
            preview_id=handle,
        ))
        self.assertEqual(self.pending.pending_count(),1)
        self.assertTrue(self.pending.consume_matching(
            "synthetic_sensitive_action",self.binding,preview_id=handle,
        ))
        self.assert_closed()

    def test_pending_ambiguous_implicit_preview_fails_closed(self):
        self.pending.issue("synthetic_sensitive_action",self.binding)
        self.pending.issue("synthetic_sensitive_action",self.binding)
        with self.assertRaises(AmbiguousPendingPreviewError):
            self.pending.consume_matching("synthetic_sensitive_action",self.binding)
        self.assertEqual(self.pending.pending_count(),2)
        self.assert_closed()

    def test_pending_expiration_prevents_late_consume(self):
        handle=self.pending.issue("synthetic_sensitive_action",self.binding)
        self.time[0]+=301.0
        self.assertFalse(self.pending.consume_matching(
            "synthetic_sensitive_action",self.binding,preview_id=handle,
        ))
        self.assertEqual(self.pending.pending_count(),0)
        self.assert_closed()

    def test_pending_two_processlike_store_instances_allow_one_consume_only(self):
        handle=self.pending.issue("synthetic_sensitive_action",self.binding)
        def consume():
            separate=PendingApprovalStore(
                self.pending_db,clock=lambda:self.time[0],
            )
            return separate.consume_matching(
                "synthetic_sensitive_action",self.binding,preview_id=handle,
            )
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:consume(),range(2)))
        self.assertEqual(sorted(outcomes),[False,True])
        self.assert_closed()

    def test_persistent_confirmation_issue_is_db_readonly_and_key_is_durable(self):
        original=self.sha(self.confirm_db)
        token=self.confirm.issue(self.binding)
        self.assertTrue(token.startswith("pmc1."))
        self.assertEqual(self.sha(self.confirm_db),original)
        reopened=PersistentConfirmationTokens(
            scope="synthetic_sensitive_action",
            db_path=self.confirm_db,key_path=self.key,
            clock=lambda:self.time[0],
        )
        self.assertTrue(reopened.consume(token,self.binding))
        self.assertFalse(self.confirm.consume(token,self.binding))
        self.assert_closed()

    def test_confirmation_mismatched_binding_consumes_nonce_irreversibly(self):
        token=self.confirm.issue(self.binding)
        self.assertFalse(self.confirm.consume(token,{"action":"altered"}))
        self.assertFalse(self.confirm.consume(token,self.binding))
        self.assertEqual(self.confirm.consumed_count(),1)
        self.assert_closed()

    def test_confirmation_tampered_signature_never_consumes_nonce(self):
        token=self.confirm.issue(self.binding)
        # Tamper a non-padding, high-significance signature character,
        # not a trailing base64url bit that might decode identically.
        prefix,payload,signature=token.split(".")
        signature=("A" if signature[0]!="A" else "B")+signature[1:]
        token=".".join((prefix,payload,signature))
        self.assertFalse(self.confirm.consume(token,self.binding))
        self.assertEqual(self.confirm.consumed_count(),0)
        self.assert_closed()

    def test_confirmation_expired_token_denied_without_db_write(self):
        token=self.confirm.issue(self.binding)
        self.time[0]+=301.0
        baseline=self.sha(self.confirm_db)
        self.assertFalse(self.confirm.consume(token,self.binding))
        self.assertEqual(self.sha(self.confirm_db),baseline)
        self.assert_closed()

    def test_count_audits_cannot_checkpoint_other_wal_owner(self):
        self.pending.issue("synthetic_sensitive_action",self.binding)
        token=self.confirm.issue(self.binding)
        self.assertTrue(self.confirm.consume(token,self.binding))
        for path,owner in ((self.pending_db,self.pending),(self.confirm_db,self.confirm)):
            writer=sqlite3.connect(path,timeout=5)
            try:
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE synthetic_uncheckpointed(x TEXT)")
                writer.execute("INSERT INTO synthetic_uncheckpointed VALUES('alive')")
                writer.commit()
                self.assertTrue(path.with_name(path.name+"-wal").is_file())
                before=self.sha(path)
                with patch.object(owner,"_connect",wraps=owner._connect) as opened:
                    for _ in range(8):
                        if owner is self.pending:
                            self.assertEqual(owner.pending_count(),1)
                        else:
                            self.assertEqual(owner.consumed_count(),1)
                self.assertTrue(opened.call_args.kwargs["read_only"])
                self.assertEqual(self.sha(path),before)
            finally:
                writer.close()
        self.assert_closed()

    def test_no_deferred_wal_checkpoint_after_gc_source_pin(self):
        handle=self.pending.issue("synthetic_sensitive_action",self.binding)
        self.pending.consume_matching(
            "synthetic_sensitive_action",self.binding,preview_id=handle,
        )
        token=self.confirm.issue(self.binding)
        self.confirm.consume(token,self.binding)
        self.assert_closed()
        original=(self.sha(self.pending_db),self.sha(self.confirm_db))
        sidecars=tuple(
            (self.root/name).exists()
            for name in (
                "pending.db-wal","pending.db-shm",
                "confirmation.db-wal","confirmation.db-shm",
            )
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(
            (self.sha(self.pending_db),self.sha(self.confirm_db)),original,
        )
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in (
                "pending.db-wal","pending.db-shm",
                "confirmation.db-wal","confirmation.db-shm",
            )
        ))
        self.assert_closed()


if __name__=="__main__":
    unittest.main()
