"""12 real Linux recipient policy DB ownership and consent safety tests.

Only synthetic senders, policy SQLite and allowlists. No SMTP, user
DATA, network, actual recipients or installed v9 permissions touched.
"""
from __future__ import annotations

import gc
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from postmaster.mail_extensions import EnhancedMailClient
from postmaster.mail_bridge import MailBridgeError
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection


class V10RecipientPolicyOwnedSqliteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-recipient-policy-sqlite-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.db=self.root/"mail_policy.db"
        patcher=patch.dict(os.environ,{
            "RECIPIENT_POLICY_DB_PATH":str(self.db),
        })
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client=EnhancedMailClient.__new__(EnhancedMailClient)
        self.client.settings=SimpleNamespace(
            send_recipient_allowlist=["synthetic-approved.example.test"],
            allow_previous_sent_recipients=False,
        )

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def db_fds(self):
        if not self.db.exists():
            return 0
        source=self.db.stat()
        count=0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                meta=fd.stat()
            except FileNotFoundError:
                continue
            count+=(source.st_dev,source.st_ino)==(meta.st_dev,meta.st_ino)
        return count

    def init(self):
        with self.client._policy_connect() as conn:
            self.assertIsInstance(conn,OwnedSQLiteConnection)
        self.assertEqual(self.db_fds(),0)

    def test_initial_schema_upgrade_and_seeding_retire_sqlite_fd(self):
        self.init()
        self.assertTrue(self.db.is_file())
        self.assertEqual(self.db_fds(),0)

    def test_schema_upgrade_sets_v72_ready_before_source_is_queried(self):
        self.init()
        self.assertTrue(self.client._policy_schema_v72_ready)
        with self.client._policy_connect() as conn:
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM policy_meta WHERE key='schema_version'"
                ).fetchone()[0],"7.2",
            )
        self.assertEqual(self.db_fds(),0)

    def test_recipient_domain_is_seeded_once_and_retained_across_restart(self):
        self.init()
        self.assertIn(
            "synthetic-approved.example.test",
            self.client._authorized_domains(),
        )
        self.client2=EnhancedMailClient.__new__(EnhancedMailClient)
        self.client2.settings=SimpleNamespace(
            send_recipient_allowlist=[],
            allow_previous_sent_recipients=False,
        )
        self.assertIn(
            "synthetic-approved.example.test",
            self.client2._authorized_domains(),
        )
        self.assertEqual(self.db_fds(),0)

    def test_unlisted_recipient_is_denied_without_smtp(self):
        self.init()
        status=self.client.recipient_authorization_status(
            ["unknown@example.test"],
        )
        self.assertFalse(status["results"][0]["authorized_for_automated_send"])
        self.assertEqual(self.db_fds(),0)

    def test_exact_recipient_auth_persists_but_is_not_global_domain(self):
        self.init()
        self.client.authorize_recipient("synthetic@example.test")
        status=self.client.recipient_authorization_status([
            "synthetic@example.test","other@example.test",
        ])
        self.assertTrue(status["results"][0]["authorized_for_automated_send"])
        self.assertFalse(status["results"][1]["authorized_for_automated_send"])
        self.assertEqual(self.db_fds(),0)

    def test_recipient_revoke_removes_smtp_authorization(self):
        self.init()
        self.client.authorize_recipient("synthetic@example.test")
        self.client.revoke_recipient("synthetic@example.test")
        self.assertFalse(
            self.client.recipient_authorization_status([
                "synthetic@example.test",
            ])["results"][0]["authorized_for_automated_send"],
        )
        self.assertEqual(self.db_fds(),0)

    def test_domain_revoke_removes_subdomain_authorization(self):
        self.init()
        self.client.authorize_domain("synthetic-parent.example.test")
        before=self.client.recipient_authorization_status([
            "synthetic@sub.synthetic-parent.example.test",
        ])
        self.assertTrue(before["results"][0]["authorized_for_automated_send"])
        self.client.revoke_domain("synthetic-parent.example.test")
        after=self.client.recipient_authorization_status([
            "synthetic@sub.synthetic-parent.example.test",
        ])
        self.assertFalse(after["results"][0]["authorized_for_automated_send"])
        self.assertNotIn(
            "synthetic-parent.example.test",self.client._authorized_domains(),
        )
        self.assertEqual(self.db_fds(),0)

    def test_policy_migration_exception_closes_partially_created_db_handle(self):
        with patch.object(
            self.client,"_migrate_policy_schema",
            side_effect=RuntimeError("synthetic migration refusal"),
        ):
            with self.assertRaisesRegex(RuntimeError,"synthetic migration refusal"):
                self.client._policy_connect()
        self.assertEqual(self.db_fds(),0)
        self.assertFalse(getattr(self.client,"_policy_schema_v72_ready",False))

    def test_policy_lists_close_connections_on_all_success_paths(self):
        self.init()
        self.assertTrue(self.client.list_authorized_domains()["ok"])
        self.assertTrue(self.client.list_authorized_recipients()["ok"])
        self.assertEqual(self.db_fds(),0)

    def test_invalid_domain_cannot_change_existing_authorization(self):
        self.init()
        before=self.client._authorized_domains()
        with self.assertRaises(MailBridgeError):
            self.client.authorize_domain("../synthetic.invalid")
        self.assertEqual(self.client._authorized_domains(),before)
        self.assertEqual(self.db_fds(),0)

    def test_early_return_from_policy_connection_closes(self):
        self.init()
        def query():
            with self.client._policy_connect() as conn:
                return conn,conn.execute(
                    "SELECT COUNT(*) FROM authorized_recipients"
                ).fetchone()[0]
        handle,value=query()
        self.assertEqual(value,0)
        with self.assertRaises(sqlite3.ProgrammingError):
            handle.execute("SELECT 1")
        self.assertEqual(self.db_fds(),0)

    def test_no_deferred_policy_checkpoint_after_gc_source_pin(self):
        self.init()
        self.client.authorize_recipient("synthetic@example.test")
        self.client._authorized_domains()
        self.client._explicit_authorized_addresses()
        self.assertEqual(self.db_fds(),0)
        before=self.sha()
        sidecars=tuple(
            (self.root/name).exists()
            for name in ("mail_policy.db-wal","mail_policy.db-shm")
        )
        for _ in range(4):
            gc.collect()
        self.assertEqual(self.sha(),before)
        self.assertEqual(sidecars,tuple(
            (self.root/name).exists()
            for name in ("mail_policy.db-wal","mail_policy.db-shm")
        ))


if __name__=="__main__":
    unittest.main()
