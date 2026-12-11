"""13 actual Core SQLite same-domain HMAC event-outbox regression cases.

No service import, provider, plugin installation, live data or outgoing event
execution. Host-only synthetic domain writes share the *exact same* SQLite
transaction with a verified typed Core event.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,CoreV10EventOutboxDenied,
)
from postmaster.plugin_extension_surfaces_v10 import (
    SurfaceRegistry,Surface,canonical_schema_digest,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller

_DIGEST=canonical_schema_digest({
    "type":"object","additionalProperties":False,
})
_PAYLOAD=hashlib.sha256(b"synthetic Core contact event, NO plaintext").hexdigest()
_EVENT="contacts.record_updated"
_ACTOR=TrustedCaller("host-alice","tenant-a")


class CoreTransactionalExtensionOutboxTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix="v10-core-transactional-event-")
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        os.chmod(self.root,0o700)
        self.key=b"K"*32
        self.surfaces=SurfaceRegistry(
            [
                Surface(_EVENT,"event",1,"after_commit",_DIGEST,"contacts.events.read"),
                Surface("contacts.before_commit","guard",1,"before_commit",_DIGEST,
                        "contacts.write.guard"),
                Surface("contacts.failed","event",1,"on_failure",_DIGEST,
                        "contacts.events.read"),
            ],
            can_publish=lambda *args:True,
            can_view=lambda caller,point:isinstance(caller,TrustedCaller)
                and caller.principal_id.startswith("host-"),
        )
        self.env=patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.outbox=self.open(init=True)
        self.path=self.root/"v10-core-extensions.sqlite"
        with sqlite3.connect(str(self.path)) as db:
            db.execute("CREATE TABLE original_domain_contact("
                       "id TEXT PRIMARY KEY, score INTEGER NOT NULL)")
            db.execute(
                "INSERT INTO original_domain_contact VALUES('contact-001',1)"
            )

    def open(self,*,init=False,key=None):
        return CoreGenericTransactionalEventOutboxV10(
            root=self.root,host_hmac_key=self.key if key is None else key,
            surfaces=self.surfaces,explicit_development_opt_in=True,
            initialize_new_database=init,
        )

    def append(self,db,*,op="op_original11111111",actor=_ACTOR,
               event=_EVENT,resource="res_contact12345678",payload=_PAYLOAD):
        return self.outbox.append_under_domain_transaction(
            db=db,core_caller=actor,operation_id=op,event_name=event,
            resource_handle=resource,payload_sha256=payload,
        )

    def score(self):
        with sqlite3.connect(str(self.path)) as db:
            return db.execute(
                "SELECT score FROM original_domain_contact WHERE id='contact-001'"
            ).fetchone()[0]

    def test_domain_commit_and_extension_receipt_are_same_actual_sqlite_transaction(self):
        with sqlite3.connect(str(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE original_domain_contact SET score=9")
            receipt=self.append(db)
            self.assertTrue(db.in_transaction)
            self.assertFalse(receipt.plugin_executed)
            self.assertFalse(receipt.auto_delivery_or_retry_allowed)
            self.assertEqual(self.outbox.audit_all()["event_count"],0)
        self.assertEqual(self.score(),9)
        report=self.outbox.audit_all()
        self.assertEqual(report["event_count"],1)
        self.assertTrue(report["host_hmac_chain_verified"])
        self.assertTrue(report["same_sqlite_transaction_commit_verified"])
        self.assertFalse(report["automatic_dispatch_or_retry_allowed"])
        self.assertFalse(report["production_ready"])

    def test_domain_rollback_removes_event_and_original_update_together(self):
        db=sqlite3.connect(str(self.path))
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE original_domain_contact SET score=90")
            self.append(db)
            db.rollback()
        finally:
            db.close()
        self.assertEqual(self.score(),1)
        self.assertEqual(self.outbox.audit_all()["event_count"],0)

    def test_duplicate_source_operation_in_same_tenant_denied_without_second_event(self):
        with sqlite3.connect(str(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.append(db)
        with sqlite3.connect(str(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(CoreV10EventOutboxDenied):
                self.append(db)
            db.rollback()
        self.assertEqual(self.outbox.audit_all()["event_count"],1)

    def test_same_operation_in_distinct_tenants_is_independent(self):
        with sqlite3.connect(str(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.append(db)
            self.append(db,actor=TrustedCaller("host-bob","tenant-b"))
        self.assertEqual(self.outbox.audit_all()["event_count"],2)

    def test_non_event_surface_never_leaves_a_delivery_queue(self):
        # Even a legitimate on_failure EVENT cannot be persisted in
        # the same transaction that will be rolled back on failure.
        for event in ("contacts.before_commit","contacts.failed"):
            with sqlite3.connect(str(self.path)) as db:
                db.execute("BEGIN IMMEDIATE")
                with self.assertRaises(CoreV10EventOutboxDenied):
                    self.append(db,event=event)
                db.rollback()
        self.assertEqual(self.outbox.audit_all()["event_count"],0)

    def test_outbox_cannot_use_untrusted_plugin_identity_or_tenant(self):
        for caller in (
            TrustedCaller("plugin:forged","tenant-a"),
            TrustedCaller("host-alice","bad tenant"),
            TrustedCaller("","tenant-a"),
            TrustedCaller("host-"+"x"*200,"tenant-a"),
        ):
            with self.subTest(caller=caller),sqlite3.connect(str(self.path)) as db:
                db.execute("BEGIN IMMEDIATE")
                with self.assertRaises(CoreV10EventOutboxDenied):
                    self.append(db,actor=caller)
                db.rollback()
        self.assertEqual(self.outbox.audit_all()["event_count"],0)

    def test_core_domain_writer_without_wal_full_durability_cannot_queue(self):
        # SQLite synchronous is per-connection. A host service that quietly
        # opens this shared domain DB with NORMAL/OFF must fail before
        # committing a misleading supposedly durable event.
        with sqlite3.connect(str(self.path)) as db:
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(CoreV10EventOutboxDenied):
                self.append(db)
            db.rollback()
        with sqlite3.connect(str(self.path)) as db:
            db.execute("PRAGMA synchronous=OFF")
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(CoreV10EventOutboxDenied):
                self.append(db)
            db.rollback()
        self.assertEqual(self.outbox.audit_all()["event_count"],0)

    def test_bad_resource_payload_and_operation_never_enter_journal(self):
        for changes in (
            {"resource":"../private/mail.db"},
            {"resource":"res_foo"},
            {"payload":"0"*63},
            {"payload":True},
            {"op":"inst_some_plugin_tool"},
            {"op":"op_short"},
        ):
            with self.subTest(changes=changes),sqlite3.connect(str(self.path)) as db:
                db.execute("BEGIN IMMEDIATE")
                with self.assertRaises(CoreV10EventOutboxDenied):
                    self.append(db,**changes)
                db.rollback()
        self.assertEqual(self.outbox.audit_all()["event_count"],0)

    def test_without_existing_domain_transaction_or_with_wrong_db_is_denied(self):
        with sqlite3.connect(str(self.path)) as db:
            with self.assertRaises(CoreV10EventOutboxDenied):
                self.append(db)
        other=self.root/"wrong.db"
        with sqlite3.connect(str(other)) as db:
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(CoreV10EventOutboxDenied):
                self.append(db)
            db.rollback()
        self.assertEqual(self.outbox.audit_all()["event_count"],0)

    def test_tampered_signed_event_is_detected_before_any_plugin_observation(self):
        with sqlite3.connect(str(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.append(db)
        with sqlite3.connect(str(self.path)) as db:
            db.execute(
                "UPDATE v10_extension_events SET payload_sha256=? WHERE seq=1",
                ("f"*64,),
            )
        with self.assertRaises(CoreV10EventOutboxDenied):
            self.outbox.audit_all()

    def test_wrong_host_hmac_key_is_refused_even_for_empty_database(self):
        with self.assertRaises(CoreV10EventOutboxDenied):
            self.open(key=b"Q"*32)
        self.assertEqual(self.outbox.audit_all()["event_count"],0)

    def test_private_inode_symlink_and_restart_with_exact_host_key(self):
        self.assertEqual(self.open().audit_all()["event_count"],0)
        os.chmod(self.path,0o644)
        with self.assertRaises(CoreV10EventOutboxDenied):
            self.open()
        os.chmod(self.path,0o600)
        previous=self.root/"previous.db"
        self.path.rename(previous)
        self.path.symlink_to(previous)
        with self.assertRaises(CoreV10EventOutboxDenied):
            self.open()

    def test_no_default_enable_no_implicit_sender_and_no_source_imports(self):
        with patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"0"}):
            with self.assertRaises(CoreV10EventOutboxDenied):
                self.open()
        source=(Path(__file__).resolve().parents[1]/
                "src/postmaster/plugin_core_transactional_event_outbox_v10.py").read_text()
        for forbidden in (
            "import httpx","import requests","import subprocess",
            ".send_email(", ".process_once(", "plugin_run(",
            "import postmaster_plugin_",
        ):
            self.assertNotIn(forbidden,source)
        self.assertIn("append_under_domain_transaction(",source)
        self.assertIn("db.in_transaction",source)
        self.assertIn("automatic_dispatch_or_retry_allowed",source)


if __name__=="__main__":
    unittest.main()
