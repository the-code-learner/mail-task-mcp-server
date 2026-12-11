"""Real ORIGINAL v9 SMTP suppression/DSN/attempt and Core9 read-only admission.

Only disposable original source and independent frozen source SQLite copies.
Legacy ReliabilityStore is actually constructed by the TEST ONLY; the
production verifier never migrates, sends email, processes inbound IMAP,
records a click/open, unsuppresses or schedules an SMTP attempt.
"""
from __future__ import annotations

import asyncio
from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from postmaster.delivery_reliability import ReliabilityStore
from postmaster.core_candidate_reliability_probe_v10 import (
    audit_original_frozen_reliability_v10,
)
from postmaster.core_candidate_operational_probes_v10 import (
    FrozenOperationalStateDenied,
)
from postmaster.core_v10_live_operational_readiness import (
    CoreV10LiveOperationalReadiness,
    CoreV10OperationalReadinessDenied,
)

import test_v10_core_live_operational_readiness as actual_live
from test_v10_core_candidate_copy_parity import _snapshot


class OriginalNineServiceDeliveryReliabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        actual_live.RealSevenOrEightServiceCoreOperationalTests.setUpClass()

    def setUp(self):
        old=actual_live.RealSevenOrEightServiceCoreOperationalTests(
            "test_exact_eight_service_actual_core_and_readonly_mcp"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.live_tracking=Path(old.analytics.db_path)
        self.reliability=ReliabilityStore(db_path=str(self.live_tracking))
        self.reliability.suppress(
            "unsubscribed.person@example.test",
            reason="unsubscribe",source="v9-original-unsubscribe",
        )
        self.reliability.suppress(
            "manual.person@example.test",
            reason="manual",source="v9-webgui",
        )
        self.reliability.unsuppress(
            "manual.person@example.test",source="v9-webgui",
        )
        # The analytics Connection context manager does NOT close its
        # handle. Close this test-owned live original selector explicitly
        # BEFORE pinning source bytes; otherwise a later GC checkpoint
        # can mutate analytics.db during supposedly read-only audits.
        with closing(old.analytics._connect()) as db:
            row=db.execute(
                "SELECT id,account_id,recipient FROM tracking_deliveries LIMIT 1"
            ).fetchone()
            self.delivery_id=row["id"]
            self.delivery_account=row["account_id"]
            self.delivery_recipient=row["recipient"]
        self.reliability.record_bounce(
            recipient=self.delivery_recipient,
            classification="mailbox_full",
            delivery_id=self.delivery_id,status="4.2.2",
            diagnostic="original synthetic test only",
            confidence="medium",
        )
        self.reliability.record_attempt(
            operation_id="original-operation-already-sent",
            delivery_id=self.delivery_id,account_id=self.delivery_account,
            recipient=self.delivery_recipient,
            attempt_number=1,state="sent",
            message_id="<original-sent@example.test>",
            idempotency_key="original-at-most-once-key",
        )
        self.original_tracking=old.old.original["tracking"]
        _snapshot(self.live_tracking,self.original_tracking)
        old.old.pins["tracking"]=hashlib.sha256(
            self.original_tracking.read_bytes()
        ).hexdigest()
        self.operational=old.make_policy(reliability=self.reliability)
        old._use_policy(self.operational)
        self.app=old.app
        self.policy=old.policy
        self.headers=old.headers
        self.original=self.source_audit()

    @staticmethod
    def mutate(path,sql,args=()):
        with closing(sqlite3.connect(path)) as db:
            db.execute(sql,args)
            db.commit()

    def visit(self,fn):
        return self.old.visit(fn)

    def source_audit(self):
        return audit_original_frozen_reliability_v10(
            database=self.original_tracking,
        )

    def live_snapshot(self):
        return self.operational.verify_by_host()

    def test_exact_ninth_real_service_and_signed_core_mcp_remains_read_only(self):
        async def run(client):
            receipt=self.app.state.v10_core_live_readiness_receipt
            self.assertEqual(receipt.service_count,9)
            self.assertTrue(receipt.real_delivery_reliability_verified)
            self.assertTrue(receipt.real_scheduler_mail_tracking_verified)
            self.assertTrue(receipt.real_core_broker_verified)
            self.assertTrue(receipt.real_knowledge_verified)
            self.assertEqual(receipt.original_active_recipient_suppressions,1)
            self.assertEqual(receipt.original_suppression_history_events,3)
            self.assertEqual(receipt.original_sent_attempt_rows,1)
            self.assertFalse(receipt.smtp_or_plugin_execution_verified)
            self.assertFalse(receipt.production_ready)
            self.assertNotIn("unsubscribed.person@example.test",repr(receipt))
            files=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(files.status_code,200)
            listing=await client.post("/mcp",headers=self.headers,json={
                "jsonrpc":"2.0","id":9,"method":"tools/call",
                "params":{
                    "name":"v10_core_files","arguments":{"action":"list"}
                },
            })
            self.assertEqual(listing.status_code,200,listing.text[:400])
        self.visit(run)
        self.assertEqual(self.old.client.send_calls,0)
        self.assertIsNone(self.old.service._thread)
        self.assertIsNone(self.old.scheduler._thread)

    def test_real_original_suppression_api_blocks_unsubscribe_but_not_manual_undo_or_soft_bounce(self):
        result=self.reliability.blocked_recipients([
            "unsubscribed.person@example.test",
            "manual.person@example.test",self.delivery_recipient,
        ])
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]["reason"],"unsubscribe")
        self.assertTrue(result[0]["active"])
        self.assertEqual(
            self.reliability.get_suppression("manual.person@example.test")["active"],
            False,
        )
        self.assertEqual(self.source_audit(),self.original)

    def test_original_suppression_and_smtp_attempt_history_is_pinned_without_plaintext(self):
        counts=dict(self.original.record_counts)
        self.assertEqual(self.original.service,"reliability")
        self.assertEqual(counts["recipient_suppressions"],3)
        self.assertEqual(counts["suppression_events"],3)
        self.assertEqual(counts["delivery_attempts"],1)
        self.assertEqual(counts["conversation_events"],1)
        self.assertEqual(counts["active_recipient_suppressions"],1)
        self.assertEqual(counts["original_sent_attempts"],1)
        self.assertNotIn("unsubscribed.person@example.test",repr(self.original))
        self.assertEqual(len(self.original.evidence_sha256),64)
        self.assertTrue(self.original.synthetic_offline_only)

    def test_immutable_source_and_runtime_real_service_remain_unchanged_after_repeated_audit(self):
        frozen=self.original_tracking.read_bytes()
        before=hashlib.sha256(self.live_tracking.read_bytes()).hexdigest()
        result1=self.live_snapshot()
        result2=self.live_snapshot()
        self.assertEqual(result1,result2)
        self.assertEqual(result1.verified_services,4)
        self.assertTrue(result1.real_delivery_reliability_verified)
        self.assertEqual(result1.original_active_recipient_suppressions,1)
        self.assertEqual(result1.original_sent_attempt_rows,1)
        self.assertFalse(result1.production_ready)
        self.assertEqual(self.original_tracking.read_bytes(),frozen)
        self.assertEqual(
            hashlib.sha256(self.live_tracking.read_bytes()).hexdigest(),before
        )
        self.assertEqual(self.old.client.send_calls,0)

    def test_original_unsubscribe_suppression_cannot_be_disabled_after_core_started(self):
        async def run(client):
            self.mutate(
                self.live_tracking,
                "UPDATE recipient_suppressions SET active=0 "
                "WHERE recipient='unsubscribed.person@example.test'",
            )
            denied=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(denied.status_code,503)
            self.assertFalse(self.policy.active)
            after=await client.post("/mcp",headers=self.headers,json={
                "jsonrpc":"2.0","id":1,"method":"tools/list",
            })
            self.assertEqual(after.status_code,503)
        self.visit(run)
        self.assertEqual(self.old.client.send_calls,0)

    def test_original_unsubscribe_reason_tampering_denied(self):
        self.mutate(
            self.live_tracking,
            "UPDATE recipient_suppressions SET reason='manual' "
            "WHERE reason='unsubscribe'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_automatic_unsubscribe_reactivation_without_ledger_denied(self):
        self.mutate(
            self.live_tracking,
            "UPDATE recipient_suppressions SET active=1 "
            "WHERE recipient='manual.person@example.test'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_erased_original_suppress_audit_event_denied(self):
        self.mutate(
            self.live_tracking,
            "DELETE FROM suppression_events "
            "WHERE recipient='unsubscribed.person@example.test'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_erased_original_manual_unsuppress_audit_event_denied(self):
        self.mutate(
            self.live_tracking,
            "DELETE FROM suppression_events WHERE action='unsuppress'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_duplicate_sent_smtp_delivery_identity_denied(self):
        self.mutate(
            self.live_tracking,
            """
            INSERT INTO delivery_attempts(
                operation_id,delivery_id,account_id,recipient,
                attempt_number,state,message_id,idempotency_key,started_at
            )
            SELECT operation_id,delivery_id,account_id,recipient,
                   attempt_number+1,state,message_id,idempotency_key,started_at
            FROM delivery_attempts WHERE state='sent'
            """,
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()
        self.assertEqual(self.old.client.send_calls,0)

    def test_original_sent_attempt_row_deletion_denied(self):
        self.mutate(self.live_tracking,"DELETE FROM delivery_attempts WHERE state='sent'")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_original_sent_attempt_becomes_retrying_denied(self):
        self.mutate(
            self.live_tracking,
            "UPDATE delivery_attempts SET state='retrying' WHERE state='sent'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_invalid_zero_smtp_attempt_number_denied(self):
        self.mutate(self.live_tracking,"UPDATE delivery_attempts SET attempt_number=0")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_original_delivery_attempt_operation_id_lost_denied(self):
        self.mutate(self.live_tracking,"UPDATE delivery_attempts SET operation_id=''")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_soft_bounce_counter_negative_cannot_be_accepted(self):
        self.mutate(self.live_tracking,"UPDATE recipient_suppressions SET soft_bounce_count=-1")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_original_conversation_dsn_observation_json_malformed_denied(self):
        self.mutate(self.live_tracking,"UPDATE conversation_events SET observed='not-json'")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_original_mail_delivery_semantic_summary_missing_denied(self):
        self.mutate(
            self.live_tracking,
            "UPDATE tracking_deliveries SET attempt_count=-1",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_broken_original_versioned_reliability_schema_denied(self):
        self.mutate(self.live_tracking,"DROP TABLE suppression_events")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_wrong_trusted_original_source_pin_denied_before_runtime_acceptance(self):
        self.operational._db_pins["tracking"]="0"*64
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.live_snapshot()

    def test_real_reliability_store_from_other_sqlite_instance_denied(self):
        unrelated=Path(self.old.three.root)/"other-reliability.db"
        separate=ReliabilityStore(db_path=str(unrelated))
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.old.make_policy(reliability=separate)

    def test_runtime_reliability_object_rebound_after_startup_revokes(self):
        async def run(client):
            self.reliability.db_path=str(Path(self.old.three.root)/"forged-reliability.db")
            result=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(result.status_code,503)
            self.assertFalse(self.policy.active)
        self.visit(run)

    def test_guest_mcp_cannot_unsuppress_or_mark_duplicate_smtp_sent(self):
        async def run(client):
            for action in ("unsuppress","retry_sent","record_bounce","mark_sent"):
                result=await client.post("/mcp",headers=self.headers,json={
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":"v10_core_files",
                              "arguments":{"action":action,
                                           "recipient":"unsubscribed.person@example.test"}},
                })
                self.assertEqual(result.status_code,403)
            self.assertEqual(self.old.client.send_calls,0)
            self.assertTrue(self.policy.active)
        self.visit(run)

    def test_verifier_never_calls_original_smtp_or_suppression_mutation_api(self):
        with patch.object(self.old.client,"send_email",
                          side_effect=AssertionError("SMTP send")) as send, \
             patch.object(self.reliability,"unsuppress",
                          side_effect=AssertionError("consent changed")) as undo, \
             patch.object(self.reliability,"record_bounce",
                          side_effect=AssertionError("DSN auto parsed")) as bounce, \
             patch.object(self.reliability,"record_attempt",
                          side_effect=AssertionError("SMTP attempt written")) as attempt:
            self.assertTrue(self.live_snapshot().real_delivery_reliability_verified)
            send.assert_not_called()
            undo.assert_not_called()
            bounce.assert_not_called()
            attempt.assert_not_called()

    def test_old_eight_group_receipt_without_reliability_must_not_fake_ninth(self):
        old=self.old
        without=old.make_policy()
        old._use_policy(without)
        app=old.app
        async def run():
            async with app.router.lifespan_context(app):
                receipt=app.state.v10_core_live_readiness_receipt
                self.assertEqual(receipt.service_count,8)
                self.assertFalse(receipt.real_delivery_reliability_verified)
                self.assertEqual(receipt.original_active_recipient_suppressions,0)
                self.assertFalse(receipt.production_ready)
        asyncio.run(run())

    def test_original_frozen_reliability_probe_requires_full_old_schema(self):
        missing=Path(self.old.three.root)/"incomplete-analytics.db"
        with closing(sqlite3.connect(missing)) as db:
            db.execute("CREATE TABLE recipient_suppressions(recipient TEXT)")
            db.commit()
        with self.assertRaises(FrozenOperationalStateDenied):
            audit_original_frozen_reliability_v10(database=missing)


if __name__=="__main__":
    unittest.main()
