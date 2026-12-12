"""Actual live original ScheduledEmail/Analytics/Mail + signed Core candidate.

No real network sockets, SMTP attempts or v9 disks: original v9 writers
produce ONLY disposable fixture data. The readiness verifier uses the
three separately host-pinned frozen DBs + both private original keys and
WAL-aware online backup of the REAL in-process service objects. The actual
Starlette/Access/real FastMCP app refuses every dangerous mutation.
"""
from __future__ import annotations

import asyncio
from contextlib import closing
from datetime import datetime,timedelta,timezone
import hashlib
from pathlib import Path
import sqlite3
import threading
import unittest
from unittest.mock import patch

from postmaster.core_v10_live_operational_readiness import (
    CoreV10LiveOperationalReadiness,
    CoreV10OperationalReadinessDenied,
)
from postmaster.core_v10_live_readiness import CoreV10LiveReadinessDenied
from postmaster.scheduler_engine import SchedulerEngine,SchedulerSettings
from postmaster.scheduled_email_v98919 import ScheduledEmailService
from postmaster.link_tracking import LinkTrackingStore
from postmaster.generic_tracking_v983 import GenericTrackedLinkStoreV983

import test_v10_core_candidate_mail_identity_parity as legacy_mail
import test_v10_core_live_knowledge_readiness as actual_knowledge


class RealSevenOrEightServiceCoreOperationalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        actual_knowledge.RealKnowledgeAndCoreAccessTests.setUpClass()

    def setUp(self):
        knowledge=actual_knowledge.RealKnowledgeAndCoreAccessTests(
            "test_real_fifth_service_starts_with_exact_original_memory_skill_and_scope"
        )
        knowledge.setUp()
        self.knowledge=knowledge
        self.addCleanup(knowledge.doCleanups)
        old=legacy_mail.FourStoreOriginalAccountAndKeys(
            "test_exact_four_store_copy_preserves_historic_disabled_and_default"
        )
        old.setUp()
        self.old=old
        self.addCleanup(old.doCleanups)
        self.three=old.three
        self.original_src=self.three.root/"original-live-fixture"
        self.scheduler=SchedulerEngine(SchedulerSettings(
            db_path=str(self.original_src/"scheduler.db"),
            seed_tinkerer_project=False,seed_tinkerer_profile=False,
        ))
        self.client=self.three.mail
        self.service=ScheduledEmailService(
            self.scheduler,lambda _ : self.client,
        )
        self.analytics=self.three.analytics
        self.links=LinkTrackingStore(self.analytics)
        self.generic=GenericTrackedLinkStoreV983(
            self.analytics,file_store_provider=lambda:self.three.live_files,
        )
        self.accounts=old.live
        self.op=self.make_policy()
        self._use_policy(self.op)
        self.headers=knowledge.headers

    def make_policy(self,**changes):
        args={
            "scheduler":self.scheduler,
            "scheduled_email":self.service,
            "analytics":self.analytics,
            "link_tracking":self.links,
            "generic_tracking":self.generic,
            "mail_accounts":self.accounts,
            "original_databases":{
                name:self.old.original[name]
                for name in ("scheduler","tracking","mail_accounts")
            },
            "expected_original_database_sha256":{
                name:self.old.pins[name]
                for name in ("scheduler","tracking","mail_accounts")
            },
            "original_keys":self.old.original_keys,
            "expected_original_key_sha256":self.old.key_pins,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return CoreV10LiveOperationalReadiness(**args)

    def _use_policy(self,operational):
        outer=self.knowledge.original.original
        policy=outer.new_policy(
            verified_broker_by_host=self.knowledge.original.broker_policy,
            verified_knowledge_by_host=self.knowledge.knowledge_policy,
            verified_operational_by_host=operational,
        )
        outer.policy=policy
        outer.app=outer.app_with(policy)
        self.policy=policy
        self.app=outer.app

    def visit(self,fn):
        return self.knowledge.original.original.run_http(fn)

    @staticmethod
    def mutate(path,sql,args=()):
        with closing(sqlite3.connect(path)) as db:
            db.execute(sql,args)
            db.commit()

    def test_exact_eight_service_actual_core_and_readonly_mcp(self):
        async def run(client):
            receipt=self.app.state.v10_core_live_readiness_receipt
            self.assertTrue(self.policy.active)
            self.assertEqual(receipt.service_count,8)
            self.assertTrue(receipt.real_knowledge_verified)
            self.assertTrue(receipt.real_core_broker_verified)
            self.assertTrue(receipt.real_scheduler_mail_tracking_verified)
            self.assertEqual(receipt.original_scheduler_jobs,1)
            self.assertEqual(receipt.original_tracking_deliveries,1)
            self.assertEqual(receipt.original_mail_accounts,2)
            self.assertEqual(receipt.original_pending_smtp_send_bindings,1)
            self.assertEqual(len(receipt.original_operational_evidence_sha256),64)
            self.assertFalse(receipt.smtp_or_plugin_execution_verified)
            self.assertFalse(receipt.production_ready)
            self.assertNotIn("private-fixture-smtp",repr(receipt))
            self.assertNotIn("person@example.test",repr(receipt))
            browser=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(browser.status_code,200)
            listing=await client.post(
                "/mcp",headers=self.headers,json={
                    "jsonrpc":"2.0","id":13,"method":"tools/call",
                    "params":{"name":"v10_core_files",
                              "arguments":{"action":"list"}},
                },
            )
            self.assertEqual(listing.status_code,200,listing.text[:500])
        self.visit(run)
        self.assertEqual(self.client.send_calls,0)
        self.assertIsNone(self.service._thread)
        self.assertIsNone(self.scheduler._thread)

    def test_legacy_original_sources_and_mail_keys_unmodified_by_repeated_probes(self):
        originals={
            name:hashlib.sha256(self.old.original[name].read_bytes()).hexdigest()
            for name in ("scheduler","tracking","mail_accounts")
        }
        key_bytes={
            name:path.read_bytes() for name,path in self.old.original_keys.items()
        }
        before={
            name:hashlib.sha256(path.read_bytes()).hexdigest()
            for name,path in self.op._paths.items()
        }
        a=self.op.verify_by_host()
        b=self.op.verify_by_host()
        self.assertEqual(a,b)
        self.assertEqual(a.verified_services,3)
        self.assertEqual(a.original_pending_smtp_send_bindings,1)
        self.assertFalse(a.smtp_or_imap_connections_attempted)
        for name,path in self.old.original.items():
            if name in originals:
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),originals[name])
        for name,path in self.old.original_keys.items():
            self.assertEqual(path.read_bytes(),key_bytes[name])
        for name,path in self.op._paths.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),before[name])
        self.assertEqual(self.client.send_calls,0)

    def test_never_invokes_actual_mail_sender_or_event_recording_callbacks(self):
        # The existence of real legacy Python method objects does not
        # authorize the diagnostic to invoke them, even for health.
        with patch.object(self.service,"process_once",
                          side_effect=AssertionError("SMTP claim")) as claim, \
             patch.object(self.analytics,"record_open",
                          side_effect=AssertionError("tracking open")) as opened, \
             patch.object(self.links,"record_click",
                          side_effect=AssertionError("tracking click")) as clicked, \
             patch.object(self.client,"send_email",
                          side_effect=AssertionError("SMTP sent")) as sent:
            self.assertTrue(self.op.verify_by_host().read_only_scheduler_registry)
            claim.assert_not_called()
            opened.assert_not_called()
            clicked.assert_not_called()
            sent.assert_not_called()

    def test_real_scheduled_email_worker_thread_even_unstarted_denied(self):
        self.service._thread=threading.Thread(target=lambda:None)
        with self.assertRaisesRegex(CoreV10OperationalReadinessDenied,"worker"):
            self.op.verify_by_host()
        self.service._thread=None

    def test_real_scheduler_worker_thread_even_unstarted_denied(self):
        self.scheduler._thread=threading.Thread(target=lambda:None)
        with self.assertRaisesRegex(CoreV10OperationalReadinessDenied,"worker"):
            self.op.verify_by_host()
        self.scheduler._thread=None

    def test_scheduler_unsafe_sending_status_revokes_actual_http(self):
        async def run(client):
            first=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(first.status_code,200)
            self.mutate(
                self.op._paths["scheduler"],
                "UPDATE jobs SET status='sending' WHERE id=?",
                (self.three.mail_job["id"],),
            )
            response=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(response.status_code,503)
            self.assertFalse(self.policy.active)
            again=await client.post("/mcp",headers=self.headers,json={
                "jsonrpc":"2.0","id":1,"method":"tools/list",
            })
            self.assertEqual(again.status_code,503)
        self.visit(run)
        self.assertEqual(self.client.send_calls,0)

    def test_scheduled_mail_claim_and_requeue_denied_no_retry(self):
        self.mutate(
            self.op._paths["scheduler"],
            "INSERT INTO job_history(job_id,event_type,result_json,occurred_at_utc)"
            " VALUES (?,?,?,?)",
            (self.three.mail_job["id"],"email_send_claimed","{}",
             datetime.now(timezone.utc).isoformat()),
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()
        self.assertEqual(self.client.send_calls,0)

    def test_scheduler_idempotency_payload_changed_denied(self):
        self.mutate(
            self.op._paths["scheduler"],
            "UPDATE jobs SET payload_json='{}' WHERE id=?",
            (self.three.mail_job["id"],),
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_original_project_scope_changed_denies_worker_claim(self):
        self.mutate(
            self.op._paths["scheduler"],
            "UPDATE projects SET name='Forger changed project name'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_due_scheduled_smtp_job_denied_but_never_sent(self):
        self.mutate(
            self.op._paths["scheduler"],
            "UPDATE jobs SET next_run_utc=? WHERE id=?",
            ((datetime.now(timezone.utc)-timedelta(days=1)).isoformat(),
             self.three.mail_job["id"]),
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()
        self.assertEqual(self.client.send_calls,0)

    def test_tracking_new_unmatched_open_denies_instead_of_reporting_kpi(self):
        self.mutate(
            self.op._paths["tracking"],
            "UPDATE tracking_deliveries SET open_count=999",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_tracking_click_cross_account_denied(self):
        self.mutate(
            self.op._paths["tracking"],
            "UPDATE tracking_clicks SET account_id='wrong-account'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_tracking_original_click_or_campaign_deleted_denied(self):
        self.mutate(
            self.op._paths["tracking"],
            "DELETE FROM tracking_clicks",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_generic_tracked_file_capability_changed_denies(self):
        self.mutate(
            self.op._paths["tracking"],
            "UPDATE generic_tracking_links SET stored_file_sha256=? "
            "WHERE target_type='stored_file'",
            ("f"*64,),
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_original_disabled_account_must_survive_when_no_longer_selectable(self):
        self.mutate(
            self.op._paths["mail_accounts"],
            "DELETE FROM mail_accounts WHERE id='archived'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_default_account_replaced_without_changing_ciphertext_denied(self):
        self.mutate(
            self.op._paths["mail_accounts"],
            "UPDATE mail_accounts SET is_default=0 WHERE id='fixture'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_original_future_mail_sender_account_disabled_denied(self):
        self.mutate(
            self.op._paths["mail_accounts"],
            "UPDATE mail_accounts SET enabled=0 WHERE id='fixture'",
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_ciphertext_that_is_valid_but_different_still_fails_strict_parity(self):
        altered=self.accounts._fernet.encrypt(b"new-but-valid-password").decode("ascii")
        self.mutate(
            self.op._paths["mail_accounts"],
            "UPDATE mail_accounts SET smtp_password_enc=? WHERE id='fixture'",
            (altered,),
        )
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_runtime_fernet_memory_key_replacement_fails_real_decrypt(self):
        from cryptography.fernet import Fernet
        self.accounts._fernet=Fernet(Fernet.generate_key())
        with self.assertRaises(Exception):
            self.op.verify_by_host()

    def test_wrong_live_fernet_key_file_rejected_even_with_untouched_db(self):
        from cryptography.fernet import Fernet
        k=self.op._live_keys["mail_accounts"]
        k.write_bytes(Fernet.generate_key()+b"\n")
        k.chmod(0o600)
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_tracking_raw_key_rotation_and_effective_hmac_mismatch_denied(self):
        self.analytics._fingerprint_key=b"forged"*8
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_original_frozen_database_tamper_cannot_be_self_pinned_from_target(self):
        self.old.original["scheduler"].write_bytes(b"malicious overwritten source")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_original_frozen_private_key_tamper_denied(self):
        key=self.old.original_keys["tracking"]
        key.write_bytes(b"r"*32)
        key.chmod(0o600)
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_incomplete_original_source_wal_sidecar_denied(self):
        original=self.old.original["tracking"]
        original.with_name(original.name+"-wal").write_bytes(b"uncommitted")
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.op.verify_by_host()

    def test_cross_paired_unrelated_analytics_and_link_store_denied(self):
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.make_policy(link_tracking=object())

    def test_no_original_scheduler_db_as_live_source_alias(self):
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.make_policy(
                original_databases={
                    **self.op._original,
                    "scheduler":self.op._paths["scheduler"],
                },
            )

    def test_original_scheduler_receipt_never_claims_smtp_ready(self):
        report=self.op.verify_by_host()
        self.assertTrue(report.exact_original_crypto_keys)
        self.assertTrue(report.tracking_http_callbacks_not_exercised)
        self.assertFalse(report.smtp_or_imap_connections_attempted)
        self.assertFalse(report.production_ready)
        for private in (
            "person@example.test","archived@example.test",
            "private-fixture-smtp-STRONG-never-expose",
            "Original SMTP never used",
        ):
            self.assertNotIn(private,repr(report))

    def test_bad_guest_rpc_tools_call_cannot_authorize_email_or_tracking(self):
        async def run(client):
            for action in ("send_email","record_open","record_click","run_due_job",
                           "import_attached","delete"):
                response=await client.post("/mcp",headers=self.headers,json={
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{
                        "name":"v10_core_files",
                        "arguments":{"action":action,
                                     "expected_original_database_sha256":"0"*64},
                    },
                })
                self.assertEqual(response.status_code,403)
            self.assertEqual(self.client.send_calls,0)
            self.assertTrue(self.policy.active)
        self.visit(run)

    def test_previous_five_service_receipt_no_false_operational_health(self):
        outer=self.knowledge.original.original
        plain=outer.new_policy(
            verified_broker_by_host=self.knowledge.original.broker_policy,
            verified_knowledge_by_host=self.knowledge.knowledge_policy,
        )
        app=outer.app_with(plain)
        async def run():
            async with app.router.lifespan_context(app):
                receipt=app.state.v10_core_live_readiness_receipt
                self.assertEqual(receipt.service_count,5)
                self.assertFalse(receipt.real_scheduler_mail_tracking_verified)
                self.assertIsNone(receipt.original_operational_evidence_sha256)
                self.assertFalse(receipt.production_ready)
        asyncio.run(run())

    def test_bounded_live_memory_copy_does_not_claim_partial_health(self):
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.make_policy(max_db_bytes=256).verify_by_host()
        with self.assertRaises(CoreV10OperationalReadinessDenied):
            self.make_policy(max_rows=5).verify_by_host()


if __name__=="__main__":
    unittest.main()
