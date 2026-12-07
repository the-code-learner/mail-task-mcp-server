"""Never-send native Core email approval request boundary against real v9 mail.

MCP actors may PREPARE a bound draft revision for future human review.
They CANNOT approve, enqueue, deliver, retry, or override old v9 SMTP
quarantine. All request keys and message commitments are HMAC keyed by
the separate Core-only Fernet-derived private secret.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sqlite3
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,
)
from postmaster.v10_core_mail_send_review import NativeV10MailReviewDenied
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_migration_safety import verify_backup
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original v9 migration and private Core require nonroot")
class NativeV10NoTransportSendReviewTests(unittest.TestCase):
    def setUp(self):
        f=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.prepare_all()
        self.f=f
        self.private=f.original.root/"original-core-reviewed-no-send"
        self.private.mkdir(mode=0o700)

    def core(self,*,actor="original-owner",tenant="original-project",
             private:Path|None=None,operator=True):
        f=self.f
        return NativeV10Core(settings=NativeV10CoreSettings(
            mode="upgrade",
            staged=f.stage,candidate_environment=f.new_env,
            original_backup=f.original.backup,
            original_environment=f.old_env,
            rollback_rehearsal=f.rollback,
            pinned_manifest_sha256=f.original.pin,
            broker_db=(private or self.private)/"authority.sqlite",
            runtime_uid=os.geteuid(),
            tenant_id=tenant,principal_id=actor,
            operator_mail_metadata_allowed=operator,
        ))

    @staticmethod
    def draft(**patch):
        payload={
            "account_id":"migration-mail-account",
            "to":["receiver@example.test"],
            "cc":["copy@example.test"],
            "bcc":["hidden@example.test"],
            "subject":"Require real human to send",
            "text_body":"PRIVATE-REVIEW-CONTENT-NO-DELIVERY",
            "html_body":"<p>Host review, never SMTP</p>",
            "idempotency_key":"review-draft-create-original-key",
        }
        payload.update(patch)
        return payload

    def prepare_one(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft())
        request=core.mail_send_review.prepare(
            draft_id=draft["draft_id"],
            expected_draft_revision=1,
            idempotency_key="REVIEW-ONLY-CLIENT-SECRET-KEY-001",
        )
        return core,draft,request

    def test_prepare_is_original_actor_project_request_not_send_authorization(self):
        core,draft,review=self.prepare_one()
        self.assertEqual(review["draft_id"],draft["draft_id"])
        self.assertEqual(review["draft_revision"],1)
        self.assertEqual(review["review_state"],
                         "NEEDS_EXPLICIT_HUMAN_REVIEW_NOT_APPROVED")
        self.assertTrue(review["draft_revision_still_current"])
        self.assertTrue(review["requires_fresh_explicit_human_approval"])
        self.assertTrue(review["original_v9_scheduled_sends_quarantined"])
        self.assertTrue(review["recipient_policy_and_suppression_not_yet_rechecked"])
        self.assertFalse(review["approved_to_send"])
        self.assertFalse(review["smtp_send_possible"])
        self.assertFalse(review["automatic_replay_allowed"])
        self.assertFalse(review["live_cutover_authorized"])
        self.assertEqual(review["recipient_count"],3)
        self.assertEqual(len(review["message_commitment"]),64)
        self.assertEqual(len(review["mime_sha256"]),64)
        self.assertFalse(core.status()["mail_send_enabled"])
        self.assertTrue(core.status()["new_smtp_transport_disabled"])
        self.assertFalse(hasattr(core.mail_send_review,"approve"))
        self.assertFalse(hasattr(core.mail_send_review,"send"))
        self.assertTrue(verify_backup(self.f.original.backup)["ok"])

    def test_same_idempotency_retry_returns_exact_same_review_and_no_duplicates(self):
        core,draft,first=self.prepare_one()
        again=core.mail_send_review.prepare(
            draft_id=draft["draft_id"],expected_draft_revision=1,
            idempotency_key="REVIEW-ONLY-CLIENT-SECRET-KEY-001",
        )
        self.assertEqual(again["request_id"],first["request_id"])
        other_key=core.mail_send_review.prepare(
            draft_id=draft["draft_id"],expected_draft_revision=1,
            idempotency_key="SECOND-CALL-NEW-IDEMPOTENCY-KEY-002",
        )
        self.assertEqual(other_key["request_id"],first["request_id"])
        self.assertEqual(len(core.mail_send_review.list()["requests"]),1)
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_mail_send_review_requests"
            ).fetchone()[0],1)

    def test_private_core_db_contains_no_review_key_recipients_body_or_subject(self):
        core,draft,review=self.prepare_one()
        with sqlite3.connect(self.private/"authority.sqlite") as db:
            row=db.execute(
                "SELECT idempotency_digest,message_commitment,"
                "preview_mime_sha256,state "
                "FROM v10_mail_send_review_requests"
            ).fetchone()
            self.assertEqual(len(row[0]),64)
            self.assertEqual(len(row[1]),64)
            self.assertEqual(len(row[2]),64)
        raw=(self.private/"authority.sqlite").read_bytes()
        for private in (
            b"REVIEW-ONLY-CLIENT-SECRET-KEY-001",
            b"PRIVATE-REVIEW-CONTENT-NO-DELIVERY",
            b"hidden@example.test",
            b"receiver@example.test",
        ):
            self.assertNotIn(private,raw)
        self.assertFalse(review["approved_to_send"])

    def test_revise_makes_prepared_request_obsolete_and_new_revision_needs_new_review(self):
        core,draft,original=self.prepare_one()
        core.mail_drafts.revise(
            draft_id=draft["draft_id"],expected_revision=1,
            **{k:v for k,v in self.draft(
                subject="Human reviewed new version",
                text_body="New body requires NEW user review",
            ).items() if k!="idempotency_key"},
        )
        stale=core.mail_send_review.list()["requests"][0]
        self.assertFalse(stale["draft_revision_still_current"])
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=draft["draft_id"],
                expected_draft_revision=1,
                idempotency_key="REVIEW-ONLY-CLIENT-SECRET-KEY-001",
            )
        next_review=core.mail_send_review.prepare(
            draft_id=draft["draft_id"],expected_draft_revision=2,
            idempotency_key="REVIEW-ONLY-CLIENT-NEW-REVISION-KEY-002",
        )
        self.assertNotEqual(next_review["request_id"],original["request_id"])
        self.assertNotEqual(next_review["message_commitment"],
                            original["message_commitment"])
        self.assertFalse(next_review["approved_to_send"])
        self.assertEqual(len(core.mail_send_review.list()["requests"]),2)

    def test_cancel_is_atomic_and_reprepare_cannot_revive_old_intent(self):
        core,draft,original=self.prepare_one()
        cancelled=core.mail_send_review.cancel(
            request_id=original["request_id"],
        )
        self.assertEqual(cancelled["review_state"],"CANCELLED_NO_DELIVERY")
        self.assertFalse(cancelled["approved_to_send"])
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.cancel(request_id=original["request_id"])
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=draft["draft_id"],
                expected_draft_revision=1,
                idempotency_key="REVIEW-ONLY-CLIENT-SECRET-KEY-001",
            )
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=draft["draft_id"],
                expected_draft_revision=1,
                idempotency_key="NEW-KEY-STILL-CANCELLED-003",
            )
        self.assertFalse(core.mail_send_review.list()["requests"][0]["approved_to_send"])

    def test_actor_project_fence_denies_other_draft_and_review(self):
        core,draft,original=self.prepare_one()
        for actor,tenant in (
            ("other-owner","original-project"),
            ("original-owner","another-project"),
        ):
            with self.subTest(actor=actor,tenant=tenant):
                foreign=self.core(actor=actor,tenant=tenant)
                self.assertEqual(foreign.mail_send_review.list()["requests"],[])
                with self.assertRaises(PermissionError):
                    foreign.mail_send_review.prepare(
                        draft_id=draft["draft_id"],
                        expected_draft_revision=1,
                        idempotency_key="FOREIGN-TRY-REVIEW-004",
                    )
                with self.assertRaises(NativeV10MailReviewDenied):
                    foreign.mail_send_review.cancel(
                        request_id=original["request_id"],
                    )

    def test_key_reuse_for_different_draft_never_creates_second_send_review(self):
        core,draft,original=self.prepare_one()
        different=core.mail_drafts.create(**self.draft(
            subject="Totally different email",
            idempotency_key="different-draft-create-key-002",
        ))
        with self.assertRaises(NativeV10MailReviewDenied):
            core.mail_send_review.prepare(
                draft_id=different["draft_id"],
                expected_draft_revision=1,
                idempotency_key="REVIEW-ONLY-CLIENT-SECRET-KEY-001",
            )
        self.assertEqual(len(core.mail_send_review.list()["requests"]),1)

    def test_send_review_survives_separate_pinned_private_core_backup_and_reboot(self):
        core,draft,original=self.prepare_one()
        snapshot=self.f.original.root/"review-only-private-state-snapshot"
        destination=self.f.original.root/"review-only-private-restore"
        pin=create_private_snapshot(
            source_core=self.private,destination=snapshot,
            stopped_confirmed=True,
        )["manifest_sha256"]
        result=restore_private_core_copy(
            snapshot=snapshot,pinned_manifest_sha256=pin,
            destination=destination,
        )
        self.assertTrue(result["ok"])
        recovered=self.core(private=destination)
        requests=recovered.mail_send_review.list()["requests"]
        self.assertEqual(len(requests),1)
        self.assertEqual(requests[0]["request_id"],original["request_id"])
        self.assertEqual(requests[0]["message_commitment"],
                         original["message_commitment"])
        self.assertFalse(requests[0]["approved_to_send"])
        repeated=recovered.mail_send_review.prepare(
            draft_id=draft["draft_id"],expected_draft_revision=1,
            idempotency_key="REVIEW-ONLY-CLIENT-SECRET-KEY-001",
        )
        self.assertEqual(repeated["request_id"],original["request_id"])
        self.assertFalse(recovered.status()["mail_send_enabled"])

    def test_disabled_operator_mode_never_registers_send_review_service(self):
        core=self.core(operator=False)
        self.assertIsNone(core.mail_drafts)
        self.assertIsNone(core.mail_send_review)
        self.assertFalse(core.status()["mail_send_enabled"])

    def test_bad_parameters_hard_deny_without_creating_review(self):
        core=self.core()
        draft=core.mail_drafts.create(**self.draft())
        kwargs={
            "draft_id":draft["draft_id"],
            "expected_draft_revision":1,
            "idempotency_key":"VALID-BUT-NOT-USED-REVIEW-KEY-123",
        }
        for patch in (
            {"draft_id":"../../etc/passwd"},
            {"expected_draft_revision":0},
            {"expected_draft_revision":True},
            {"expected_draft_revision":2},
            {"idempotency_key":"x"},
            {"idempotency_key":"a\nb"},
        ):
            with self.subTest(patch=patch):
                with self.assertRaises(NativeV10MailReviewDenied):
                    core.mail_send_review.prepare(**(kwargs|patch))
        self.assertEqual(core.mail_send_review.list()["requests"],[])

    def test_actual_sdk_mcp_prepare_list_cancel_without_approval_or_send_tool(self):
        from mcp import ClientSession,StdioServerParameters
        from mcp.client.stdio import stdio_client
        created=self.core().mail_drafts.create(**self.draft())
        args=[
            "-m","postmaster.v10_core_standalone","--upgrade",
            "--stage",str(self.f.stage),
            "--candidate-env",str(self.f.new_env),
            "--broker-db",str(self.private/"authority.sqlite"),
            "--runtime-uid",str(os.geteuid()),
            "--tenant","original-project",
            "--principal","original-owner",
            "--backup",str(self.f.original.backup),
            "--manifest-sha256",self.f.original.pin,
            "--old-private-env",str(self.f.old_env),
            "--rollback-rehearsal",str(self.f.rollback),
            "--operator-mail-metadata","--stdio",
        ]
        params=StdioServerParameters(
            command=sys.executable,args=args,
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )
        def unpack(result):
            self.assertFalse(result.is_error)
            return json.loads(next(
                x.text for x in result.content
                if getattr(x,"type","")=="text"
            ))
        async def run():
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    names={x.name for x in (await session.list_tools()).tools}
                    self.assertIn("postmaster_mail_send_review_prepare",names)
                    self.assertIn("postmaster_mail_send_review_list",names)
                    self.assertIn("postmaster_mail_send_review_cancel",names)
                    self.assertNotIn("postmaster_mail_send_approve",names)
                    self.assertNotIn("postmaster_send_email",names)
                    self.assertIn("postmaster_mail_suppression_check",names)
                    self.assertEqual(len(names),24)
                    prepared=unpack(await session.call_tool(
                        "postmaster_mail_send_review_prepare",
                        arguments={
                            "draft_id":created["draft_id"],
                            "expected_draft_revision":1,
                            "idempotency_key":"SDK-REVIEW-ONLY-REQUEST-KEY-123",
                        },
                    ))
                    self.assertFalse(prepared["approved_to_send"])
                    self.assertFalse(prepared["smtp_send_possible"])
                    listing=unpack(await session.call_tool(
                        "postmaster_mail_send_review_list",arguments={},
                    ))
                    self.assertEqual(len(listing["requests"]),1)
                    self.assertEqual(listing["requests"][0]["request_id"],
                                     prepared["request_id"])
                    cancelled=unpack(await session.call_tool(
                        "postmaster_mail_send_review_cancel",
                        arguments={"request_id":prepared["request_id"]},
                    ))
                    self.assertEqual(cancelled["review_state"],
                                     "CANCELLED_NO_DELIVERY")
                    forbidden=await session.call_tool(
                        "postmaster_mail_send_review_prepare",
                        arguments={
                            "draft_id":created["draft_id"],
                            "expected_draft_revision":1,
                            "idempotency_key":"SDK-REVIEW-ONLY-REQUEST-KEY-123",
                        },
                    )
                    self.assertTrue(forbidden.is_error)
        asyncio.run(run())


if __name__=="__main__":
    unittest.main()
