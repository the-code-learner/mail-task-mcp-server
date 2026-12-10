"""ACTUAL first-party Cloudflare RS256 JWT -> original v9 owner -> SAME-WAL SMTP.

All tests run with real crypto and SQLite; mail transport is a fake client,
no external network, no user v9, no live Cloudflare or real credentials.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import os
import sqlite3
import threading
import unittest

from postmaster.scheduled_email_v98919 import ScheduledEmailService
from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10,V10SMTPHandoffDenied,
)
from postmaster.core_v10_scheduled_smtp_guard import (
    OriginalScheduledV10GuardedMailClientFactory,
)
from postmaster.core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,V10OwnerMailConsentDenied,
)
from test_v10_access_jwt_auth import CloudflareAccessJWTTests
from test_v10_actual_original_scheduled_mail_journal_dispatch import (
    OriginalV9ActuallyGuardedSchedulerSMTPTests,
)

_KEY=b"v10-offline-ci-owner-approval-key-32bytes-required"


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original owner HMAC and SQLite requires nonroot")
class RealRS256OwnerOriginalSMTPWALTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        CloudflareAccessJWTTests.setUpClass()

    def setUp(self):
        source=OriginalV9ActuallyGuardedSchedulerSMTPTests(
            "test_exact_original_process_once_commits_wal_before_fake_smtp_and_marks_accepted"
        )
        source.setUp()
        self.source=source
        self.addCleanup(source.doCleanups)
        auth=CloudflareAccessJWTTests(
            "test_valid_jwt_binds_verified_subject_and_idempotent_session"
        )
        auth.setUp()
        self.auth=auth
        self.addCleanup(auth.doCleanups)
        self.token=auth.sign()
        self.headers={"Cf-Access-Jwt-Assertion":self.token}
        verified=auth.verifier.verify(self.token)
        self.principal=verified.principal_id
        self.grant=source.grant
        self.registry=AuthenticatedOriginalMailOwnerConsentV10(
            journal=source.journal,
            access_bridge=auth.bridge,
            original_owner_for_verified_identity=lambda ctx:(
                self.grant.original_owner_id
                if ctx.caller.principal_id==self.principal else None
            ),
            host_hmac_key=_KEY,
            initialize_mode=True,explicit_development_opt_in=True,
        )
        self.factory=OriginalScheduledV10GuardedMailClientFactory(
            provider_factory=lambda _:source.client,
            journal=source.journal,
            original_grants={source.job:self.grant},
            # A bare Python boolean never grants SMTP once signed owner
            # mode is installed; only the real owner consent WAL authorizes.
            owner_authorization=lambda _:False,
            authenticated_owner_consent=self.registry,
            original_generation_sha256=source.generation,
            explicit_development_opt_in=True,
        )
        self.worker=ScheduledEmailService(source.scheduler,self.factory)

    def approve(self,**changes):
        kwargs={
            "headers":self.headers,
            "grant":self.grant,
            "verified_original_csrf":True,
            "owner_clicked_exact_send":True,
            "trusted_ui_event_id":"trustedOriginalBrowserAction42",
        }
        kwargs.update(changes)
        return self.registry.approve_from_signed_access(**kwargs)

    def revoke(self,**changes):
        kwargs={
            "headers":self.headers,
            "grant":self.grant,
            "verified_original_csrf":True,
            "owner_clicked_revoke":True,
        }
        kwargs.update(changes)
        return self.registry.revoke_from_signed_access(**kwargs)

    def test_real_signed_access_rs256_owner_grant_then_actual_old_process_once(self):
        receipt=self.approve()
        self.assertTrue(receipt.signed_access_jwt_verified_at_grant)
        self.assertTrue(receipt.confidential_hmac_sealed)
        self.assertFalse(receipt.production_ready)
        def fake_send(**kw):
            opened=DurableSMTPHandoffJournalV10(self.source.root)
            self.assertEqual(opened.read_original(
                original_job_id=self.source.job,
            ).state,"in_doubt")
            self.source.client.sent.append(kw)
            return {"ok":True,"sent":True}
        self.source.client.send_email=fake_send
        self.source.due()
        self.assertTrue(self.worker.process_once())
        self.assertEqual(self.source.status(),"completed")
        self.assertEqual(self.source.receipt().state,"accepted")
        self.assertEqual(len(self.source.client.sent),1)
        self.assertEqual(self.registry.audit_all(
            expected_source_manifest_sha256=self.source.old.pin
        )["approved"],1)
        self.assertFalse(self.worker.process_once())

    def test_existing_boolean_only_mail_arm_is_fenced_after_signed_mode_enabled(self):
        with self.assertRaises(V10SMTPHandoffDenied):
            self.source.journal.arm_before_any_transport(
                original_job_id=self.source.job,
                generation_sha256=self.source.generation,
                explicit_owner_send_authorized=True,
            )
        self.assertEqual(self.source.receipt().state,"held")
        self.assertEqual(self.source.client.sent,[])

    def test_missing_signed_owner_consent_prevents_actual_original_worker_transport(self):
        self.source.due()
        self.worker.process_once()
        self.assertEqual(self.source.status(),"failed")
        self.assertEqual(self.source.receipt().state,"held")
        self.assertEqual(self.source.client.sent,[])

    def test_explicit_revocation_at_rest_prevents_actual_scheduled_mail_send(self):
        self.approve()
        revoked=self.revoke()
        self.assertEqual(revoked.grant_status,"revoked")
        self.assertEqual(revoked.owner_grant_revision,2)
        self.source.due()
        self.worker.process_once()
        self.assertEqual(self.source.status(),"failed")
        self.assertEqual(self.source.receipt().state,"held")
        self.assertEqual(self.source.client.sent,[])
        report=self.registry.audit_all(
            expected_source_manifest_sha256=self.source.old.pin
        )
        self.assertEqual(report["approved"],0)
        self.assertEqual(report["revoked"],1)

    def test_same_signed_access_token_replay_cannot_revive_revoked_consent(self):
        self.approve()
        self.revoke()
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.approve()
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.registry.arm_from_active_original_owner_consent(grant=self.grant)

    def test_wrong_signature_is_not_an_owner_permission(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        forged=self.auth.sign(
            key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        )
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.approve(headers={"Cf-Access-Jwt-Assertion":forged})
        self.assertEqual(self.registry.audit_all(
            expected_source_manifest_sha256=self.source.old.pin
        )["owner_grant_count"],0)

    def test_unverified_header_email_and_wrong_type_never_grants_original_mail(self):
        for headers in (
            {"CF-Access-Authenticated-User-Email":"owner@example.test"},
            {"Cf-Access-Jwt-Assertion":"not-signed"},
            {"Cf-Access-Jwt-Assertion":self.auth.sign(payload={"type":"org"})},
        ):
            with self.subTest(headers=list(headers)):
                with self.assertRaises(V10OwnerMailConsentDenied):
                    self.approve(headers=headers)
        self.assertEqual(self.source.receipt().state,"held")

    def test_wrong_authenticated_subject_cannot_approve_another_original_owner(self):
        other=self.auth.sign(payload={"sub":"mallory"})
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.approve(headers={"Cf-Access-Jwt-Assertion":other})

    def test_wrong_jwt_audience_and_expired_rs256_claims_denied(self):
        import time
        for changes in (
            {"aud":["not-the-original-Core-audience"]},
            {"exp":int(time.time())-1000},
        ):
            with self.subTest(claims=changes):
                with self.assertRaises(V10OwnerMailConsentDenied):
                    self.approve(headers={
                        "Cf-Access-Jwt-Assertion":self.auth.sign(payload=changes),
                    })

    def test_missing_browser_csrf_or_exact_owner_click_is_refused(self):
        for kwargs in (
            {"verified_original_csrf":False},
            {"owner_clicked_exact_send":False},
            {"trusted_ui_event_id":""},
            {"trusted_ui_event_id":"<script>alert(1)</script>"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(V10OwnerMailConsentDenied):
                    self.approve(**kwargs)

    def test_repeated_exact_signed_browser_action_is_idempotent_only(self):
        first=self.approve()
        second=self.approve()
        self.assertEqual(first,second)
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.approve(trusted_ui_event_id="differentOriginalApprovedAction993")
        self.assertEqual(self.registry.audit_all(
            expected_source_manifest_sha256=self.source.old.pin
        )["owner_grant_count"],1)

    def test_original_grant_source_digest_or_owner_changed_denies_owner_claim(self):
        self.approve()
        for bad in (
            replace(self.grant,original_replay_sha256="f"*64),
            replace(self.grant,original_generation_sha256="f"*64),
            replace(self.grant,original_owner_id="wrong-original-owner"),
            replace(self.grant,original_message_sha256="f"*64),
        ):
            with self.subTest(change=bad.original_owner_id):
                with self.assertRaises(V10OwnerMailConsentDenied):
                    self.registry.arm_from_active_original_owner_consent(grant=bad)
        self.assertEqual(self.source.receipt().state,"held")

    def test_database_hmac_rewrite_cannot_fabricate_an_owner_grant(self):
        self.approve()
        with sqlite3.connect(self.source.journal.path) as db:
            db.execute(
                "UPDATE v10_mail_owner_consents "
                "SET principal_hash=? WHERE status='approved'",
                ("f"*64,),
            )
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.registry.audit_all(
                expected_source_manifest_sha256=self.source.old.pin
            )
        self.source.due()
        self.worker.process_once()
        self.assertEqual(self.source.client.sent,[])
        self.assertEqual(self.source.receipt().state,"held")

    def test_other_host_hmac_key_after_real_restart_cannot_claim_original_owner(self):
        self.approve()
        with self.assertRaises(V10OwnerMailConsentDenied):
            AuthenticatedOriginalMailOwnerConsentV10(
                journal=DurableSMTPHandoffJournalV10(self.source.root),
                access_bridge=self.auth.bridge,
                original_owner_for_verified_identity=lambda _:self.grant.original_owner_id,
                host_hmac_key=b"wrong-host-owner-consent-key-00000000",
                initialize_mode=False,explicit_development_opt_in=True,
            )
        opened=AuthenticatedOriginalMailOwnerConsentV10(
            journal=DurableSMTPHandoffJournalV10(self.source.root),
            access_bridge=self.auth.bridge,
            original_owner_for_verified_identity=lambda _:self.grant.original_owner_id,
            host_hmac_key=_KEY,
            initialize_mode=False,explicit_development_opt_in=True,
        )
        self.assertEqual(opened.audit_all(
            expected_source_manifest_sha256=self.source.old.pin
        )["approved"],1)

    def test_original_jwt_session_revocation_prevents_second_authenticated_action(self):
        ctx=self.auth.bridge.authenticate_headers(self.headers)
        self.auth.authority.revoke_session_by_host(
            ctx.host_session_id,authorized_actor="fixture-owner",user_confirmed=True,
        )
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.approve()
        self.assertEqual(self.registry.audit_all(
            expected_source_manifest_sha256=self.source.old.pin
        )["approved"],0)

    def test_original_signed_owner_can_revoke_exact_consent_once(self):
        self.approve()
        self.revoke()
        with self.assertRaises(V10OwnerMailConsentDenied):
            self.revoke()
        self.assertEqual(self.source.receipt().state,"held")
        self.assertEqual(self.source.client.sent,[])

    def test_no_owner_permission_after_atomic_revoke_versus_arm_race(self):
        self.approve()
        barrier=threading.Barrier(2)
        outcomes=[]
        lock=threading.Lock()
        def arm():
            barrier.wait(timeout=10)
            try:
                self.registry.arm_from_active_original_owner_consent(grant=self.grant)
                item="armed"
            except V10OwnerMailConsentDenied:
                item="arm-denied"
            with lock:outcomes.append(item)
        def revoke():
            barrier.wait(timeout=10)
            try:
                self.revoke()
                item="revoked"
            except V10OwnerMailConsentDenied:
                item="revoke-denied"
            with lock:outcomes.append(item)
        threads=[threading.Thread(target=arm),threading.Thread(target=revoke)]
        for t in threads:t.start()
        for t in threads:t.join(timeout=20)
        self.assertEqual(len(outcomes),2,outcomes)
        self.assertIn("revoked",outcomes)
        self.assertEqual(outcomes.count("armed")+outcomes.count("arm-denied"),1)
        # No process may "unclaim" a committed SMTP handoff after revocation.
        report=self.registry.audit_all(
            expected_source_manifest_sha256=self.source.old.pin
        )
        self.assertEqual(report["revoked"],1)
        if "armed" in outcomes:
            self.assertEqual(self.source.receipt().state,"in_doubt")
        else:
            self.assertEqual(self.source.receipt().state,"held")
        self.assertEqual(self.source.client.sent,[])


if __name__=="__main__":
    unittest.main()
