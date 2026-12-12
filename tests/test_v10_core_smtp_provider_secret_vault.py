"""Real original v9 RS256 signed owner + two FULL WAL claims + AES256-GCM lease.

All cryptography and source-pinned v9 scheduler fixtures run in actual
nonroot networkless CPython312 OCI with no user mail or real credentials.
"""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import time
import unittest
from unittest import mock

from postmaster.core_v10_mail_egress_broker import (
    OriginalMailBrokerDispatchAdmissionV10,
)
from postmaster.core_v10_smtp_handoff_journal import (
    DurableSMTPHandoffJournalV10, SMTPHandoffTicketV10,
)
from postmaster.core_v10_smtp_provider_secret_vault import (
    OriginalSyntheticSMTPHostSecretVaultV10,
    OriginalSyntheticSMTPProviderIdentityV10,
    V10ProviderSecretLeaseDenied,
)
from test_v10_authenticated_original_smtp_owner_consent import (
    RealRS256OwnerOriginalSMTPWALTests,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original RS256 SMTP owner and durable lease require nonroot")
class RealOriginalSMTPProviderSecretVaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealRS256OwnerOriginalSMTPWALTests.setUpClass()

    def setUp(self):
        real=RealRS256OwnerOriginalSMTPWALTests(
            "test_real_signed_access_rs256_owner_grant_then_actual_old_process_once"
        )
        real.setUp()
        self.o=real
        self.addCleanup(real.doCleanups)
        self.master=secrets.token_bytes(32)
        self.mac_key=secrets.token_bytes(32)
        self.username="synthetic_owner_101"
        self.password="nonproduction-secret-"+secrets.token_hex(24)
        self.ticket=None
        self.broker=OriginalMailBrokerDispatchAdmissionV10(
            journal=DurableSMTPHandoffJournalV10(self.o.source.root),
            host_hmac_key=self.o.registry._key,
            expected_original_manifest_sha256=self.o.grant.original_manifest_sha256,
            explicit_development_opt_in=True,
            initialize_from_verified_owner_mode=True,
        )
        self.profile=OriginalSyntheticSMTPProviderIdentityV10(
            profile_id="synthetic-submission-a",
            original_account_id=self.o.grant.original_account_id,
            trust_anchor_sha256="b"*64,
        )
        self.vault=self.make()

    def make(self,*,master=None,mac=None,epoch=1):
        return OriginalSyntheticSMTPHostSecretVaultV10(
            broker=self.broker,
            host_master_key=self.master if master is None else master,
            host_row_hmac_key=self.mac_key if mac is None else mac,
            host_key_epoch=epoch,
            explicit_development_opt_in=True,
        )

    def arm(self):
        self.o.approve()
        self.ticket=self.o.registry.arm_from_active_original_owner_consent(
            grant=self.o.grant,
        )
        self.assertEqual(self.o.source.receipt().state,"in_doubt")
        row=self.broker.begin_original_provider_dispatch(
            grant=self.o.grant,ticket=self.ticket,
        )
        self.assertEqual(row.phase,"in_doubt")
        self.assertEqual(row.revision,1)

    def seal(self,**changes):
        args=dict(
            grant=self.o.grant,ticket=self.ticket,
            provider=self.profile,
            synthetic_auth_username=self.username,
            synthetic_auth_password=self.password,
        )
        args.update(changes)
        return self.vault.seal_for_original_signed_handoff(**args)

    def consume(self,**changes):
        args=dict(
            grant=self.o.grant,ticket=self.ticket,provider=self.profile,
        )
        args.update(changes)
        return self.vault.consume_once_after_durable_commit(**args)

    def raw(self):
        with sqlite3.connect(self.o.source.journal.path) as db:
            db.row_factory=sqlite3.Row
            row=db.execute(
                "SELECT * FROM v10_original_smtp_secret_leases"
            ).fetchone()
            return dict(row) if row is not None else None

    def test_original_real_owner_two_full_wals_before_any_secret_seal(self):
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.seal(ticket=SMTPHandoffTicketV10("0"*64,"0"*64))
        self.assertIsNone(self.raw())
        self.arm()
        issued=self.seal()
        self.assertEqual(issued.phase,"sealed")
        self.assertEqual(issued.revision,1)
        self.assertTrue(issued.original_signed_owner_and_two_wals_verified)
        self.assertTrue(issued.original_smtp_secret_sealed_at_rest)
        self.assertEqual(self.o.source.receipt().state,"in_doubt")
        self.assertEqual(self.broker.audit_dispatch(
            grant=self.o.grant,ticket=self.ticket,
        ).phase,"in_doubt")

    def test_authenticated_aes256_ciphertext_never_stores_secret_plaintext(self):
        self.arm()
        self.seal()
        data=self.raw()
        self.assertEqual(data["status"],"sealed")
        self.assertEqual(data["revision"],1)
        self.assertEqual(len(data["salt"]),32)
        self.assertEqual(len(data["nonce"]),12)
        self.assertNotIn(self.username.encode(),data["sealed"])
        self.assertNotIn(self.password.encode(),data["sealed"])
        for path in self.o.source.root.iterdir():
            if path.is_file() and path.stat().st_size<=5_000_000:
                contents=path.read_bytes()
                self.assertNotIn(self.username.encode(),contents)
                self.assertNotIn(self.password.encode(),contents)

    def test_spent_commit_precedes_secret_release_and_never_completes_smtp(self):
        self.arm()
        self.seal()
        held=self.consume()
        self.assertEqual(held.username,self.username)
        self.assertEqual(held.password,self.password)
        self.assertEqual(held.provider_fingerprint,self.profile.fingerprint())
        self.assertEqual(held.original_operation_fingerprint,
                         self.ticket.operation_fingerprint)
        self.assertFalse(held.automatic_retry_authorized)
        self.assertFalse(held.production_ready)
        self.assertFalse(held.live_cutover_authorized)
        self.assertNotIn(self.password,repr(held))
        self.assertNotIn(self.username,repr(held))
        self.assertEqual(self.raw()["status"],"spent")
        self.assertEqual(self.raw()["revision"],2)
        self.assertEqual(self.o.source.receipt().state,"in_doubt")
        self.assertEqual(self.broker.audit_dispatch(
            grant=self.o.grant,ticket=self.ticket,
        ).phase,"in_doubt")

    def test_fresh_host_process_cannot_decrypt_twice_after_spent(self):
        self.arm()
        self.seal()
        self.consume()
        fresh=self.make()
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            fresh.consume_once_after_durable_commit(
                grant=self.o.grant,ticket=self.ticket,provider=self.profile,
            )
        self.assertEqual(fresh.audit_nonsecret_state(
            grant=self.o.grant,ticket=self.ticket,provider=self.profile,
        ).phase,"spent")

    def test_second_secret_issue_same_source_operation_must_fail(self):
        self.arm()
        self.seal()
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.seal()
        self.assertEqual(self.raw()["status"],"sealed")

    def test_tampered_ciphertext_denied_without_secret_exposure(self):
        self.arm()
        self.seal()
        with sqlite3.connect(self.o.source.journal.path) as db:
            db.execute(
                "UPDATE v10_original_smtp_secret_leases SET sealed=?",
                (b"tampered-ciphertext-data"*4,),
            )
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.consume()

    def test_tampered_row_mac_or_state_cannot_be_accepted(self):
        self.arm()
        self.seal()
        with sqlite3.connect(self.o.source.journal.path) as db:
            db.execute(
                "UPDATE v10_original_smtp_secret_leases SET status='spent'"
            )
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.consume()
        self.assertEqual(self.o.source.receipt().state,"in_doubt")

    def test_wrong_encryption_key_consumes_permanently_without_leak(self):
        self.arm()
        self.seal()
        wrong=self.make(master=secrets.token_bytes(32))
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            wrong.consume_once_after_durable_commit(
                grant=self.o.grant,ticket=self.ticket,provider=self.profile,
            )
        self.assertEqual(self.raw()["status"],"spent")
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.consume()

    def test_wrong_hmac_key_refuses_durable_row_before_decrypt(self):
        self.arm()
        self.seal()
        wrong=self.make(mac=secrets.token_bytes(32))
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            wrong.consume_once_after_durable_commit(
                grant=self.o.grant,ticket=self.ticket,provider=self.profile,
            )
        self.assertEqual(self.raw()["status"],"sealed")

    def test_wrong_original_source_digest_refuses_lease(self):
        self.arm()
        self.seal()
        bad=replace(self.o.grant,original_replay_sha256="f"*64)
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.consume(grant=bad)
        self.assertEqual(self.raw()["status"],"sealed")

    def test_wrong_opaque_one_shot_claim_ticket_refuses_lease(self):
        self.arm()
        self.seal()
        bad=SMTPHandoffTicketV10(
            self.ticket.operation_fingerprint,"a"*64
        )
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.consume(ticket=bad)
        self.assertEqual(self.raw()["status"],"sealed")

    def test_wrong_provider_identity_is_not_secret_audience(self):
        self.arm()
        self.seal()
        for bad in (
            replace(self.profile,profile_id="synthetic-unauthorized"),
            replace(self.profile,transport_mode="implicit_tls",
                    submission_port=465),
            replace(self.profile,trust_anchor_sha256="c"*64),
            replace(self.profile,original_account_id="wrong-account"),
        ):
            with self.subTest(bad=bad.profile_id):
                with self.assertRaises(V10ProviderSecretLeaseDenied):
                    self.consume(provider=bad)
        self.assertEqual(self.raw()["status"],"sealed")

    def test_invalid_remote_target_or_port_cannot_rebind_credentials(self):
        for bad in (
            replace(self.profile,tls_server_name="smtp.real.example"),
            replace(self.profile,submission_port=25),
            replace(self.profile,submission_port=465),
            replace(self.profile,transport_mode="smtp_plaintext"),
            replace(self.profile,trust_anchor_sha256="not-a-valid-digest"),
        ):
            with self.subTest(bad=bad.transport_mode):
                with self.assertRaises(V10ProviderSecretLeaseDenied):
                    bad.fingerprint()

    def test_original_signed_owner_revoke_before_consume_refuses_secret(self):
        self.arm()
        self.seal()
        self.o.revoke()
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.consume()
        self.assertEqual(self.raw()["status"],"sealed")

    def test_broker_accepted_before_secret_release_is_ineligible(self):
        self.arm()
        self.seal()
        self.broker.confirm_simulated_provider_accepted(
            grant=self.o.grant,ticket=self.ticket,
            explicit_trusted_fake_provider_acceptance=True,
        )
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.consume()
        self.assertEqual(self.raw()["status"],"sealed")

    def test_expired_secret_lease_never_unseals(self):
        self.arm()
        self.seal(lease_lifetime_seconds=1)
        with mock.patch(
            "postmaster.core_v10_smtp_provider_secret_vault.time.time",
            return_value=time.time()+180,
        ):
            with self.assertRaises(V10ProviderSecretLeaseDenied):
                self.consume()
        self.assertEqual(self.raw()["status"],"sealed")

    def test_key_epoch_rotation_requires_new_approved_operation(self):
        self.arm()
        self.seal()
        rotated=self.make(epoch=2)
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            rotated.consume_once_after_durable_commit(
                grant=self.o.grant,ticket=self.ticket,provider=self.profile,
            )
        self.assertEqual(self.raw()["status"],"sealed")

    def test_private_master_and_hmac_keys_must_be_distinct(self):
        for master,mac in (
            (b"a"*31,self.mac_key),
            (self.master,self.master),
            (self.master,b"a"*33),
        ):
            with self.subTest(master_len=len(master)):
                with self.assertRaises(V10ProviderSecretLeaseDenied):
                    self.make(master=master,mac=mac)

    def test_no_developer_optin_or_env_cannot_open_vault(self):
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            OriginalSyntheticSMTPHostSecretVaultV10(
                broker=self.broker,host_master_key=self.master,
                host_row_hmac_key=self.mac_key,
                explicit_development_opt_in=False,
            )
        with mock.patch.dict(os.environ,{"POSTMASTER_V10_DEV_ONLY":"0"}):
            with self.assertRaises(V10ProviderSecretLeaseDenied):
                self.make()

    def test_wrong_synthetic_username_or_short_password_refused(self):
        self.arm()
        for kw in (
            dict(synthetic_auth_username="owner\nINJECT"),
            dict(synthetic_auth_password="short"),
            dict(synthetic_auth_password="\x00"+"a"*32),
        ):
            with self.subTest(kw=tuple(kw)):
                with self.assertRaises(V10ProviderSecretLeaseDenied):
                    self.seal(**kw)
        self.assertIsNone(self.raw())

    def test_real_source_lease_audit_is_nonsecret_and_authenticated(self):
        self.arm()
        self.seal()
        audit=self.vault.audit_nonsecret_state(
            grant=self.o.grant,ticket=self.ticket,provider=self.profile,
        )
        self.assertEqual(audit.phase,"sealed")
        self.assertTrue(audit.original_signed_owner_and_two_wals_verified)
        for value in (self.username,self.password,self.ticket.claim_token,
                      self.o.grant.original_sender_address):
            self.assertNotIn(value,repr(audit))
        self.assertFalse(audit.production_ready)

    def test_actual_sigkill_after_durable_spent_before_decrypt_never_replay(self):
        # ACTUAL Linux OS process is killed at the earliest possible point
        # in AESGCM.decrypt, which is only reached AFTER the host commits
        # v10_original_smtp_secret_leases spent/revision2 with SQLite FULL.
        # This deterministically tests crash ordering, not a mock receipt.
        self.arm()
        self.seal()
        pid=os.fork()
        if pid==0:
            try:
                local=self.make()
                class SIGKILLInsteadOfDecrypt:
                    def decrypt(self,nonce,ciphertext,associated_data):
                        os.kill(os.getpid(),signal.SIGKILL)
                        os._exit(79)
                local._aes=lambda salt,op:SIGKILLInsteadOfDecrypt()
                local.consume_once_after_durable_commit(
                    grant=self.o.grant,ticket=self.ticket,provider=self.profile,
                )
            finally:
                os._exit(79)
        waited,status=os.waitpid(pid,0)
        self.assertEqual(waited,pid)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
        self.assertEqual(self.raw()["status"],"spent")
        self.assertEqual(self.raw()["revision"],2)
        self.assertEqual(self.o.source.receipt().state,"in_doubt")
        self.assertEqual(self.broker.audit_dispatch(
            grant=self.o.grant,ticket=self.ticket,
        ).phase,"in_doubt")
        with self.assertRaises(V10ProviderSecretLeaseDenied):
            self.make().consume_once_after_durable_commit(
                grant=self.o.grant,ticket=self.ticket,provider=self.profile,
            )

    def test_two_real_forked_hosts_compete_exactly_one_secret_consumer(self):
        # Two actual sibling Linux OS processes race the SAME authentic
        # source+ticket. BEGIN IMMEDIATE and sealed->spent CAS must produce
        # exactly one successful credential recipient (never two).
        self.arm()
        self.seal()
        gate_read,gate_write=os.pipe()
        children=[]
        try:
            for _ in range(2):
                pid=os.fork()
                if pid==0:
                    try:
                        os.close(gate_write)
                        if os.read(gate_read,1)!=b"x":
                            os._exit(77)
                        local=self.make()
                        secret=local.consume_once_after_durable_commit(
                            grant=self.o.grant,ticket=self.ticket,provider=self.profile,
                        )
                        os._exit(
                            0 if secret.password==self.password else 78
                        )
                    except V10ProviderSecretLeaseDenied:
                        os._exit(71)
                    except Exception:
                        os._exit(79)
                children.append(pid)
            os.close(gate_read)
            gate_read=-1
            os.write(gate_write,b"xx")
            os.close(gate_write)
            gate_write=-1
            observed=[]
            for pid in children:
                _,status=os.waitpid(pid,0)
                self.assertTrue(os.WIFEXITED(status))
                observed.append(os.WEXITSTATUS(status))
            self.assertEqual(sorted(observed),[0,71])
            self.assertEqual(self.raw()["status"],"spent")
            self.assertEqual(self.o.source.receipt().state,"in_doubt")
            with self.assertRaises(V10ProviderSecretLeaseDenied):
                self.consume()
        finally:
            if gate_read!=-1:
                os.close(gate_read)
            if gate_write!=-1:
                os.close(gate_write)

    def test_no_dns_no_live_transport_or_external_secret_source(self):
        with (
            mock.patch("socket.getaddrinfo",side_effect=AssertionError(
                "never resolve SMTP"
            )),
            mock.patch("socket.create_connection",side_effect=AssertionError(
                "never connect external SMTP"
            )),
        ):
            self.arm()
            self.seal()
            secret=self.consume()
        self.assertEqual(secret.password,self.password)
        self.assertEqual(self.o.source.receipt().state,"in_doubt")


if __name__=="__main__":
    unittest.main()
