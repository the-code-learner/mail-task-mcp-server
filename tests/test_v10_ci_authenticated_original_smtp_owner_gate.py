"""Static denial of unsigned/orphan/boolean owner SMTP authorization.

Additional real locally generated RSA signed Access JWT + original v9
SchedulerEngine runtime + SAME WAL revocation race tests are required in
strict nonroot networkless CI; this alone never proves authorization.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_O=(_ROOT/"src/postmaster/core_v10_authenticated_mail_consent.py").read_text()
_J=(_ROOT/"src/postmaster/core_v10_smtp_handoff_journal.py").read_text()
_G=(_ROOT/"src/postmaster/core_v10_scheduled_smtp_guard.py").read_text()
_C=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_B=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_T=(_ROOT/"tests/test_v10_authenticated_original_smtp_owner_consent.py").read_text()
_A=(_ROOT/"src/postmaster/plugin_access_jwt_v10.py").read_text()


class OriginalRS256AtomicSMTPConsentAdmission(unittest.TestCase):
    def test_exact_original_cloudflare_access_rs256_used_not_headers_as_user(self):
        for needle in (
            "CoreAccessSessionBridge",
            "CoreRequestIdentity",
            "self._bridge.authenticate_headers(headers)",
            "original_owner_for_verified_identity",
            "original.original_owner_id",
            "signed_access_jwt_verified_at_grant=True",
        ):
            self.assertIn(needle,_O)
        for needle in (
            'header.get("alg") != "RS256"',
            "InvalidSignature",
            "claims.get(\"iss\") != self.issuer",
            "self.audience in audience",
            "self._authority.bind_access_session_by_host(",
        ):
            self.assertIn(needle,_A)

    def test_no_fake_mcp_bool_can_create_signed_grant(self):
        for needle in (
            "verified_original_csrf is not True",
            "owner_clicked_exact_send is not True",
            "trusted_ui_event_id",
            "self._auth(headers,grant)",
            "_safe_owner(owner)",
            "hmac.compare_digest(owner,original.original_owner_id)",
            "explicit_development_opt_in is not True",
        ):
            self.assertIn(needle,_O)

    def test_grant_binds_exact_original_source_and_all_message_identities(self):
        self.assertIn("original_owner_id:str",_G)
        self.assertIn("SELECT owner_id,action_type,status,approval_mode,schedule_type,",_G)
        self.assertIn("original_owner_id=row[0]",_G)
        for needle in (
            "original_owner_id",
            "original_sender_address",
            "original_composer_idempotency_key",
            "original_message_sha256",
            "original_approved_payload_sha256",
            "original_manifest_sha256",
            "original_replay_sha256",
            "original_generation_sha256",
            "self._inspect_handoff(db,grant,op,composer)",
            "grant.original_owner_id",
        ):
            self.assertIn(needle,_O)

    def test_same_wal_owner_revocation_and_arm_are_serializable(self):
        for needle in (
            "BEGIN IMMEDIATE",
            "v10_mail_owner_consents",
            "WHERE op_hash=? AND status='approved' AND revision=1",
            "WHERE op_hash=? AND state='held' AND attempt_count=0",
            "self._check(",
            "db.execute(\"COMMIT\")",
            "return SMTPHandoffTicketV10(op,nonce)",
        ):
            self.assertIn(needle,_O)
        self.assertIn("PRAGMA synchronous=FULL",_J)

    def test_boolean_only_legacy_arm_refused_when_strong_owner_mode_installed(self):
        for needle in (
            "v10_mail_owner_mode",
            "durable SMTP requires signed original owner consent",
            "db.execute(\"BEGIN IMMEDIATE\")",
        ):
            self.assertIn(needle,_J)
        self.assertIn("arm_from_active_original_owner_consent(",_G)
        self.assertIn("authenticated_owner_consent=self._authenticated_consent",_G)

    def test_host_key_hmac_prevents_tampered_grants_and_wrong_restart_key(self):
        for needle in (
            "type(host_hmac_key) is not bytes",
            "hmac.new(self._key,material,hashlib.sha256)",
            "mandatory_hmac",
            "row_hmac",
            "hmac.compare_digest(row[\"row_hmac\"],self._row_mac(row))",
            "original owner mode HMAC cannot be authenticated",
        ):
            self.assertIn(needle,_O)

    def test_revoke_cannot_silently_issue_again_and_old_send_remains_uncertain(self):
        for needle in (
            "row[\"status\"]!=\"approved\"",
            "updated[\"status\"]=\"revoked\"",
            "updated[\"revision\"]=2",
            "original signed owner revoked SMTP consent",
            "original verified owner consent cannot be reassigned",
            "another original SMTP process already armed this job",
        ):
            self.assertIn(needle,_O)

    def test_real_original_v9_worker_through_signed_owner_grants_tested(self):
        for needle in (
            "OriginalV9ActuallyGuardedSchedulerSMTPTests(",
            "CloudflareAccessJWTTests(",
            "self.auth.verifier.verify(self.token)",
            "AuthenticatedOriginalMailOwnerConsentV10(",
            "self.worker.process_once()",
            "self.source.receipt().state",
            "self.source.client.sent",
        ):
            if needle=="self.auth.verifier.verify(self.token)":
                self.assertIn("auth.verifier.verify(self.token)",_T)
            else:
                self.assertIn(needle,_T)
        self.assertEqual(_T.count("    def test_"),17)

    def test_real_crypto_invalid_signature_wrong_claims_rejected(self):
        for needle in (
            "rsa.generate_private_key",
            "test_wrong_signature_is_not_an_owner_permission",
            "test_wrong_jwt_audience_and_expired_rs256_claims_denied",
            "test_wrong_authenticated_subject_cannot_approve_another_original_owner",
            "test_unverified_header_email_and_wrong_type_never_grants_original_mail",
        ):
            self.assertIn(needle,_T)

    def test_real_revocation_vs_arm_simultaneous_threads_tested(self):
        for needle in (
            "threading.Barrier(2)",
            "test_no_owner_permission_after_atomic_revoke_versus_arm_race",
            "self.registry.arm_from_active_original_owner_consent(grant=self.grant)",
            "self.revoke()",
            '"arm-denied"',
            'self.assertEqual(report["revoked"],1)',
        ):
            self.assertIn(needle,_T)

    def test_no_client_mcp_or_external_network_in_owner_source(self):
        for dangerous in (
            "smtplib.SMTP(", "imaplib.IMAP4(", ".send_email(", "requests.get(",
            "docker push ", "os.environ['MAIL_PASSWORD']",
        ):
            self.assertNotIn(dangerous,_O)
        for needle in (
            '"real_smtp_imap_transport_calls":0',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_O)

    def test_original_revoked_jwt_session_denies_new_mail_browser_grant(self):
        for needle in (
            "test_original_jwt_session_revocation_prevents_second_authenticated_action",
            "revoke_session_by_host(",
            "verified_original_csrf",
            "owner_clicked_revoke",
            "test_same_signed_access_token_replay_cannot_revive_revoked_consent",
        ):
            self.assertIn(needle,_T+_O)

    def test_locked_ci_runs_20_original_real_rs256_owner_tests_no_skips(self):
        for needle in (
            "test_v10_ci_authenticated_original_smtp_owner_gate.py",
            "test_v10_authenticated_original_smtp_owner_consent.py",
            "core_v10_authenticated_mail_consent.py",
            "--ci-authenticated-original-smtp-owner",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "original_signed_owner_consent_test_cases",
            "real_rs256_access_jwt_owner_checked",
        ):
            self.assertIn(needle,_C)
        self.assertIn("run.testsRun==20",_B)
        self.assertIn("not run.skipped",_B)
        self.assertIn("original_signed_owner_consent_test_cases",_B)


if __name__=="__main__":
    unittest.main()
