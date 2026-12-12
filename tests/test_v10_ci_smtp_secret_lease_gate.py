"""Zero-dependency CI source gate for original AES-GCM one-use SMTP secret.

Real cryptographic cases must execute in exact 66 SHA-locked-wheel nonroot
OCI, and must NEVER silently skip on the host without third-party packages.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_VAULT=(_ROOT/"src/postmaster/core_v10_smtp_provider_secret_vault.py").read_text()
_TEST=(_ROOT/"tests/test_v10_core_smtp_provider_secret_vault.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalSignedSMTPSecretLeaseSourceGate(unittest.TestCase):
    def test_exact_24_original_source_backed_aead_cases_zero_skips(self):
        self.assertEqual(_TEST.count("    def test_"),24)
        self.assertIn("vault_run.testsRun!=24",_BOOT)
        self.assertIn("not vault_run.skipped",_BOOT)
        self.assertIn('row["real_smtp_original_signed_secret_lease_cases"]==24',_CI)

    def test_actual_crash_and_racing_independent_processes_fail_closed(self):
        for needle in (
            "pid=os.fork()",
            "os.kill(os.getpid(),signal.SIGKILL)",
            "os.WTERMSIG(status),signal.SIGKILL",
            'self.assertEqual(self.raw()["status"],"spent")',
            "test_actual_sigkill_after_durable_spent_before_decrypt_never_replay",
            "test_two_real_forked_hosts_compete_exactly_one_secret_consumer",
            "self.assertEqual(sorted(observed),[0,71])",
        ):
            self.assertIn(needle,_TEST)

    def test_key_derivation_hard_binds_random_aead_secret_and_source(self):
        for needle in (
            "AESGCM(HKDF(",
            "algorithm=hashes.SHA256()",
            "salt=secrets.token_bytes(32)",
            "nonce=secrets.token_bytes(12)",
            "self._aad(expected,self._epoch)",
            "AuthenticatedOriginalMailOwnerConsentV10._digest_grant(",
            "self._broker._claim(",
            "self._broker._checked_dispatch(",
        ):
            self.assertIn(needle,_VAULT)

    def test_credential_is_never_released_before_full_wal_spent_commit(self):
        first=_VAULT.index('changed["status"]="spent"')
        commit=_VAULT.index('db.execute("COMMIT")',first)
        decrypt=_VAULT.index(').decrypt(',first)
        self.assertLess(first,commit)
        self.assertLess(commit,decrypt)
        self.assertIn("BEGIN IMMEDIATE",_VAULT)
        self.assertIn("WHERE op_hash=? AND status='sealed' AND revision=1",_VAULT)

    def test_real_original_owner_verified_and_exact_broker_claim_required(self):
        for needle in (
            "RealRS256OwnerOriginalSMTPWALTests",
            "self.o.approve()",
            "arm_from_active_original_owner_consent(",
            "begin_original_provider_dispatch(",
            "test_original_real_owner_two_full_wals_before_any_secret_seal",
            "test_original_signed_owner_revoke_before_consume_refuses_secret",
            "test_wrong_opaque_one_shot_claim_ticket_refuses_lease",
        ):
            self.assertIn(needle,_TEST)

    def test_host_only_private_original_sqlite_wal_not_plugin_or_mcp_tool(self):
        self.assertIn("self._broker.journal._connect()",_VAULT)
        self.assertIn('os.geteuid()==0',_VAULT)
        self.assertIn('os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"',_VAULT)
        self.assertIn('not broker.journal.root.is_relative_to(Path("/tmp"))',_VAULT)
        for forbidden in (
            "socket.", "smtplib.", "requests.", "subprocess.", "smtp.login(",
            "os.getenv(\"MAIL_PASSWORD\")", "os.environ[\"SMTP_HOST\"]",
            "ssl.CERT_NONE", "plugin_manifest",
        ):
            self.assertNotIn(forbidden,_VAULT)

    def test_encrypted_rows_mac_check_and_no_same_operation_reissue(self):
        for needle in (
            "PRIMARY KEY NOT NULL",
            "row_hmac TEXT NOT NULL",
            "hmac.compare_digest(",
            '"status":"sealed","revision":1',
            "SELECT 1 FROM v10_original_smtp_secret_leases",
            "test_second_secret_issue_same_source_operation_must_fail",
            "test_tampered_ciphertext_denied_without_secret_exposure",
            "test_wrong_encryption_key_consumes_permanently_without_leak",
            "test_wrong_hmac_key_refuses_durable_row_before_decrypt",
        ):
            self.assertIn(needle,_VAULT+_TEST)

    def test_audit_and_credential_repr_do_not_disclose_original_secret(self):
        for needle in (
            "username:str=field(repr=False)",
            "password:str=field(repr=False)",
            "provider_fingerprint:str=field(repr=False)",
            "automatic_retry_authorized:bool=False",
            "production_ready:bool=False",
            "live_cutover_authorized:bool=False",
            "test_real_source_lease_audit_is_nonsecret_and_authenticated",
        ):
            self.assertIn(needle,_VAULT+_TEST)

    def test_key_and_provider_scoping_and_no_real_egress(self):
        for needle in (
            "self._epoch",
            "provider.original_account_id!=grant.original_account_id",
            'self.tls_server_name!=_HOST',
            '("starttls",587),("implicit_tls",465)',
            "test_wrong_provider_identity_is_not_secret_audience",
            "test_expired_secret_lease_never_unseals",
            "test_no_dns_no_live_transport_or_external_secret_source",
        ):
            self.assertIn(needle,_VAULT+_TEST)


if __name__=="__main__":
    unittest.main()
