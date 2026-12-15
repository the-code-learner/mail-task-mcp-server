"""Source contract: real source-backed migrated original Core mail runtime.

The first-party v9 ScheduledEmailService/SchedulerEngine is instantiated ONLY
on separately copied frozen v9 source after complete offline admission, with
real signed RS256 Core owner and native durable same-WAL authenticated mail.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class RealMigratedOwnerMailRuntimeSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_exact_complete_source_backup_and_original_core_wal_reverified(self):
        src=self.read("scripts/v10_original_migrated_mail_owner_runtime.py")
        for marker in (
            "verify_original_v10_complete_offline_install(",
            "audit_original_smtp_replay_fence_v10(",
            "grant_from_source_pinned_original_job(",
            "journal.assert_prepared_original(",
            "DurableSMTPHandoffJournalV10(",
            'journal.audit_all(',
        ):
            self.assertIn(marker,src)

    def test_first_party_signed_owner_and_original_autonomous_v9_scheduler_reused(self):
        src=self.read("scripts/v10_original_migrated_mail_owner_runtime.py")
        for marker in (
            "CoreAccessSessionBridge",
            "CoreRequestIdentity",
            "AuthenticatedOriginalMailOwnerConsentV10(",
            "SourcePinnedOriginalScheduledMailInventoryV10(",
            "OriginalScheduledV10GuardedMailClientFactory(",
            "SchedulerEngine(SchedulerSettings(",
            "OriginalMigratedOwnerConsentGatedScheduledEmailV10(",
        ):
            self.assertIn(marker,src)

    def test_requires_existing_core_wal_signed_owner_and_current_suppression_proof(self):
        src=self.read("scripts/v10_original_migrated_mail_owner_runtime.py")
        for marker in (
            "original_owner_for_verified_identity=original_owner_for_verified_identity",
            "authenticated_owner_consent=consent",
            "owner_authorization=lambda _:False",
            "original_replay_sha256=proof.replay_fence_evidence_sha256",
            "original_approved_payload_sha256",
            "held.state!=\"held\" or held.attempt_count!=0",
        ):
            if marker=="original_approved_payload_sha256":
                self.assertIn(marker,
                    self.read("src/postmaster/core_v10_scheduled_smtp_guard.py"))
            else:
                self.assertIn(marker,src)

    def test_no_automatic_worker_start_or_mail_transport_in_assembly(self):
        src=self.read("scripts/v10_original_migrated_mail_owner_runtime.py")
        self.assertNotIn("worker.start(",src)
        self.assertNotIn("process_once(",src)
        self.assertNotIn("send_email(",src)
        for marker in (
            "automatic_mail_delivery_allowed:bool=False",
            "actual_worker_started:bool=False",
            "production_ready:bool=False",
            "live_cutover_authorized:bool=False",
        ):
            self.assertIn(marker,src)

    def test_private_sqlite_copy_from_original_immutable_source_and_never_legacy_mutation(self):
        src=self.read("scripts/v10_original_migrated_mail_owner_runtime.py")
        for marker in (
            "root.mkdir(mode=0o700)",
            "os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW",
            'file:"+source.as_posix()+"?immutable=1&mode=ro"',
            "frozen.backup(target)",
            'target.execute("PRAGMA integrity_check")',
            "original_scheduler_snapshot:Path",
            "migrated_working_scheduler:Path",
        ):
            self.assertIn(marker,src)

    def test_separate_four_private_host_keys_and_exact_development_only_guard(self):
        src=self.read("scripts/v10_original_migrated_mail_owner_runtime.py")
        for marker in (
            "_host(no_send_host_key)",
            "_host(adoption_host_key)",
            "_host(admission_host_key)",
            "_host(owner_host_hmac_key)",
            "len({no_send_host_key,adoption_host_key,",
            "len({no_send_host_key,adoption_host_key",
            "runtime_uid!=os.geteuid()",
        ):
            self.assertIn(marker,src)

    def test_actual_signed_rs256_browser_then_original_scheduler_exercises_same_wal(self):
        test=self.read("tests/test_v10_actual_original_migrated_mail_owner_runtime.py")
        for marker in (
            "CoreASGIBridgeTests.setUpClass()",
            "CoreV10SignedBrowserASGI(",
            "httpx.ASGITransport(app=app)",
            '"/owner/v10/mail"+action',
            '"Cf-Access-Jwt-Assertion"',
            "runtime.worker.process_once()",
            'self.assertEqual(before.state,"in_doubt")',
            '"scheduled-"+self.job',
        ):
            self.assertIn(marker,test)

    def test_real_original_nine_service_38_integration_cases_cover_real_tls_owner_review(self):
        test=self.read("tests/test_v10_actual_original_migrated_mail_owner_runtime.py")
        self.assertEqual(test.count("    def test_"),38)
        for marker in (
            "RealOriginalCompleteOfflineInstallWorkflowTests",
            "test_durable_core_owner_revocation_refuses_fake_smtp_and_leaves_wal_held",
            "test_active_recipient_suppression_added_after_owner_grant_blocks_smtp",
            "test_two_threads_race_for_one_use_runtime_clone_exactly_one_wins",
            "test_partial_original_runtime_constructor_failure_is_quarantined_without_smtp",
            "test_no_background_worker_or_new_source_job_can_be_started",
            "test_modified_private_working_payload_is_denied_before_due_claim",
            "test_original_scheduled_instant_cannot_be_advanced_or_delayed",
            "test_sigkill_before_scheduler_claim_retains_signed_unclaimed_without_restart",
            "test_sigkill_after_scheduler_claim_before_core_mail_wal_is_quarantined",
            "test_sigkill_after_durable_smtp_arm_before_provider_result_never_replays",
            "test_sigkill_after_server_accepted_before_local_scheduler_finish_never_replays",
            "test_readonly_restart_rejects_witness_or_owner_key_tamper",
            "test_readonly_restart_rejects_extra_unapproved_scheduled_mail",
            "test_signed_core_owner_can_quarantine_only_genuinely_uncertain_original_smtp",
            "test_signed_owner_cannot_review_held_or_already_accepted_mail",
            "test_reopened_original_owner_review_has_no_scheduler_mail_client_or_worker",
            "test_original_sigkill_uncertainty_can_be_reviewed_from_new_core_without_send",
            "test_original_sigkill_after_smtp_accepted_reopens_review_without_resend",
            "test_review_only_reopen_refuses_forged_owner_and_tampered_host_secrets",
            "test_real_https_only_signed_source_owner_review_exposes_no_other_core_routes",
            "test_real_https_original_sigkill_in_doubt_owner_can_only_quarantine",
            "test_real_https_review_only_denies_owner_approval_and_untrusted_post",
            "test_real_https_owner_host_source_tamper_fails_closed_before_request",
            "self.unchanged()",
        ):
            self.assertIn(marker,test)

    def test_original_crash_reconciliation_is_read_only_source_signed_and_non_replaying(self):
        src=self.read("scripts/v10_original_migrated_mail_restart_audit.py")
        for marker in (
            "verify_original_v10_complete_offline_install_after_mail_claim(",
            "audit_original_smtp_replay_fence_v10(",
            "_read_original_witness(",
            "AuthenticatedOriginalMailOwnerConsentV10(",
            "initialize_mode=False",
            "consent.status_for_grant(grant=grant)",
            "journal.audit_all(",
            "PRAGMA query_only=ON",
            "quarantine_claimed_before_smtp_wal",
            "quarantine_smtp_outcome_unknown",
            "quarantine_server_accepted_before_local_finish",
            '"automatic_restart_or_smtp_replay_allowed":False',
            '"working_scheduler_write_performed":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(marker,src)
        install=self.read("scripts/v10_original_complete_offline_install_workflow.py")
        for marker in (
            "def verify_original_v10_complete_offline_install_after_mail_claim(",
            "verify_offline_transaction(",
            "_verify_strict_original(",
            "_read_adoption_receipt(",
            "journal.audit_all(",
            "kind='prepared'",
            "prefix_hash",
            "_read_once(completed,admission_host_key)",
            '"mail_replay_or_restart_authorized"',
        ):
            self.assertIn(marker,install)
        self.assertIn("verify_original_v10_complete_offline_install_after_mail_claim(",src)
        self.assertNotIn(".process_once(",src)
        self.assertNotIn(".send_email(",src)
        self.assertNotIn(".start(",src)

    def test_original_owner_review_is_signed_csrf_bound_and_never_resends(self):
        consent=self.read("src/postmaster/core_v10_authenticated_mail_consent.py")
        browser=self.read("src/postmaster/core_v10_scheduled_mail_consent_web.py")
        gateway=self.read("src/postmaster/plugin_signed_wit_access_gateway_v10.py")
        for marker in (
            "def hold_uncertain_for_signed_owner_review(",
            "ctx=self._auth(headers,grant)",
            "verified_original_csrf is not True",
            "owner_clicked_review is not True",
            "self._inspect_handoff(",
            "state='in_doubt'",
            "self.journal.hold_for_operator_review(",
            "explicit_operator_review=True",
        ):
            self.assertIn(marker,consent)
        for marker in (
            "_MAIL+'/review",
            "original-uncertain-review-event",
            "self._authority.hold_uncertain_for_signed_owner_review(",
            "owner_clicked_review=True",
            "may already have been delivered",
        ):
            self.assertIn(marker,browser)
        self.assertIn('_OWNER_MAIL+"/review"',gateway)
        for forbidden in (".send_email(", ".process_once(", ".start()"):
            self.assertNotIn(forbidden,browser)

    def test_original_signed_owner_crash_state_uses_real_query_only_wal_without_live_scheduler(self):
        reopen=self.read("scripts/v10_original_migrated_mail_review_only_reopen.py")
        triage=self.read("scripts/v10_original_smtp_cross_wal_startup_review.py")
        tls=self.read("scripts/v10_original_mail_owner_review_only_https.py")
        html=self.read("src/postmaster/core_v10_scheduled_mail_consent_web.py")
        for marker in (
            "def signed_original_cross_wal_recovery_counts(",
            "self.consent._bridge.authenticate_headers(headers)",
            "selected={g.original_job_id:g for g in grants}",
            "OriginalReadOnlyWorkingSchedulerV10(",
            "review_original_scheduled_mail_cross_wal_by_host(",
            "self.inventory(ctx)!=grants",
            '"automatic_replay_allowed":False',
            '"smtp_or_mail_worker_started":False',
        ):
            self.assertIn(marker,reopen)
        for marker in (
            "class OriginalReadOnlyWorkingSchedulerV10:",
            "if read_only is not True:",
            "PRAGMA query_only=ON",
            "?mode=ro",
            "OriginalReadOnlyWorkingSchedulerV10,",
            "_frozen_v3_source_file(original_scheduler_snapshot)",
        ):
            self.assertIn(marker,triage)
        self.assertIn(
            "trusted_signed_cross_wal_recovery=(",
            tls,
        )
        self.assertIn(
            "review.signed_original_cross_wal_recovery_view",
            tls,
        )
        self.assertIn("self._trusted_recovery(headers={",html)
        self.assertIn("Uncertain jobs for manual review: ",html)
        self.assertIn("source_owned_recovery_rows",html)
        self.assertIn("self._authority._digest_grant(grant)",html)
        self.assertIn("Historical consent (not send authority)",html)
        self.assertIn("Recovery status: uncertain, manual review only",html)
        self.assertIn("Automatic delivery and replay are disabled",html)
        for prohibited in (
            "SchedulerEngine(", "ScheduledEmailService(",
            ".process_once(", ".send_email(", ".start(",
        ):
            self.assertNotIn(prohibited,reopen)
            self.assertNotIn(prohibited,triage)

    def test_review_only_reopen_has_source_pins_and_never_assembles_scheduler(self):
        src=self.read("scripts/v10_original_migrated_mail_review_only_reopen.py")
        for marker in (
            "audit_original_migrated_mail_restart(",
            "audit_original_smtp_replay_fence_v10(",
            "AuthenticatedOriginalMailOwnerConsentV10(",
            "SourcePinnedOriginalScheduledMailInventoryV10(",
            "initialize_mode=False",
            "original_smtp_sender_available:bool=False",
            "actual_worker_started:bool=False",
            "automatic_delivery_allowed:bool=False",
            "live_cutover_authorized:bool=False",
        ):
            self.assertIn(marker,src)
        for forbidden in (
            "ScheduledEmailService(", "SchedulerEngine(",
            ".process_once(", ".send_email(", ".start(",
        ):
            self.assertNotIn(forbidden,src)

    def test_real_https_owner_review_is_loopback_signed_and_has_no_mcp_or_smtp(self):
        src=self.read("scripts/v10_original_mail_owner_review_only_https.py")
        mail=self.read("src/postmaster/core_v10_scheduled_mail_consent_web.py")
        for marker in (
            "class OriginalV10OwnerReviewOnlyLoopbackHTTPSHost:",
            "class OriginalV10OwnerReviewOnlyASGI:",
            "CoreOriginalScheduledMailOwnerWSGI(",
            "review_only_mode=True",
            "host_revalidate:Callable",
            "sock.bind((\"127.0.0.1\",0))",
            "ssl_certfile=str(self.cert)",
            "proxy_headers=False",
            "forwarded_allow_ips",
            "_MAIL+\"/review\"",
            '"mcp_or_admin_or_file_routes_exposed":False',
            '"smtp_sender_or_scheduler_instantiated":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(marker,src)
        self.assertIn("review_only_mode:bool=False",mail)
        self.assertIn("if action is not None and not self._review_only_mode:",mail)
        for forbidden in ("ScheduledEmailService(", "SchedulerEngine(",
                          ".send_email(", ".process_once("):
            self.assertNotIn(forbidden,src)

    def test_reimported_isolated_oci_mandatory_38_zero_skip_and_no_operator_host(self):
        boot=self.read("ci/v10_container_boot_probe.py")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('["--ci-original-migrated-mail-owner-runtime"]',boot)
        self.assertIn("RealOriginalMigratedCoreOwnerMailRuntimeTests",boot)
        self.assertIn("run.testsRun==38",boot)
        self.assertIn("instants[0]!=instants[2]",self.read("scripts/v10_original_migrated_mail_owner_runtime.py"))
        self.assertIn("def start(self)->None:",self.read("scripts/v10_original_migrated_mail_owner_runtime.py"))
        self.assertIn("status_for_grant(grant=grant)",self.read("scripts/v10_original_migrated_mail_owner_runtime.py"))
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)
        self.assertIn('docker load --input "$ARCHIVE"',ci)
        start=ci.index("      - name: REAL original migrated nine-service signed owner Core mail runtime")
        end=ci.index("      - name:",start+12)
        seg=ci[start:end]
        for marker in (
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs /tmp:rw,nosuid,nodev",
            "HostConfig.NetworkMode",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Privileged",
            "HostConfig.Binds",
            "json .Mounts",
            "HostConfig.PortBindings",
            "real_original_migrated_owner_runtime_cases",
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,seg)


if __name__=="__main__":
    unittest.main()
