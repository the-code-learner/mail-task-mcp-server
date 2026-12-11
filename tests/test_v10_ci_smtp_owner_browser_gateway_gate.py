"""Static denial gates for original source-pinned mail browser WSGI+ASGI.

These are not a replacement for the 19 real JWT-ASGI-source/mail-worker
test cases in offline nonroot OCI with exact signed Core runtime.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_W=(_ROOT/"src/postmaster/core_v10_scheduled_mail_consent_web.py").read_text()
_G=(_ROOT/"src/postmaster/plugin_signed_wit_access_gateway_v10.py").read_text()
_A=(_ROOT/"src/postmaster/core_v10_asgi_assembly.py").read_text()
_C=(_ROOT/"src/postmaster/core_v10_authenticated_mail_consent.py").read_text()
_T=(_ROOT/"tests/test_v10_actual_original_smtp_owner_browser.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()


class OriginalSignedMailOwnerBrowserAdmission(unittest.TestCase):
    def test_browser_is_an_optional_existing_authenticated_core_gateway_route(self):
        for needle in (
            '_OWNER_MAIL="/owner/v10/mail"',
            'original_scheduled_mail_owner_path:str=_OWNER_MAIL',
            'scheduled_mail_owner_consent:AuthenticatedOriginalMailOwnerConsentV10|None=None',
            'CoreOriginalScheduledMailOwnerWSGI(',
            'route=="mail" and self._mail is None',
            'self._mail if route=="mail"',
            '_OWNER_MAIL+"/approve",_OWNER_MAIL+"/revoke"',
            '_OWNER_MAIL+"/preview"',
            'token,original=self._authenticate(environ)',
            'protected[_IDENTITY_MARKER]=original',
        ):
            self.assertIn(needle,_G)

    def test_real_asgi_native_signed_gateway_used_not_separate_fake_http_route(self):
        for needle in (
            "CoreV10SignedBrowserASGI(",
            "CoreV10ASGIAssembly(",
            "httpx.ASGITransport(app=self.assembly)",
            "CoreASGIBridgeTests(",
            "VerifiedCoreAccessWitGatewayTests",
        ):
            self.assertIn(needle,_T)
        self.assertIn('if path.startswith("/admin/v10/") or path.startswith("/owner/v10/"):',_A)

    def test_guest_form_never_contains_job_id_recipient_sender_subject_or_token(self):
        for needle in (
            '"original-scheduled-job",ctx',
            '"csrf","claim","event","confirm"',
            "Original approved message fingerprint:",
            "html lang",
            "Content-Security-Policy",
            "Referrer-Policy",
            "X-Frame-Options",
        ):
            self.assertIn(needle,_W)
        for prohibited in (
            'name="original_job_id"', 'name="to"', 'name="subject"',
            'name="smtp_password"', 'name="owner_id"',
        ):
            self.assertNotIn(prohibited,_W)

    def test_source_pinned_host_owner_inventory_must_never_take_mcp_or_form_id(self):
        for needle in (
            "trusted_source_grants",
            "grants=self._grants(ctx)",
            "owner=self._authority._owner(ctx)",
            "g.original_owner_id!=owner",
            "len(grants)>_SLOTS",
            "len({g.original_job_id for g in grants})!=len(grants)",
            "len(found)!=1",
        ):
            self.assertIn(needle,_W)

    def test_browser_requires_exact_same_signed_access_session_after_write(self):
        for needle in (
            "CoreRequestIdentity",
            "self._authority._bridge.authenticate_headers(",
            "if ctx!=verified:",
            "if self._authenticated(environ)!=ctx:",
            'environ.get("wsgi.url_scheme")!="https"',
            "original signed login revoked",
        ):
            self.assertIn(needle,_W)

    def test_form_has_independent_session_hmac_csrf_and_claim(self):
        for needle in (
            "hmac.new(self._csrf_key,data,hashlib.sha256).hexdigest()",
            'self._seal("csrf",ctx)',
            'self._seal(expected_event,ctx,form["claim"])',
            '"original-source-preview-event" if path.endswith("/preview")',
            "hmac.compare_digest(form[\"csrf\"]",
            'form["confirm"]!="yes"',
        ):
            self.assertIn(needle,_W)
        for needle in (
            "scheduled_mail_csrf_host_key",
            "scheduled_mail_owner_consent._key",
            "hmac.compare_digest(scheduled_mail_csrf_host_key,key)",
        ):
            self.assertIn(needle,_G)

    def test_origin_fetch_site_content_type_small_body_and_duplicates_denied(self):
        for needle in (
            'environ.get("HTTP_ORIGIN")!=self._origin',
            '"application/x-www-form-urlencoded"',
            '"same-origin"',
            "not 1<=int(size)<=_MAX",
            "b\"\\x00\" in raw",
            "max_num_fields=4",
            "set(parsed)!={\"csrf\",\"claim\",\"event\",\"confirm\"}",
            "len(v)!=1",
        ):
            self.assertIn(needle,_W)

    def test_only_exact_original_approval_and_revoke_with_same_rs256_bridge(self):
        for needle in (
            "self._authority.approve_from_signed_access(",
            "self._authority.revoke_from_signed_access(",
            "verified_original_csrf=True",
            "owner_clicked_exact_send=True",
            "owner_clicked_revoke=True",
            "trusted_ui_event_id=form[\"event\"]",
        ):
            self.assertIn(needle,_W)
        self.assertIn("scheduled_mail_owner_consent._bridge is not bridge",_G)

    def test_ledger_status_lookup_verifies_original_hmac_and_is_read_only(self):
        for needle in (
            "def status_for_grant(",
            "self.journal.audit_all(",
            "self._inspect_handoff(",
            "self._check(",
            "owner_hash=self._seal(",
            '"not-approved"',
            '"revoked"',
            '"already-claimed"',
        ):
            self.assertIn(needle,_C)

    def test_no_real_mail_sender_in_http_module(self):
        for prohibited in (
            ".send_email(", ".process_once(", "smtplib.SMTP(",
            "imaplib.IMAP4(", ".start()", ".send_message(",
            "requests.post(", "urllib.request.urlopen(",
        ):
            self.assertNotIn(prohibited,_W)

    def test_actual_real_wsgi_asgi_browser_tests_include_source_and_denials(self):
        self.assertEqual(_T.count("    def test_"),15)
        for needle in (
            "OriginalV9ActuallyGuardedSchedulerSMTPTests(",
            "test_real_asgi_post_owner_signed_approval_then_real_old_send_exact_once",
            "test_real_asgi_post_owner_revoke_before_original_send",
            "test_wrong_access_signature_never_renders_or_creates_owner_consent",
            "test_signed_core_post_cannot_fabricate_another_scheduled_job_or_body",
            "test_same_valid_jwt_rejected_after_local_session_revocation",
            "test_browser_post_cannot_be_submitted_from_cross_site_context",
            "test_no_mail_owner_browser_if_opt_in_not_configured",
        ):
            self.assertIn(needle,_T)

    def test_real_original_v9_scheduler_is_actually_invoked_through_signed_browser(self):
        for needle in (
            "OriginalScheduledV10GuardedMailClientFactory(",
            "self.old.scheduler,factory",
            ".process_once()",
            "self.old.receipt().state",
            '"in_doubt"',
            '"accepted"',
            '"revoked"',
        ):
            self.assertIn(needle,_T)

    def test_ci_requires_19_actual_nonroot_networkless_jwt_and_asgi_tests(self):
        for needle in (
            "test_v10_actual_original_smtp_owner_browser.py",
            "test_v10_ci_smtp_owner_browser_gateway_gate.py",
            "core_v10_scheduled_mail_consent_web.py",
            "--ci-original-owner-mail-browser",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "original_signed_owner_mail_browser_test_cases",
        ):
            self.assertIn(needle,_CI)
        self.assertIn("run.testsRun==19",_BOOT)
        self.assertIn("not run.skipped",_BOOT)

    def test_get_only_displays_source_consents_and_never_arms_smtp(self):
        for needle in (
            'if method=="GET" and path==_MAIL:',
            "self._authority.status_for_grant(grant=g)",
            'if action is not None and not self._review_only_mode:',
            'if (self._review_only_mode and path not in (',
            'original owner crash review cannot rearm mail',
            '"/approve" if state=="not-approved"',
            '"/revoke" if state=="approved"',
            "if method==\"GET\" and path==_MAIL:",
        ):
            self.assertIn(needle,_W)
        self.assertNotIn(".arm_from_active_original_owner_consent(",_W)

    def test_cutover_stays_false_and_original_user_machine_never_mounted(self):
        for needle in (
            '"real_mail_smtp_imap_network_calls":0',
            '"user_v9_volume_mounted":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_BOOT)


if __name__=="__main__":
    unittest.main()
