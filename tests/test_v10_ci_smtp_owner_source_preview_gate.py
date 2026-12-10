"""Static guards for original nine-service immutable owner inventory + safe mail preview.

Executed alongside real original v9 / signed Core ASGI/WSGI tests; no static
text assertion alone can authorize mail or production deployment.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_I=(_ROOT/"src/postmaster/core_v10_scheduled_mail_source_inventory.py").read_text()
_W=(_ROOT/"src/postmaster/core_v10_scheduled_mail_consent_web.py").read_text()
_G=(_ROOT/"src/postmaster/plugin_signed_wit_access_gateway_v10.py").read_text()
_T=(_ROOT/"tests/test_v10_actual_original_mail_source_preview.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()


class OriginalPinnedMailPreviewAdmission(unittest.TestCase):
    def test_inventory_is_real_original_physical_snapshot_and_no_live_v9(self):
        for needle in (
            "class SourcePinnedOriginalScheduledMailInventoryV10",
            "expected_original_scheduler_sha256",
            "scheduler_snapshot.is_absolute()",
            'mode=ro&immutable=1',
            "PRAGMA query_only=ON",
            "PRAGMA integrity_check",
            "PRAGMA foreign_key_check",
            "original_v3_manifest_sha256",
            "original_smtp_replay_evidence_sha256",
        ):
            self.assertIn(needle,_I)

    def test_original_scheduler_source_sha_is_checked_before_and_after(self):
        for needle in (
            "hashlib.sha256(path.read_bytes()).hexdigest()",
            "hmac.compare_digest(",
            "self._check_path()",
            "self.expected_scheduler_sha",
            '"-wal","-shm","-journal"',
            "path.is_symlink()",
        ):
            self.assertIn(needle,_I)

    def test_source_scan_cannot_expand_past_one_authenticated_owner(self):
        for needle in (
            "owner=self.authority._owner(ctx)",
            "if not isinstance(ctx,CoreRequestIdentity):",
            "WHERE owner_id=?",
            "AND action_type='scheduled_email_send'",
            "AND status='scheduled'",
            "AND schedule_type='once'",
            "_MAX_JOBS=32",
            "len(rows)>_MAX_JOBS",
        ):
            self.assertIn(needle,_I)

    def test_every_source_row_uses_existing_first_party_frozen_grant_constructor(self):
        for needle in (
            "grant_from_source_pinned_original_job(",
            "original_manifest_sha256=self.original_manifest_sha",
            "original_replay_sha256=self.original_replay_sha",
            "original_generation_sha256=self.generation",
            "grant.original_owner_id!=owner",
            "tuple(grants)",
        ):
            self.assertIn(needle,_I)

    def test_preview_requires_exact_original_grant_owner_source_and_generation(self):
        for needle in (
            "def preview_from_original_source(",
            "grant.original_owner_id!=owner",
            "grant.original_manifest_sha256!=self.original_manifest_sha",
            "grant.original_replay_sha256!=self.original_replay_sha",
            "grant.original_generation_sha256!=self.generation",
        ):
            self.assertIn(needle,_I)

    def test_preview_rehashes_original_message_approved_payload_sender_and_composer(self):
        for needle in (
            "_hash_message(message),grant.original_message_sha256",
            "grant.original_approved_payload_sha256",
            'payload.get("sender_address")!=grant.original_sender_address',
            'payload.get("idempotency_key")',
            "grant.original_composer_idempotency_key",
            "SELECT owner_id,action_type,status,payload_json",
        ):
            self.assertIn(needle,_I)

    def test_inert_url_suppression_precedes_html_escaping_and_no_remote_asset(self):
        for needle in (
            "_LINK=re.compile(",
            'text=_LINK.sub("[external link hidden]",value)',
            "return text[:limit]+",
            "html_source_as_text",
            "html_is_escaped_not_rendered:bool=True",
            "no_remote_tracking_requests:bool=True",
        ):
            self.assertIn(needle,_I)
        self.assertIn("escape(value)",_W)
        for forbidden in ('<iframe', '<img src=', '<a href=', "requests.get(", "httpx.get("):
            self.assertNotIn(forbidden,_W)

    def test_preview_must_be_only_an_explicit_signed_post(self):
        for needle in (
            '_MAIL="/owner/v10/mail"',
            "_MAIL+\"/preview\"",
            'path.endswith("/preview")',
            'self._source.preview_from_original_source(',
            '"original-source-preview-event"',
            "if self._source is None:",
        ):
            self.assertIn(needle,_G+_W)

    def test_source_preview_hmac_event_must_not_approve_mail(self):
        for needle in (
            '"original-source-preview-event" if path.endswith("/preview")',
            'else "explicit-owner-event"',
            'self._seal(expected_event,ctx,form["claim"])',
            "self._authority.approve_from_signed_access(",
        ):
            self.assertIn(needle,_W)
        self.assertIn(
            "test_source_preview_event_cannot_be_submitted_as_real_mail_approval",_T
        )
        self.assertIn(
            "test_real_owner_approval_event_cannot_fabricate_source_preview",_T
        )

    def test_gateway_requires_exact_source_inventory_instance_and_consent(self):
        for needle in (
            "scheduled_mail_source_inventory:SourcePinnedOriginalScheduledMailInventoryV10|None=None",
            "scheduled_mail_source_inventory.authority is not scheduled_mail_owner_consent",
            "scheduled_mail_grants is not scheduled_mail_source_inventory",
            "trusted_source_inventory=scheduled_mail_source_inventory",
        ):
            self.assertIn(needle,_G)

    def test_preview_never_calls_smtp_imap_or_legacy_worker(self):
        for code in (_I,_W):
            for dangerous in (
                "smtplib.SMTP(", "imaplib.IMAP4(", ".send_email(", ".process_once(",
                ".start()", "requests.post(", "urllib.request.urlopen(",
            ):
                self.assertNotIn(dangerous,code)

    def test_actual_real_asgi_mail_owner_preview_and_explicit_user_action(self):
        for needle in (
            "ActualSignedCoreMailOwnerBrowserTests(",
            "CoreV10SignedBrowserASGI(",
            "CoreV10ASGIAssembly(",
            "test_original_owner_explicit_preview_shows_real_inert_original_message",
            "test_source_pinned_owner_get_only_shows_opaque_claim_and_preview_button",
            "test_immutable_original_scheduler_digest_tamper_fails_closed",
            "test_original_live_sqlite_sidecar_is_never_used_for_immutable_preview",
            "test_external_links_escaped_inert_html_and_no_remote_asset_urls",
        ):
            self.assertIn(needle,_T)
        self.assertEqual(_T.count("    def test_"),14)

    def test_snapshot_bounds_and_cross_owner_never_mutate_original(self):
        for needle in (
            "_MAX_SOURCE=64*1024*1024",
            "_MAX_BODY=32768",
            "_MAX_FIELD=2048",
            'type(owner) is not str',
            "scheduler_snapshot.is_absolute()",
        ):
            self.assertIn(needle,_I)

    def test_cli_executes_real_signed_jwt_browser_original_snapshot_and_legacy_regressions(self):
        for needle in (
            "--ci-original-owner-mail-preview",
            "test_v10_actual_original_mail_source_preview.py",
            "test_v10_ci_smtp_owner_source_preview_gate.py",
            "core_v10_scheduled_mail_source_inventory.py",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "original_pinned_mail_preview_test_cases",
        ):
            self.assertIn(needle,_CI)
        self.assertIn("run.testsRun==16",_BOOT)
        self.assertIn("not run.skipped",_BOOT)

    def test_source_preview_cannot_grant_production_cutover_or_live_mail(self):
        for needle in (
            '"real_mail_smtp_imap_network_calls":0',
            '"user_v9_volume_mounted":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_BOOT)
        self.assertIn("production_ready:bool=False",_I)


if __name__=="__main__":
    unittest.main()
