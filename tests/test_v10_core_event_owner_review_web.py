"""15 genuine original Core-session + HMAC event owner WSGI security cases.

In-process HTTPS-origin WSGI request simulation. No live server, JWT
issuer, public bind, external guest, user machine, SMTP or mail data.
The actual SQLite owner session, HMAC source and terminal WAL are real.
"""
from __future__ import annotations

from html.parser import HTMLParser
from io import BytesIO
from pathlib import Path
from urllib.parse import urlencode
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_event_owner_review_web_v10 import (
    AuthenticatedCoreEventReviewOwner,
    OriginalCoreEventOwnerReviewWSGI,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
# Import the original TestCase THROUGH the module so unittest discovery
# does not accidentally register and rerun its 15 tests as this module's.
import test_v10_core_disabled_event_owner_review as _original_core_test_fixture

_ORIGIN="https://127.0.0.1:8443"
_PATH="/v10/core-event-review"


class _Inputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields={}
    def handle_starttag(self,tag,attrs):
        if tag=="input":
            d=dict(attrs)
            if d.get("type")=="hidden":
                self.fields[d["name"]]=d["value"]


class RealOriginalCoreOwnerWebReviewTests(unittest.TestCase):
    def setUp(self):
        # Reuse actual CoreAuthorityLedger+two original HMAC WAL fixtures,
        # not a mocked owner or fake in-memory event/consent ledger.
        self.core=_original_core_test_fixture.CoreOriginalOwnerQuarantineAfterPluginDisableTests(
            "test_owner_can_permanently_quarantine_in_doubt_after_plugin_removed",
        )
        self.core.setUp()
        self.addCleanup(self.core.doCleanups)
        self.auth=AuthenticatedCoreEventReviewOwner(
            self.core.caller,self.core.session,
        )
        self.app=OriginalCoreEventOwnerReviewWSGI(
            review=self.core.review,
            trusted_owner_identity=lambda environ:environ.get(
                "postmaster.authenticated_original_owner"
            ),
            allowed_local_https_origin=_ORIGIN,
            independent_csrf_host_key=b"D"*32,
            explicit_development_opt_in=True,
        )

    def request(self,method="GET",path=_PATH,fields=None,*,override=None,
                authenticated=True):
        environ={
            "wsgi.url_scheme":"https",
            "HTTP_HOST":"127.0.0.1:8443",
            "HTTP_SEC_FETCH_SITE":"same-origin",
            "REQUEST_METHOD":method,
            "PATH_INFO":path,
            "QUERY_STRING":"",
        }
        if authenticated:
            environ["postmaster.authenticated_original_owner"]=self.auth
        if method=="POST":
            raw=urlencode(fields or {}).encode("utf-8")
            environ.update({
                "HTTP_ORIGIN":_ORIGIN,
                "CONTENT_TYPE":"application/x-www-form-urlencoded",
                "CONTENT_LENGTH":str(len(raw)),
                "wsgi.input":BytesIO(raw),
            })
        if override:
            environ.update(override)
        response={}
        def start(status,headers):
            response["status"]=status
            response["headers"]=dict(headers)
        response["body"]=b"".join(self.app(environ,start)).decode("utf-8")
        return response

    def stage(self):
        csrf=self.app._csrf(self.auth)
        return self.request("POST",_PATH+"/stage",{
            "csrf":csrf,"event_id":self.core.event,
            "claim_hash":self.core.claim,"confirm":"stage",
        })

    def staged_fields(self):
        response=self.stage()
        self.assertEqual(response["status"],"200 OK",response["body"])
        parsed=_Inputs()
        parsed.feed(response["body"])
        self.assertEqual(set(parsed.fields),{
            "csrf","event_id","claim_hash","session_sha256",
            "nonce","expires_epoch","review_mac",
        })
        return parsed.fields

    def test_owner_get_view_is_readonly_and_renders_only_original_pending_event(self):
        self.core.disable()
        response=self.request()
        self.assertEqual(response["status"],"200 OK")
        self.assertIn("Uncertain original events",response["body"])
        self.assertIn("example.crm",response["body"])
        self.assertIn(self.core.event,response["body"])
        self.assertNotIn("<script",response["body"])
        self.assertEqual(response["headers"]["Cache-Control"],
                         "no-store, private, max-age=0")
        self.assertIn("default-src 'none'",response["headers"]["Content-Security-Policy"])
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_two_real_https_post_confirmations_terminally_quarantine_disabled_plugin(self):
        self.core.disable()
        fields=self.staged_fields()
        result=self.request("POST",_PATH+"/confirm",{
            **fields,"confirm":"quarantine",
        })
        self.assertEqual(result["status"],"200 OK",result["body"])
        self.assertIn("Event quarantined",result["body"])
        self.assertEqual(self.core.status()["operator_review"],1)
        self.assertEqual(self.core.status()["attempts_replayable_after_crash"],0)
        self.assertFalse(self.core.authority.is_active_installation(
            self.core.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.core.source.audit_all()["event_count"],1)

    def test_http_without_real_https_is_denied_even_with_valid_session(self):
        response=self.request(override={"wsgi.url_scheme":"http"})
        self.assertEqual(response["status"],"403 Forbidden")
        self.assertNotIn(self.core.event,response["body"])

    def test_unsigned_http_headers_never_inject_core_authenticated_owner(self):
        response=self.request(authenticated=False,override={
            "HTTP_X_USER":"alice",
            "HTTP_X_TENANT":"tenant-a",
            "HTTP_X_POSTMASTER_SESSION":self.core.session,
        })
        self.assertEqual(response["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_cross_origin_post_rejected_before_review_intent_created(self):
        result=self.request("POST",_PATH+"/stage",{
            "csrf":self.app._csrf(self.auth),
            "event_id":self.core.event,
            "claim_hash":self.core.claim,"confirm":"stage",
        },override={"HTTP_ORIGIN":"https://evil.example.invalid"})
        self.assertEqual(result["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_wrong_host_and_cross_site_fetch_metadata_are_denied(self):
        for changed in (
            {"HTTP_HOST":"evil.example.invalid"},
            {"HTTP_SEC_FETCH_SITE":"cross-site"},
        ):
            with self.subTest(changed=changed):
                self.assertEqual(
                    self.request(override=changed)["status"],"403 Forbidden",
                )
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_missing_csrf_and_duplicate_csrf_fields_are_denied(self):
        result=self.request("POST",_PATH+"/stage",{
            "csrf":"f"*64,
            "event_id":self.core.event,
            "claim_hash":self.core.claim,"confirm":"stage",
        })
        self.assertEqual(result["status"],"403 Forbidden")
        csrf=self.app._csrf(self.auth)
        duplicated=(
            "csrf="+csrf+"&csrf="+csrf+
            "&event_id="+self.core.event+
            "&claim_hash="+self.core.claim+"&confirm=stage"
        ).encode()
        response=self.request("POST",_PATH+"/stage",override={
            "CONTENT_LENGTH":str(len(duplicated)),
            "wsgi.input":BytesIO(duplicated),
        })
        self.assertEqual(response["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_signed_review_intent_tamper_cannot_commit(self):
        fields=self.staged_fields()
        fields["nonce"]="f"*32
        result=self.request("POST",_PATH+"/confirm",{
            **fields,"confirm":"quarantine",
        })
        self.assertEqual(result["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_session_revocation_between_stage_and_confirm_denied(self):
        fields=self.staged_fields()
        self.core.authority.revoke_session_by_host(
            self.core.session,authorized_actor="alice",user_confirmed=True,
        )
        result=self.request("POST",_PATH+"/confirm",{
            **fields,"confirm":"quarantine",
        })
        self.assertEqual(result["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_other_authenticated_actor_same_tenant_sees_no_original_events(self):
        caller=TrustedCaller("bob","tenant-a")
        session=self.core.authority.start_session_by_host(
            caller,ttl_seconds=3600,
            authenticated_actor="bob",verified_login=True,
        )
        wrong=AuthenticatedCoreEventReviewOwner(caller,session)
        response=self.request(override={
            "postmaster.authenticated_original_owner":wrong,
        })
        self.assertEqual(response["status"],"200 OK")
        self.assertIn("No uncertain events",response["body"])
        self.assertNotIn(self.core.event,response["body"])
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_future_or_invalid_confirmation_epoch_denied_without_journal_change(self):
        fields=self.staged_fields()
        fields["expires_epoch"]="0000009999999999"
        response=self.request("POST",_PATH+"/confirm",{
            **fields,"confirm":"quarantine",
        })
        self.assertEqual(response["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_replay_final_confirmation_does_not_restore_or_duplicate_accepted_effect(self):
        fields=self.staged_fields()
        first=self.request("POST",_PATH+"/confirm",{
            **fields,"confirm":"quarantine",
        })
        self.assertEqual(first["status"],"200 OK")
        second=self.request("POST",_PATH+"/confirm",{
            **fields,"confirm":"quarantine",
        })
        self.assertEqual(second["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["operator_review"],1)

    def test_post_body_over_limit_and_wrong_content_type_fail_closed(self):
        csrf=self.app._csrf(self.auth)
        form={
            "csrf":csrf,"event_id":self.core.event,
            "claim_hash":self.core.claim,"confirm":"stage",
        }
        a=self.request("POST",_PATH+"/stage",form,override={
            "CONTENT_LENGTH":"4097",
        })
        b=self.request("POST",_PATH+"/stage",form,override={
            "CONTENT_TYPE":"application/json",
        })
        self.assertEqual(a["status"],"403 Forbidden")
        self.assertEqual(b["status"],"403 Forbidden")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_unexpected_post_action_and_get_with_query_do_not_mutate(self):
        a=self.request("POST",_PATH+"/send",{
            "csrf":self.app._csrf(self.auth),
            "event_id":self.core.event,
            "claim_hash":self.core.claim,"confirm":"stage",
        })
        b=self.request(override={"QUERY_STRING":"retry=yes"})
        self.assertEqual(a["status"],"404 Not Found")
        self.assertEqual(b["status"],"404 Not Found")
        self.assertEqual(self.core.status()["in_doubt"],1)

    def test_no_external_content_or_guest_execution_in_owner_review_web_source(self):
        source=(
            Path(__file__).resolve().parents[1]/
            "src/postmaster/plugin_core_event_owner_review_web_v10.py"
        ).read_text()
        for forbidden in (
            "import requests","import httpx","import subprocess",
            "postmaster_plugin_","send_email(","process_once(",
            "javascript:","<script", "https://cdn.",
            "asyncio.create_task","docker run",
        ):
            self.assertNotIn(forbidden,source)
        self.assertEqual(self.core.status()["in_doubt"],1)


if __name__=="__main__":
    unittest.main()
