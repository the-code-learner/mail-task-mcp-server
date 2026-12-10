"""ACTUAL original immutable v9 source owner inventory + safe preview via ASGI.

Signed browser is actual first-party Core RS256 JWT WSGI/ASGI transport; no
real mail, no user v9 snapshot, no network/Portainer. Source is a frozen
first-party original nine-service V3 manifest backed offline test fixture.
"""
from __future__ import annotations

import asyncio
import hashlib
from html import escape
import os
from pathlib import Path
import re
import sqlite3
import unittest

from postmaster.core_v10_scheduled_mail_source_inventory import (
    SourcePinnedOriginalScheduledMailInventoryV10,
    V10OriginalMailSourceInventoryDenied,
    _display,
)
from postmaster.core_v10_asgi_assembly import (
    CoreV10SignedBrowserASGI,CoreV10ASGIAssembly,
)
from postmaster.core_v10_scheduled_mail_consent_web import (
    V10ScheduledMailPageDenied,
)
from test_v10_actual_original_smtp_owner_browser import (
    ActualSignedCoreMailOwnerBrowserTests,
)
from test_v10_signed_wit_access_gateway import ORIGIN,HOST

_MAIL="/owner/v10/mail"


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "actual original v9 frozen mail source owner preview needs nonroot")
class RealSourcePinnedOwnerMailPreviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ActualSignedCoreMailOwnerBrowserTests.setUpClass()

    def setUp(self):
        base=ActualSignedCoreMailOwnerBrowserTests(
            "test_real_asgi_owner_get_has_secure_browser_headers_no_mail_pii"
        )
        base.setUp()
        self.base=base
        self.addCleanup(base.doCleanups)
        old=base.old
        self.inventory=SourcePinnedOriginalScheduledMailInventoryV10(
            authority=base.consent,
            scheduler_snapshot=old.frozen,
            expected_original_scheduler_sha256=old.frozen_sha,
            original_v3_manifest_sha256=old.old.pin,
            original_smtp_replay_evidence_sha256=old.grant.original_replay_sha256,
            current_generation_sha256=old.generation,
            explicit_development_opt_in=True,
        )
        self.orig_sha=old.frozen_sha
        self.ctx=base.core.fixture.bridge.authenticate_headers(base.headers)
        self.rebind()

    def rebind(self):
        base=self.base
        core=base.core
        gateway=core.fixture.new_gateway(
            settings=core.store._settings,
            file_store_status=core.store.status,
            file_upload=core.store,
            scheduled_mail_owner_consent=base.consent,
            scheduled_mail_grants=self.inventory,
            scheduled_mail_source_inventory=self.inventory,
            scheduled_mail_csrf_host_key=b"M"*32,
        )
        base.gateway=gateway
        base.browser=CoreV10SignedBrowserASGI(
            gateway=gateway,bridge=core.fixture.bridge,
            store=core.store,public_host=HOST,
            explicit_development_opt_in=True,
        )
        base.assembly=CoreV10ASGIAssembly(
            browser=base.browser,native_scope=core.native,
            explicit_development_opt_in=True,
        )

    @staticmethod
    def form(page,action):
        segment=re.search(
            '<form method="post" action="'+re.escape(_MAIL+action)
            +'">(.*?)</form>',
            page.text,re.S,
        )
        assert segment is not None,("expected action",action,page.text[:200])
        fields=dict(re.findall(
            '<input type="hidden" name="([^"]+)" value="([^"]+)"',
            segment.group(1),
        ))
        assert set(fields)=={"csrf","claim","event","confirm"}
        return fields

    def preview(self,*,mutate_form=None,headers=None):
        async def run(client):
            page=await client.get(_MAIL,headers=self.base.headers)
            self.assertEqual(page.status_code,200,page.text[:150])
            data=self.form(page,"/preview")
            if mutate_form:
                data=mutate_form(data,page)
            result=await client.post(
                _MAIL+"/preview",data=data,
                headers=headers or {**self.base.headers,"Origin":ORIGIN,
                                   "Sec-Fetch-Site":"same-origin"},
            )
            return page,result
        return self.base.call(run)

    def test_inventory_reads_real_original_source_only_for_signed_mapped_owner(self):
        result=self.inventory(self.ctx)
        self.assertEqual(len(result),1)
        self.assertEqual(result[0],self.base.old.grant)
        self.assertEqual(self.orig_sha,
                         hashlib.sha256(self.base.old.frozen.read_bytes()).hexdigest())
        self.assertEqual(self.base.old.client.sent,[])

    def test_source_pinned_owner_get_only_shows_opaque_claim_and_preview_button(self):
        page=self.base.call(lambda c:c.get(
            _MAIL,headers=self.base.headers,
        ))
        self.assertEqual(page.status_code,200)
        self.assertIn('action="'+_MAIL+'/preview"',page.text)
        self.assertIn('action="'+_MAIL+'/approve"',page.text)
        self.assertNotIn(self.base.old.job,page.text)
        self.assertNotIn(self.base.old.payload["message"]["subject"],page.text)
        self.assertNotIn(self.base.old.payload["message"]["to"][0],page.text)
        self.assertEqual(self.base.old.client.sent,[])

    def test_original_owner_explicit_preview_shows_real_inert_original_message(self):
        page,response=self.preview()
        self.assertEqual(response.status_code,200,response.text[:300])
        self.assertIn("HTML source, never rendered",response.text)
        self.assertIn(self.base.old.payload["message"]["subject"],response.text)
        self.assertIn(self.base.old.payload["message"]["to"][0],response.text)
        self.assertIn(self.base.old.grant.original_sender_address,response.text)
        self.assertEqual(self.base.consent.status_for_grant(
            grant=self.base.old.grant,
        ),"not-approved")
        self.assertEqual(self.base.old.client.sent,[])
        self.assertIn("default-src 'none'",response.headers["content-security-policy"])

    def test_source_preview_event_cannot_be_submitted_as_real_mail_approval(self):
        async def send(c):
            page=await c.get(_MAIL,headers=self.base.headers)
            form=self.form(page,"/preview")
            return await c.post(
                _MAIL+"/approve",data=form,
                headers={**self.base.headers,"Origin":ORIGIN},
            )
        denied=self.base.call(send)
        self.assertEqual(denied.status_code,403)
        self.assertEqual(self.base.consent.status_for_grant(
            grant=self.base.old.grant,
        ),"not-approved")

    def test_real_owner_approval_event_cannot_fabricate_source_preview(self):
        # The approval form's confirmation is a CHECKBOX, not a hidden
        # input; obtain the actual Core HMAC action tag directly instead
        # of incorrectly parsing a checked-only field from GET HTML.
        def substitute(data,page):
            approve_event=self.base.gateway._mail._seal(
                "explicit-owner-event",self.ctx,data["claim"],
            )
            self.assertNotEqual(data["event"],approve_event)
            return {**data,"event":approve_event}
        _,denied=self.preview(mutate_form=substitute)
        self.assertEqual(denied.status_code,403)
        self.assertEqual(self.base.old.client.sent,[])

    def test_other_job_claim_never_selects_any_original_source_preview(self):
        _,denied=self.preview(mutate_form=lambda data,page:{
            **data,"claim":"f"*64,
        })
        self.assertEqual(denied.status_code,403)

    def test_cross_origin_and_cross_site_source_preview_are_denied(self):
        for headers in (
            {**self.base.headers,"Origin":"https://evil.example.test"},
            {**self.base.headers,"Origin":ORIGIN,"Sec-Fetch-Site":"cross-site"},
        ):
            with self.subTest(headers=list(headers)):
                _,denied=self.preview(headers=headers)
                self.assertEqual(denied.status_code,403)
        self.assertEqual(self.base.old.client.sent,[])

    def test_immutable_original_scheduler_digest_tamper_fails_closed(self):
        original=self.base.old.frozen
        raw=original.read_bytes()
        original.write_bytes(raw+b"tamper-original-v9-scheduler")
        with self.assertRaises(V10OriginalMailSourceInventoryDenied):
            self.inventory(self.ctx)
        response=self.base.call(lambda c:c.get(_MAIL,headers=self.base.headers))
        self.assertEqual(response.status_code,403)
        self.assertEqual(self.base.old.client.sent,[])

    def test_original_live_sqlite_sidecar_is_never_used_for_immutable_preview(self):
        sidecar=Path(str(self.base.old.frozen)+"-wal")
        sidecar.write_bytes(b"synthetic-untrusted-wal")
        self.addCleanup(lambda:sidecar.unlink(missing_ok=True))
        with self.assertRaises(V10OriginalMailSourceInventoryDenied):
            self.inventory(self.ctx)
        self.assertEqual(self.base.old.client.sent,[])

    def test_huge_original_source_snapshot_denied_by_bounded_admission(self):
        original=self.base.old.frozen
        with original.open("ab") as f:
            f.truncate(64*1024*1024+1)
        with self.assertRaises(V10OriginalMailSourceInventoryDenied):
            self.inventory(self.ctx)

    def test_source_owner_change_and_generation_repin_denied_without_mail(self):
        self.inventory.generation="f"*64
        with self.assertRaises(V10OriginalMailSourceInventoryDenied):
            self.inventory.preview_from_original_source(
                ctx=self.ctx,grant=self.base.old.grant,
            )
        self.assertEqual(self.base.old.client.sent,[])

    def test_external_links_escaped_inert_html_and_no_remote_asset_urls(self):
        dangerous=(
            '<script>alert(1)</script><img src="https://tracking.example/1">'
            '\nvisit http://provider.example/download?auth=xyz '
            'ftp://private.example/file www.example.test/path'
        )
        redacted=_display(dangerous,32768)
        final=escape(redacted)
        self.assertNotIn("https://",final)
        self.assertNotIn("http://",final)
        self.assertNotIn("ftp://",final)
        self.assertNotIn("www.example",final)
        self.assertNotIn("<script>",final)
        self.assertNotIn("<img",final)
        self.assertIn("&lt;script&gt;",final)
        self.assertIn("[external link hidden]",final)

    def test_long_original_source_body_is_bounded_and_urls_still_hidden(self):
        result=_display("A"*(32768+20)+" https://example.test/t",32768)
        self.assertLessEqual(len(result),32768+50)
        self.assertNotIn("https://",result)
        self.assertIn("[preview truncated]",result)

    def test_original_owner_source_inventory_must_be_same_exact_gateway_object(self):
        with self.assertRaises(TypeError):
            self.base.core.fixture.new_gateway(
                settings=self.base.core.store._settings,
                file_store_status=self.base.core.store.status,
                file_upload=self.base.core.store,
                scheduled_mail_owner_consent=self.base.consent,
                scheduled_mail_grants=lambda ctx:self.inventory(ctx),
                scheduled_mail_source_inventory=self.inventory,
                scheduled_mail_csrf_host_key=b"M"*32,
            )
        self.assertEqual(self.base.old.client.sent,[])


if __name__=="__main__":
    unittest.main()
