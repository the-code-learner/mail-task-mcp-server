"""Regression for the v9.6.9 pending-preview API used by WebGUI 9.8.6.

The v9.8.5 screen mistakenly required confirmation_token (removed in v9.6.9)
and passed an invalid keyword to execute. These route-level tests cover both
POSTs, explicit approval, CSRF and no mutation on preview.
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.testclient import TestClient

from postmaster.webgui_versions_v984 import install_versions_webgui_v984


class _Base:
    def _csrf_value(self) -> str:
        return "csrf-v986-check"

    async def _verified_form(self, request):
        form=await request.form()
        if form.get("csrf") != self._csrf_value():
            return form,PlainTextResponse("Invalid CSRF",status_code=403)
        return form,None


class _Core:
    def __init__(self):
        self.preview_calls=[]
        self.execute_calls=[]

    def runtime_version_change_preview(self,operation,target_version=None):
        self.preview_calls.append((operation,target_version))
        if operation not in {"update-latest","switch-version","pin-version","rollback-version"}:
            return {"ok":False,"error":"Unsupported operation"}
        return {
            "ok":True,"approval_required":True,
            "version_change_applied":False,
            "preview_id":"pv_demo_6fd25",
            "preview_id_is_authorization":False,
            "confirmation_expires_in_seconds":300,
            "action_preview":{
                "operation":operation,"current_version":"9.8.5",
                "current_build":"v9.8.5","current_selector":"latest",
                "requested_selector":"latest",
                "target_version_ref":"v9.8.5",
            },
        }

    def runtime_version_change_execute(self,operation,target_version,preview_id=None):
        self.execute_calls.append((operation,target_version,preview_id))
        if preview_id!="pv_demo_6fd25" or target_version!="v9.8.5":
            return {"ok":False,"error":"Invalid preview"}
        return {"ok":True,"target_version_ref":target_version,"restart_scheduled":True}


def _client():
    app=Starlette()
    base=_Base()
    core=_Core()
    views=SimpleNamespace(
        render_overview=lambda *args:"<section>Previous overview</section>",
        v951=SimpleNamespace(render_system=lambda *args:"<section>Previous system</section>"),
    )
    v962=SimpleNamespace(NAV=(("system","System"),))
    v970=SimpleNamespace(NAV_GROUPS=(("Control",(("system","System","SY"),)),),
                          VIEW_LABELS={})
    install_versions_webgui_v984(app,base,core,v962,views,v970)
    return TestClient(app),core,base


class WebguiVersionPendingPreviewV986(unittest.TestCase):
    def setUp(self):
        # Existing approval/CSRF tests must remain hermetic: GitHub release
        # notes are optional display data, not update authorization.
        self.notes_patch = patch(
            "postmaster.webgui_versions_v984.release_notes_for_preview",
            new_callable=AsyncMock,
            return_value={"available": False, "title": "", "bullets": [],
                          "tag": "v9.8.5", "url": ""},
        )
        self.notes_mock = self.notes_patch.start()
        self.addCleanup(self.notes_patch.stop)

    def test_preview_renders_real_confirmation_with_server_side_preview_id(self):
        client,core,base=_client()
        with client:
            response=client.post("/dashboard/versions/preview",data={
                "csrf":base._csrf_value(),
                "operation":"update-latest",
                "target_version":"v9.8.5",
            })
        self.assertEqual(response.status_code,200,response.text[:500])
        self.assertIn("Confirm update and restart",response.text)
        self.assertIn('name="preview_id" value="pv_demo_6fd25"',response.text)
        self.assertIn('name="approved" value="yes" required',response.text)
        self.assertIn('name="target_version" value="v9.8.5"',response.text)
        self.assertNotIn('name="confirmation_token"',response.text)
        self.assertEqual(core.preview_calls,[("update-latest",None)])
        self.assertEqual(core.execute_calls,[])

    def test_update_preview_returns_accessible_popup_fragment_without_executing(self):
        client, core, base = _client()
        with client:
            response = client.post(
                "/dashboard/versions/preview",
                headers={"X-Postmaster-Preview-Modal": "1"},
                data={"csrf": base._csrf_value(), "operation": "switch-version",
                      "target_version": "v9.8.5"},
            )
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertNotIn("<!doctype html>", response.text.lower())
        self.assertIn('class="pm-vconfirm-overlay"', response.text)
        self.assertIn('role="dialog" aria-modal="true"', response.text)
        self.assertIn('data-vconfirm-dismiss', response.text)
        self.assertIn('name="preview_id" value="pv_demo_6fd25"', response.text)
        self.assertIn('name="approved" value="yes" required', response.text)
        self.assertIn('name="csrf" value="csrf-v986-check"', response.text)
        self.assertIn('action="/dashboard/versions/execute"', response.text)
        self.assertIn('Currently installed', response.text)
        self.assertIn('Selected release', response.text)
        self.assertIn('5 min 0 sec', response.text)
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertEqual(response.headers["vary"], "X-Postmaster-Preview-Modal")
        self.assertEqual(core.execute_calls, [])

    def test_fallback_confirmation_is_dark_and_usable_without_javascript(self):
        client, core, base = _client()
        with client:
            response = client.post("/dashboard/versions/preview", data={
                "csrf": base._csrf_value(), "operation": "update-latest",
            })
        self.assertEqual(response.status_code, 200)
        self.assertIn("<!doctype html>", response.text.lower())
        self.assertIn("pm-vconfirm-card", response.text)
        self.assertIn("role=\"dialog\"", response.text)
        self.assertIn("background:#172538", response.text)
        self.assertIn("style-src 'unsafe-inline'", response.headers["content-security-policy"])
        self.assertIn("default-src 'none'", response.headers["content-security-policy"])
        self.assertIn("form-action 'self'", response.headers["content-security-policy"])
        self.assertNotIn("<script", response.text)
        self.assertIn("Confirm update &amp; restart", response.text)
        self.assertEqual(core.execute_calls, [])

    def test_popup_preview_never_weakens_the_second_explicit_approval(self):
        client, core, base = _client()
        with client:
            preview = client.post("/dashboard/versions/preview",
                headers={"X-Postmaster-Preview-Modal": "1"},
                data={"csrf": base._csrf_value(), "operation": "update-latest"})
            denied = client.post("/dashboard/versions/execute", data={
                "csrf": base._csrf_value(), "operation": "update-latest",
                "target_version": "v9.8.5", "preview_id": "pv_demo_6fd25",
            })
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(core.execute_calls, [])

    def test_popup_escapes_untrusted_version_metadata(self):
        client, core, base = _client()
        original = core.runtime_version_change_preview
        def malicious_preview(*, operation, target_version=None):
            result = original(operation=operation, target_version=target_version)
            result["action_preview"]["current_build"] = '<script>alert("bad")</script>'
            result["action_preview"]["current_version"] = '<img src=x onerror=bad()>'
            return result
        core.runtime_version_change_preview = malicious_preview
        with client:
            response = client.post("/dashboard/versions/preview",
                headers={"X-Postmaster-Preview-Modal": "1"},
                data={"csrf": base._csrf_value(), "operation": "update-latest"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("<script>", response.text)
        self.assertNotIn("<img src=x", response.text)
        self.assertIn("&lt;script&gt;", response.text)
        self.assertIn("&lt;img src=x", response.text)

    def test_dashboard_script_opens_modal_only_for_version_preview(self):
        from postmaster.webgui_versions_v984 import (
            VERSIONS_SCRIPT, VERSION_CONFIRM_STYLE,
        )
        for token in (
            "X-Postmaster-Preview-Modal",
            "displayVersionModal(markup,submitter)",
            "data-vconfirm-consent",
            "submit.disabled=!approve.checked",
            "ev.key==='Escape'",
            "ev.key!=='Tab'",
            "dismissVersionModal()",
            "body:new FormData(form)",
        ):
            self.assertIn(token, VERSIONS_SCRIPT + VERSION_CONFIRM_STYLE)
        self.assertIn("HTMLFormElement.prototype.submit.call(form)", VERSIONS_SCRIPT)
        self.assertNotIn('fetch("/dashboard/versions/execute"', VERSIONS_SCRIPT)

    def test_preview_popup_includes_small_changelog_for_exact_target(self):
        self.notes_mock.return_value = {
            "available": True,
            "title": "Security and WebGUI improvements",
            "bullets": ["Fix for files", "New protected audit", "Better Mail controls"],
            "url": "https://github.com/the-code-learner/mail-task-mcp-server/"
                   "releases/tag/v9.8.5",
            "tag": "v9.8.5",
        }
        client,core,base = _client()
        with client:
            result=client.post("/dashboard/versions/preview",
                headers={"X-Postmaster-Preview-Modal":"1"},
                data={"csrf":base._csrf_value(), "operation":"switch-version",
                      "target_version":"v9.8.5"})
        self.assertEqual(result.status_code,200)
        self.assertIn("What's new in v9.8.5",result.text)
        self.assertIn("Security and WebGUI improvements",result.text)
        self.assertIn("<li>Fix for files</li>",result.text)
        self.assertIn("Read full release notes on GitHub",result.text)
        self.assertIn('rel="noopener noreferrer"',result.text)
        self.assertIn('name="approved" value="yes" required',result.text)
        self.assertIn('name="preview_id" value="pv_demo_6fd25"',result.text)
        self.assertEqual(core.execute_calls,[])
        self.notes_mock.assert_awaited_once_with("v9.8.5")

    def test_changelog_failure_does_not_approve_update_or_guess_features(self):
        self.notes_mock.return_value = {
            "available":False, "title":"", "bullets":[], "url":"", "tag":"v9.8.5"
        }
        client,core,base = _client()
        with client:
            result=client.post("/dashboard/versions/preview",
                headers={"X-Postmaster-Preview-Modal":"1"},
                data={"csrf":base._csrf_value(), "operation":"update-latest"})
        self.assertEqual(result.status_code,200)
        self.assertIn("Release notes are temporarily unavailable",result.text)
        self.assertIn("Confirm update &amp; restart",result.text)
        self.assertIn('name="approved" value="yes" required',result.text)
        self.assertEqual(core.execute_calls,[])

    def test_preview_is_read_only_and_csrf_protected(self):
        client,core,base=_client()
        with client:
            response=client.post("/dashboard/versions/preview",data={
                "csrf":"wrong","operation":"update-latest"})
        self.assertEqual(response.status_code,403)
        self.assertFalse(core.preview_calls)
        self.assertFalse(core.execute_calls)

    def test_execute_requires_explicit_second_post_and_exact_pending_id(self):
        client,core,base=_client()
        with client:
            denied=client.post("/dashboard/versions/execute",data={
                "csrf":base._csrf_value(),"operation":"update-latest",
                "target_version":"v9.8.5","preview_id":"pv_demo_6fd25",
            })
            invalid=client.post("/dashboard/versions/execute",data={
                "csrf":base._csrf_value(),"approved":"yes",
                "operation":"update-latest","target_version":"v9.8.5",
                "preview_id":"wrong",
            })
            approved=client.post("/dashboard/versions/execute",data={
                "csrf":base._csrf_value(),"approved":"yes",
                "operation":"update-latest","target_version":"v9.8.5",
                "preview_id":"pv_demo_6fd25",
            })
        self.assertEqual(denied.status_code,400)
        self.assertEqual(invalid.status_code,400)
        self.assertEqual(approved.status_code,200,approved.text[:500])
        self.assertIn("Updating Postmaster MCP",approved.text)
        self.assertIn('<span id="countdown" class="seconds">15</span>',approved.text)
        self.assertIn('const minimumMs=15000',approved.text)
        self.assertIn('location.replace(dashboard)',approved.text)
        self.assertIn('v9.8.5',approved.text)
        self.assertIn('no-store',approved.headers.get("Cache-Control",""))
        self.assertNotIn('Version change scheduled</h1>',approved.text)
        self.assertEqual(core.execute_calls,[
            ("update-latest","v9.8.5","wrong"),
            ("update-latest","v9.8.5","pv_demo_6fd25"),
        ])

    # Exact-SHA publication guard: wait >=15s and only redirect on the confirmed target build.
    def test_restart_countdown_never_resubmits_the_update_post(self):
        client,core,base=_client()
        with client:
            approved=client.post("/dashboard/versions/execute",data={
                "csrf":base._csrf_value(),"approved":"yes",
                "operation":"update-latest","target_version":"v9.8.5",
                "preview_id":"pv_demo_6fd25",
            })
        self.assertEqual(approved.status_code,200)
        self.assertIn('setTimeout(tick,250)',approved.text)
        self.assertIn('fetch("/dashboard/versions/status?update_health="',approved.text)
        self.assertNotIn('meta http-equiv="refresh"',approved.text)
        self.assertIn('running===normalize(target)',approved.text)
        self.assertIn('cache:"no-store"',approved.text)
        self.assertIn('controller.abort()',approved.text)
        self.assertNotIn('fetch("/dashboard/versions/execute"',approved.text)
        self.assertEqual(len(core.execute_calls),1)

    def test_live_release_status_has_fresh_csrf_and_never_cache_headers(self):
        from unittest.mock import patch
        client, core, base = _client()
        data = {"ok":True,"stable":"v9.8.8","beta":"v9.8.9-beta.1",
                "stable_update":True,"beta_update":False,"beta_allowed":False,
                "release_channel":"stable","current_version":"9.8.7",
                "check_status":"ok","checked_at":"2026-11-14T14:00:00Z",
                "interval_seconds":30}
        with patch("postmaster.webgui_versions_v984._release_snapshot",return_value=data):
            with client:
                response=client.get("/dashboard/versions/status")
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.headers["cache-control"],"private, no-store")
        self.assertEqual(response.json()["csrf"],base._csrf_value())
        self.assertEqual(response.json()["interval_seconds"],30)
        self.assertEqual(response.json()["beta"],"v9.8.9-beta.1")
        self.assertFalse(response.json()["beta_allowed"])
        self.assertEqual(core.execute_calls,[])

    def test_invalid_csrf_returns_helpful_refresh_message_not_unstyled_raw_error(self):
        client,core,base=_client()
        with client:
            response=client.post("/dashboard/versions/preview",data={
                "csrf":"outdated-token","operation":"switch-version",
                "target_version":"v9.8.8",
            })
        self.assertEqual(response.status_code,403)
        self.assertIn("Session expired",response.text)
        self.assertIn("Back to Updates",response.text)
        self.assertEqual(core.preview_calls,[])
        self.assertEqual(core.execute_calls,[])

    def test_preview_error_returns_clear_failure_without_execute(self):
        client,core,base=_client()
        core.runtime_version_change_preview=lambda **kwargs: {
            "ok":False,"error":"No verified releases available",
        }
        with client:
            response=client.post("/dashboard/versions/preview",data={
                "csrf":base._csrf_value(),"operation":"update-latest",
            })
        self.assertEqual(response.status_code,400)
        self.assertIn("No verified releases available",response.text)
        self.assertEqual(core.execute_calls,[])


if __name__=="__main__":
    unittest.main()
