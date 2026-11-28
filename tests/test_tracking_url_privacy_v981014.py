from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response

from postmaster.webgui_links_v984 import (
    render_tracked_links_v984, install_tracked_links_webgui_v984,
)
from postmaster.webgui_tracking_v984 import _event_html


TRACKED = "https://postmaster.example.test/t/c/glnk_SuperSecretToken"
DEST = "https://other.example.test/download?key=secret"


class FakeBase:
    def __init__(self, *, csrf_ok=True, form=None):
        self.csrf_ok = csrf_ok
        self.form = form or {
            "owner_id": "alpha", "project_id": "p1", "tracked_link_id": "link1",
        }

    def _csrf_value(self):
        return "test-csrf-value"

    async def _verified_form(self, request):
        if not self.csrf_ok:
            return {}, Response(status_code=403)
        return self.form, None


class FakeCore:
    def __init__(self):
        self.calls = []

    def list_tracked_links(self, **params):
        self.calls.append(params)
        return {"ok": True, "links": [{
            "id": "link1", "owner_id": "alpha", "project_id": "p1",
            "label": "Asset", "target_type": "url",
            "destination_url": DEST, "tracked_url": TRACKED,
            "status": "active", "created_at": "2026-11-28",
            "total_clicks": 10,
        }]}


def req(path: str, method: str = "GET"):
    return Request({
        "type": "http", "path": path, "method": method,
        "query_string": b"", "headers": [],
    })


class TrackingURLPrivacyTests(unittest.TestCase):
    def setUp(self):
        patchers = [
            patch("postmaster.webgui_links_v984.owners",
                  return_value=[{"id": "alpha", "display_name": "Alpha"}]),
            patch("postmaster.webgui_links_v984.active_projects",
                  return_value=[{"id": "p1", "owner_id": "alpha", "name": "Project"}]),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def test_tracking_dashboard_has_no_original_url_or_clickable_remote_anchor(self):
        result = _event_html({
            "event_kind": "tracked_url_click", "original_url": DEST,
            "label": "Something " + TRACKED,
            "email_subject": "not relevant",
        })
        self.assertNotIn(DEST, result)
        self.assertNotIn(TRACKED, result)
        self.assertNotIn('<a href="https://', result)
        self.assertIn("URL hidden", result)

        email = _event_html({
            "event_kind": "email_click", "original_url": TRACKED,
            "email_subject": "Visit " + TRACKED,
        })
        self.assertNotIn(TRACKED, email)
        self.assertIn("URL hidden", email)

    def test_manager_only_renders_identifiers_and_reveal_button(self):
        html = render_tracked_links_v984(FakeBase(), FakeCore(),
                                         req("/dashboard/view/tracking"))
        self.assertIn("Reveal URL (explicit)", html)
        self.assertIn('/dashboard/tracked-links/reveal', html)
        self.assertNotIn(TRACKED, html)
        self.assertNotIn(DEST, html)
        self.assertIn('name="csrf"', html)
        self.assertIn('name="tracked_link_id"', html)

    def test_post_only_reveals_exact_authorized_link_no_tracking_side_effect(self):
        base = FakeBase()
        core = FakeCore()
        app = Starlette()
        install_tracked_links_webgui_v984(app, base, core)
        route = next(
            x for x in app.routes
            if x.path == "/dashboard/tracked-links/reveal"
        )
        self.assertEqual(route.methods, {"POST"})
        result = asyncio.run(route.endpoint(req(route.path, "POST")))
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.media_type, "text/plain")
        output = result.body.decode()
        self.assertIn(TRACKED, output)
        self.assertIn(DEST, output)
        self.assertNotIn("<a", output)
        self.assertEqual(result.headers.get("cache-control"), "no-store, max-age=0")
        self.assertEqual(result.headers.get("referrer-policy"), "no-referrer")
        self.assertIn("default-src 'none'", result.headers["content-security-policy"])
        self.assertEqual(len(core.calls), 1)
        self.assertFalse(core.calls[0]["active_only"])

    def test_reveal_requires_valid_csrf_scope_and_link_identifier(self):
        app = Starlette()
        base = FakeBase(csrf_ok=False)
        core = FakeCore()
        install_tracked_links_webgui_v984(app, base, core)
        route = next(x for x in app.routes if x.path == "/dashboard/tracked-links/reveal")
        response = asyncio.run(route.endpoint(req(route.path, "POST")))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(core.calls, [])

        base.csrf_ok = True
        base.form = {"owner_id": "alpha", "project_id": "p1",
                     "tracked_link_id": "unknown"}
        response = asyncio.run(route.endpoint(req(route.path, "POST")))
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(TRACKED, response.body.decode())


if __name__ == "__main__":
    unittest.main()
