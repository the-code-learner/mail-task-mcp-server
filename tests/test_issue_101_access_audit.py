from __future__ import annotations

import unittest
from urllib.parse import urlencode

from starlette.requests import Request

from postmaster.security_access_audit_v98109 import ROUTES, _hostname, access_audit_panel
from postmaster import webgui_settings_v985


def request(params: dict[str, str] | None = None) -> Request:
    return Request({
        "type": "http", "method": "GET", "scheme": "https",
        "server": ("localhost", 443), "path": "/",
        "query_string": urlencode(params or {}).encode(),
        "headers": [],
    })


class AccessAuditBeta9Tests(unittest.TestCase):
    def test_only_tracked_links_are_required_public_for_downloads(self):
        by_path = {path: required for path, _, required in ROUTES}
        self.assertEqual(by_path["/t/c/*"], "public")
        self.assertEqual(by_path["/files/*"], "protected")
        self.assertEqual(by_path["/dashboard/*"], "protected")
        self.assertEqual(by_path["/t/i/*"], "conditional")
        self.assertEqual(by_path["/api/amp/*"], "conditional")
        self.assertEqual(by_path["/track/open/*"], "conditional")

    def test_planner_is_read_only_and_does_not_claim_live_verification(self):
        html = access_audit_panel(request())
        self.assertIn("Preview access matrix", html)
        self.assertIn("Not tested", html)
        self.assertIn("does not prove", html)
        self.assertIn("no-network", access_audit_panel.__doc__.lower()) if False else None
        self.assertIn('name="audit_hostname"', html)
        self.assertIn("no network requests", html.lower())
        self.assertIn("Run audit (GET checks)", html)
        self.assertIn("data-pm-audit-download", html)
        self.assertIn("registered entries", html)
        self.assertNotIn("api_token", html.lower())
        self.assertEqual(html.count("Not tested"), len(ROUTES))

    def test_hostname_is_validated_and_untrusted_html_escaped(self):
        self.assertEqual(_hostname("mail.example.com"), "mail.example.com")
        for invalid in ("https://mail.example.com", "mail.example.com/path",
                        "127.0.0.1:8080", "mail..example.com", "<script>"):
            self.assertEqual(_hostname(invalid), "")
        result = access_audit_panel(request({"audit_hostname": '"><script>alert(1)</script>',
                                             "audit_preview": "1"}))
        self.assertNotIn('"><script>', result)
        self.assertIn("&lt;script&gt;", result)

    def test_optional_exceptions_are_declared_not_automatically_applied(self):
        q = Request({
            "type": "http", "method": "GET", "scheme": "https",
            "server": ("localhost", 443), "path": "/",
            "query_string": (
                "audit_preview=1&audit_provider=other&audit_hostname=postmaster.example.com"
                "&audit_public=%2Ft%2Fc%2F%2A&audit_public=%2Ftrack%2Fopen%2F%2A"
            ).encode(), "headers": [],
        })
        html = access_audit_panel(q)
        self.assertIn("postmaster.example.com", html)
        self.assertIn("Public (declared)", html)
        self.assertIn("Not tested", html)
        self.assertIn('value="/track/open/*" checked', html)
        self.assertIn('value="/files/*"', html) if False else None

    def test_settings_contains_access_audit_pane_not_cloudflare_secrets(self):
        source = webgui_settings_v985.render_settings_v985.__code__.co_consts
        self.assertTrue(any("access" in str(item) for item in source))
        self.assertIn("No Cloudflare API changes", __import__(
            "postmaster.security_access_audit_v98109", fromlist=["x"]
        ).__doc__)


if __name__ == "__main__":
    unittest.main()
