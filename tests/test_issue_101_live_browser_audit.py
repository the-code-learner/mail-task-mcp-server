from __future__ import annotations

import unittest
from types import SimpleNamespace
from urllib.parse import urlencode

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Mount, Route

from postmaster.security_access_audit_v98109 import (
    ROUTES, access_audit_panel, runtime_route_inventory,
)
from postmaster.security_access_audit_runner_v981011 import AUDIT_PROBES, AUDIT_SCRIPT
from postmaster.security_access_audit_probe_v981012 import PUBLIC_AUDIT_MARKER
from postmaster import webgui_settings_v985


def fake_request(params=None, app=None):
    scope = {
        "type": "http", "scheme": "https", "method": "GET",
        "path": "/", "server": ("postmaster.example.test", 443),
        "query_string": urlencode(params or {}).encode(), "headers": [],
    }
    if app is not None:
        scope["app"] = app
    return Request(scope)


def route(request):
    return PlainTextResponse("ok")


class LiveAccessAuditTests(unittest.TestCase):
    def test_probe_set_matches_declared_routes_and_invalid_tokens_only(self):
        self.assertEqual([row["family"] for row in AUDIT_PROBES],
                         [row[0] for row in ROUTES])
        self.assertEqual(len(AUDIT_PROBES), 9)
        by_path = {row["family"]: row["path"] for row in AUDIT_PROBES}
        self.assertEqual(by_path["/dashboard/*"], "/dashboard/view/system")
        self.assertEqual(by_path["/"], "/")
        self.assertEqual(by_path["/mcp*"], "/mcp")
        self.assertEqual(by_path["/t/c/*"], "/t/c/{installation-private-audit-token}")
        self.assertEqual(PUBLIC_AUDIT_MARKER, "tc-v1")
        self.assertEqual(by_path["/track/open/*"],
                         "/track/open/__postmaster_audit_invalid_token__.gif")
        for family in ("/files/*", "/track/open/*", "/t/i/*", "/api/amp/*"):
            self.assertIn("__postmaster_audit_invalid", by_path[family])
        self.assertFalse(any("https:" in x["path"] for x in AUDIT_PROBES))

    def test_opt_in_browser_get_enforces_same_origin_no_cookies_no_redirects(self):
        for term in (
            "method:'GET'", "mode:'same-origin'", "credentials,",
            "redirect:'manual'", "cache:'no-store'", "referrerPolicy:'no-referrer'",
            "new URL(path, location.origin)", "probe(actualPath,'omit')",
            "probe(actualPath,'same-origin')", "MAX_MS = 4000",
            "res.body.cancel()", "requested!==here", "location.protocol!=='https:'",
            "btn.disabled=true",
        ):
            with self.subTest(term=term):
                self.assertIn(term, AUDIT_SCRIPT)
        self.assertNotIn("method:'POST'", AUDIT_SCRIPT)
        self.assertNotIn("credentials:'include'", AUDIT_SCRIPT)
        self.assertNotIn("new URL(requested", AUDIT_SCRIPT)
        self.assertNotIn("get_synthetic_probe_path", AUDIT_SCRIPT)
        self.assertNotIn("document.cookie", AUDIT_SCRIPT)
        self.assertNotIn("response.text()", AUDIT_SCRIPT)
        self.assertNotIn("res.json()", AUDIT_SCRIPT)

    def test_redirects_and_token_404_are_not_certified_as_protected_or_public(self):
        for marker in (
            "opaqueredirect", "Redirect (not followed)",
            "Public access not established", "Invalid test token",
            "Protection not verified",
            "Likely authentication gate", "Provider not independently proven",
            "Origin exposed without credentials", "originMarker",
            "tokenType:'synthetic /t/c/* probe; invalid placeholders elsewhere'",
            "Synthetic public link probe confirmed",
            "res.headers.get('x-postmaster-audit-probe')==='tc-v1'",
            "anon.status===204 && anon.auditMarker",
            "privateTcProbe=panel.dataset.pmAuditTcProbe",
            "NOT a certified security audit",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, AUDIT_SCRIPT)

    def test_browser_report_is_local_and_excludes_response_secrets(self):
        self.assertIn("JSON.stringify(lastReport,null,2)", AUDIT_SCRIPT)
        self.assertIn("URL.createObjectURL(blob)", AUDIT_SCRIPT)
        self.assertIn("URL.revokeObjectURL(url)", AUDIT_SCRIPT)
        self.assertIn("const status = res.status", AUDIT_SCRIPT)
        self.assertIn("Download JSON report", access_audit_panel(fake_request()))
        for forbidden in ("authorizationHeader", "Set-Cookie", "cookieJar",
                          "fetch('https://", "readAsText(", ".text()"):
            self.assertNotIn(forbidden, AUDIT_SCRIPT)

    def test_button_requires_operator_action_and_never_submit(self):
        html = access_audit_panel(fake_request({"audit_hostname":"postmaster.example.test"}))
        self.assertIn('data-pm-audit-form="1"', html)
        self.assertIn('<button type="button" class="primary" data-pm-audit-run="1">', html)
        self.assertIn("Run audit (GET checks)", html)
        self.assertIn("Not started.", html)
        self.assertIn("At most 18", html.replace("at most 18", "At most 18"))
        self.assertIn("No email is sent", html)
        self.assertIn("Actual result", html)
        self.assertEqual(html.count('data-pm-audit-route="'), len(ROUTES))
        self.assertEqual(html.count("Not tested"), len(ROUTES))

    def test_full_actual_runtime_inventory_includes_mounts_and_method_sets(self):
        app = Starlette(routes=[
            Route("/", route, methods=["GET"]),
            Route("/dashboard/send", route, methods=["POST"]),
            Mount("/mcp", routes=[Route("/health", route, methods=["GET"])]),
        ])
        inventory = runtime_route_inventory(fake_request(app=app))
        self.assertTrue(any(path=="/" and "GET" in methods for path,methods in inventory))
        self.assertTrue(any(path=="/dashboard/send" and "POST" in methods
                            for path,methods in inventory))
        self.assertTrue(any(path=="/mcp/health" for path,_ in inventory))
        html = access_audit_panel(fake_request(app=app))
        self.assertIn("Runtime HTTP route inventory", html)
        self.assertIn("/dashboard/send", html)
        self.assertIn("POST", html)
        self.assertIn("/mcp/health", html)

    def test_route_inventory_is_bounded_and_malicious_paths_are_escaped(self):
        app = SimpleNamespace(router=SimpleNamespace(routes=[
            SimpleNamespace(path=f"/route-{n}", methods={"GET"}) for n in range(300)
        ] + [SimpleNamespace(path="<script>alert(1)</script>", methods={"POST"})]))
        records = runtime_route_inventory(fake_request(app=app), limit=50)
        self.assertEqual(len(records), 50)
        app2 = SimpleNamespace(router=SimpleNamespace(
            routes=[SimpleNamespace(path="<img src=x onerror=x>", methods={"GET"})]))
        html = access_audit_panel(fake_request(app=app2))
        self.assertNotIn("<img src=x onerror=x>", html)
        self.assertIn("&lt;img src=x onerror=x&gt;", html)

    def test_settings_shell_includes_injected_script_only_once(self):
        # The lazy settings panel itself is injected via innerHTML; executable
        # listeners therefore live in the global shell script, not in HTML.
        self.assertIn("AUDIT_SCRIPT", webgui_settings_v985.install_settings_v985.__code__.co_names)
        self.assertIn('id="postmaster-access-audit-v981011"', AUDIT_SCRIPT)


if __name__ == "__main__":
    unittest.main()
