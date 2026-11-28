from __future__ import annotations

import asyncio
import unittest

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import RedirectResponse
from starlette.routing import Route

from postmaster.security_access_audit_probe_v981012 import (
    PUBLIC_AUDIT_PATH, PUBLIC_AUDIT_MARKER,
    install_public_link_audit_probe, synthetic_public_link_probe,
)
from postmaster.security_access_audit_runner_v981011 import AUDIT_PROBES, AUDIT_SCRIPT


class SyntheticPublicTrackedLinkAuditTests(unittest.TestCase):
    def test_probe_is_fixed_path_and_not_a_real_tracking_token(self):
        self.assertEqual(PUBLIC_AUDIT_PATH, "/t/c/__postmaster_access_audit_v1__")
        self.assertEqual(PUBLIC_AUDIT_MARKER, "tc-v1")
        self.assertEqual(
            next(item["path"] for item in AUDIT_PROBES if item["family"] == "/t/c/*"),
            PUBLIC_AUDIT_PATH,
        )
        self.assertIn("anon.status===204 && anon.auditMarker", AUDIT_SCRIPT)
        self.assertIn("Synthetic public link probe confirmed", AUDIT_SCRIPT)
        self.assertIn("x-postmaster-audit-probe", AUDIT_SCRIPT)
        self.assertNotIn("fetch('https://", AUDIT_SCRIPT)

    def test_handler_has_no_store_or_tracking_side_effects(self):
        # The function's compiled names, not its explanatory comments,
        # must remain free of tracking/database/service dependencies.
        names = synthetic_public_link_probe.__code__.co_names
        for forbidden in (
            "record_click", "record_open", "analytics_store", "link_store",
            "file_store", "redirect", "get_by_token", "logger", "schedule",
        ):
            self.assertNotIn(forbidden, names)
        async def exercise():
            request = Request({"type": "http", "method": "GET",
                               "path": PUBLIC_AUDIT_PATH, "query_string": b"",
                               "headers": []})
            response = await synthetic_public_link_probe(request)
            return response
        response = asyncio.run(exercise())
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.body, b"")
        self.assertEqual(response.headers.get("x-postmaster-audit-probe"), "tc-v1")
        self.assertIn("no-store", response.headers.get("cache-control", ""))
        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")
        self.assertNotIn("location", response.headers)
        self.assertNotIn("set-cookie", response.headers)

    def test_route_precedes_generic_tracker_and_never_invokes_it(self):
        events = []
        async def fake_tracking(request):
            events.append(request.path_params["token"])
            return RedirectResponse("https://example.test/real-link", status_code=302)
        app = Starlette(routes=[
            Route("/t/c/{token}", fake_tracking, methods=["GET"]),
        ])
        install_public_link_audit_probe(app)
        install_public_link_audit_probe(app)
        paths = [route.path for route in app.routes]
        self.assertEqual(paths.count(PUBLIC_AUDIT_PATH), 1)
        self.assertLess(paths.index(PUBLIC_AUDIT_PATH), paths.index("/t/c/{token}"))

        async def exercise():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="https://postmaster.example.test",
                follow_redirects=False,
            ) as client:
                synthetic = await client.get(PUBLIC_AUDIT_PATH)
                synthetic_head = await client.head(PUBLIC_AUDIT_PATH)
                old = await client.get("/t/c/lt_synthetic_real_test")
                return synthetic, synthetic_head, old
        synthetic, synthetic_head, old = asyncio.run(exercise())
        self.assertEqual(synthetic.status_code, 204)
        self.assertEqual(synthetic_head.status_code, 204)
        self.assertEqual(synthetic.headers.get("x-postmaster-audit-probe"), "tc-v1")
        self.assertEqual(synthetic_head.headers.get("x-postmaster-audit-probe"), "tc-v1")
        self.assertEqual(synthetic.content, b"")
        self.assertEqual(old.status_code, 302)
        self.assertEqual(events, ["lt_synthetic_real_test"])

    def test_real_runtime_inserts_static_route_before_final_tracking_wrappers(self):
        from postmaster import runtime
        routes = [route for route in runtime.app.router.routes
                  if isinstance(route, Route)]
        paths = [route.path for route in routes]
        self.assertIn(PUBLIC_AUDIT_PATH, paths)
        self.assertIn("/t/c/{token}", paths)
        self.assertLess(paths.index(PUBLIC_AUDIT_PATH), paths.index("/t/c/{token}"))
        route = routes[paths.index(PUBLIC_AUDIT_PATH)]
        self.assertTrue({"GET", "HEAD"}.issubset(route.methods))


if __name__ == "__main__":
    unittest.main()
