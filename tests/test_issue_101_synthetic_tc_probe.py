from __future__ import annotations

import asyncio
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import RedirectResponse
from starlette.routing import Route

from postmaster.security_access_audit_probe_v981012 import (
    PUBLIC_AUDIT_MARKER, _load_or_create_private_token,
    install_public_link_audit_probe, synthetic_public_link_probe,
)
from postmaster.security_access_audit_runner_v981011 import AUDIT_PROBES, AUDIT_SCRIPT
from postmaster.security_access_audit_v98109 import access_audit_panel


class InstallationScopedPublicLinkAuditTests(unittest.TestCase):
    def test_installation_generated_token_is_persistent_private_and_unique(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root, "a.secret"), Path(root, "b.secret")
            first = _load_or_create_private_token(a)
            self.assertEqual(len(first), 43)
            self.assertEqual(first, _load_or_create_private_token(a))
            self.assertNotEqual(first, _load_or_create_private_token(b))
            self.assertEqual(stat.S_IMODE(a.stat().st_mode), 0o600)
            self.assertNotIn(first, AUDIT_SCRIPT)
            self.assertNotIn(first, repr(AUDIT_PROBES))
            self.assertNotIn("access_audit_v1", first)

    def test_permission_or_symlink_tampering_fails_closed(self):
        with tempfile.TemporaryDirectory() as root:
            secret = Path(root, "bad.secret")
            secret.write_text("a" * 43)
            secret.chmod(0o644)
            with self.assertRaises(PermissionError):
                _load_or_create_private_token(secret)
            secret.unlink()
            target = Path(root, "target.secret")
            target.write_text("b" * 43)
            secret.symlink_to(target)
            with self.assertRaises(OSError):
                _load_or_create_private_token(secret)

    def test_handler_does_not_reference_any_tracking_or_storage_services(self):
        names = synthetic_public_link_probe.__code__.co_names
        for forbidden in ("record_click", "record_open", "analytics_store",
                          "link_store", "file_store", "redirect", "get_by_token"):
            self.assertNotIn(forbidden, names)
        request = Request({
            "type": "http", "method": "GET", "path": "/t/c/a",
            "query_string": b"", "headers": [],
        })
        response = asyncio.run(synthetic_public_link_probe(request))
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.body, b"")
        self.assertEqual(response.headers.get("x-postmaster-audit-probe"), "tc-v1")
        self.assertNotIn("location", response.headers)
        self.assertNotIn("set-cookie", response.headers)

    def test_existing_route_is_wrapped_without_new_named_or_static_route(self):
        events = []
        async def previous(request):
            events.append(request.path_params["token"])
            return RedirectResponse("https://example.test/real", status_code=302)
        app = Starlette(routes=[
            Route("/t/c/{token}", previous, methods=["GET"]),
        ])
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "audit.secret")
            install_public_link_audit_probe(app, token_file=path)
            install_public_link_audit_probe(app, token_file=path)
            self.assertEqual([x.path for x in app.routes], ["/t/c/{token}"])
            private_token = _load_or_create_private_token(path)
            self.assertEqual(len(private_token), 43)
            async def exercise():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="https://postmaster.example.test",
                    follow_redirects=False,
                ) as client:
                    audit = await client.get("/t/c/" + private_token)
                    head = await client.head("/t/c/" + private_token)
                    real = await client.get("/t/c/valid-real-token")
                    return audit, head, real
            audit, head, real = asyncio.run(exercise())
            self.assertEqual(audit.status_code, 204)
            self.assertEqual(head.status_code, 204)
            self.assertEqual(audit.headers.get("x-postmaster-audit-probe"), PUBLIC_AUDIT_MARKER)
            self.assertEqual(head.content, b"")
            self.assertEqual(real.status_code, 302)
            self.assertEqual(events, ["valid-real-token"])

    def test_two_app_instances_share_one_volume_token_but_not_other_instances(self):
        def app():
            async def previous(request):
                return RedirectResponse("https://example.test/real", status_code=302)
            return Starlette(routes=[Route("/t/c/{token}", previous, methods=["GET"])])
        with tempfile.TemporaryDirectory() as root:
            a, b, c = app(), app(), app()
            shared = Path(root, "shared.secret")
            install_public_link_audit_probe(a, token_file=shared)
            install_public_link_audit_probe(b, token_file=shared)
            install_public_link_audit_probe(c, token_file=Path(root, "other.secret"))
            same = _load_or_create_private_token(shared)
            other = _load_or_create_private_token(Path(root, "other.secret"))
            self.assertNotEqual(same, other)
            async def check():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=b),
                    base_url="https://postmaster.example.test") as client:
                    return await client.get("/t/c/" + same), await client.get("/t/c/" + other)
            ok, not_ok = asyncio.run(check())
            self.assertEqual(ok.status_code, 204)
            self.assertEqual(not_ok.status_code, 302)

    def test_settings_fragment_only_carries_token_when_authorized_to_render(self):
        with patch(
            "postmaster.security_access_audit_v98109.get_synthetic_probe_path",
            return_value="/t/c/" + "z" * 43,
        ):
            panel = access_audit_panel(Request({
                "type": "http", "method": "GET", "path": "/",
                "query_string": b"", "headers": []
            }))
        self.assertIn('data-pm-audit-tc-probe="/t/c/' + "z"*43 + '"', panel)
        self.assertNotIn("z"*43, AUDIT_SCRIPT)
        self.assertIn("privateTcProbe=panel.dataset.pmAuditTcProbe", AUDIT_SCRIPT)
        self.assertIn("probe(actualPath,'omit')", AUDIT_SCRIPT)
        self.assertIn("probe(actualPath,'same-origin')", AUDIT_SCRIPT)
        self.assertIn("'/t/c/{private-audit-token}'", AUDIT_SCRIPT)
        self.assertIn("res.headers.get('x-postmaster-audit-probe')==='tc-v1'", AUDIT_SCRIPT)
        self.assertIn("anon.status===204 && anon.auditMarker", AUDIT_SCRIPT)


if __name__ == "__main__":
    unittest.main()
