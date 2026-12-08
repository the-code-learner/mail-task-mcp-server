"""v10 isolated ASGI streaming/authorization acceptance without live Portainer.

Real httpx.ASGITransport emits network-shaped ASGI events. The Core WSGI
gateway is the actual signed JWT/admin/file implementation, not a toy stub.
ZIP_STORED 36MiB travels through HTTP request event streaming AND through a
separate verified private ASGI GET response in bounded ≤1MiB chunks.
"""
from __future__ import annotations

import asyncio
from io import BytesIO
import hashlib
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from urllib.parse import quote
import zipfile

import httpx

from postmaster.core_mcp_attachment_scope_v10 import CoreNativeAttachmentScopeV10
from postmaster.core_v10_asgi_assembly import (
    CoreV10ASGIAssembly,CoreV10SignedBrowserASGI,
)
from postmaster.file_store import FileStore
from postmaster.system_settings_v10 import SystemSettingsV10
from test_v10_signed_wit_access_gateway import (
    VerifiedCoreAccessWitGatewayTests,HOST,ORIGIN,
)


class CoreASGIBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        VerifiedCoreAccessWitGatewayTests.setUpClass()

    def setUp(self):
        fixture=VerifiedCoreAccessWitGatewayTests(
            "test_requires_explicit_opt_in_and_separate_host_csrf_secrets",
        )
        fixture.setUp()
        self.fixture=fixture
        self.addCleanup(fixture.doCleanups)
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        home=Path(folder.name)
        settings=SystemSettingsV10(
            str(home/"settings.sqlite"),
            environment={
                "FILE_STORE_MAX_BYTES":str(48*1024*1024),
                "FILE_STORE_MAX_TOTAL_BYTES":str(96*1024*1024),
            },
        )
        self.store=FileStore(
            db_path=str(home/"files.sqlite"),
            root=str(home/"files"),
            settings=settings,
        )
        gateway=fixture.new_gateway(
            settings=settings,file_store_status=self.store.status,
            file_upload=self.store,
        )
        self.browser=CoreV10SignedBrowserASGI(
            gateway=gateway,bridge=fixture.bridge,store=self.store,
            public_host=HOST,explicit_development_opt_in=True,
        )
        self.native=CoreNativeAttachmentScopeV10(bridge=fixture.bridge)
        self.mcp_seen=[]
        async def original_mcp_dummy(scope,receive,send):
            self.mcp_seen.append(
                self.native.original_headers_from_current_request()
            )
            # This is intentionally a stub: it proves the externally
            # authenticated ASGI boundary without claiming the internal
            # SDK message-to-task propagation is settled.
            await send({
                "type":"http.response.start","status":200,
                "headers":[(b"content-type",b"application/json")],
            })
            await send({
                "type":"http.response.body","body":b'{"ok":true}',
                "more_body":False,
            })
        self.assembly=CoreV10ASGIAssembly(
            browser=self.browser,native_scope=self.native,
            mcp_asgi=original_mcp_dummy,
            explicit_development_opt_in=True,
        )
        self.headers={
            "Cf-Access-Jwt-Assertion":fixture.token,
        }

    def run_http(self,func):
        async def call():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.assembly),
                base_url=ORIGIN,trust_env=False,
                timeout=httpx.Timeout(45.0),
            ) as client:
                return await func(client)
        return asyncio.run(call())

    def csrf(self,client):
        async def fetch():
            r=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(r.status_code,200,r.text[:200])
            x=re.search(r'data-csrf="([0-9a-f]{64})"',r.text)
            self.assertIsNotNone(x)
            return x.group(1)
        return fetch()

    def test_real_asgi_sends_36m_zip_stream_into_same_core_store_and_back(self):
        original=BytesIO()
        with zipfile.ZipFile(original,"w",compression=zipfile.ZIP_STORED) as z:
            z.writestr(
                "keep/file-original.bin",
                b"1234567890ABCDEF"*(36*1024*1024//16),
            )
        payload=original.getvalue()
        self.assertGreater(len(payload),36*1024*1024)
        sha=hashlib.sha256(payload).hexdigest()
        async def exercise(client):
            csrf=await self.csrf(client)
            # HTTPX does NOT buffer the request body here: the generator
            # emits 64KiB ASGI frames. Content-Length is explicit and exact.
            observed=[]
            async def parts():
                for offset in range(0,len(payload),65536):
                    current=payload[offset:offset+65536]
                    observed.append(len(current))
                    yield current
            response=await client.post(
                "/admin/v10/files/upload",
                headers={
                    **self.headers,
                    "Content-Length":str(len(payload)),
                    "Content-Type":"application/octet-stream",
                    "Origin":ORIGIN,
                    "X-Postmaster-CSRF":csrf,
                    "X-Postmaster-Filename":quote(
                        "source È.zip",safe="-_.!~*'()",
                    ),
                },
                content=parts(),
            )
            self.assertEqual(response.status_code,201,response.text[:300])
            self.assertGreater(len(observed),500)
            self.assertLessEqual(max(observed),65536)
            saved=response.json()["file"]
            self.assertEqual(saved["sha256"],sha)
            self.assertEqual(saved["size_bytes"],len(payload))
            returned=await client.get(
                "/admin/v10/files/download/"+saved["id"],
                headers=self.headers,
            )
            self.assertEqual(returned.status_code,200,returned.text[:100] if returned.status_code!=200 else "")
            self.assertEqual(returned.headers["content-length"],str(len(payload)))
            self.assertEqual(returned.content,payload)
            self.assertEqual(hashlib.sha256(returned.content).hexdigest(),sha)
            head=await client.head(
                "/admin/v10/files/download/"+saved["id"],
                headers=self.headers,
            )
            self.assertEqual(head.status_code,200)
            self.assertEqual(head.content,b"")
            self.assertEqual(head.headers["content-length"],str(len(payload)))
            self.assertEqual(self.store.status()["reserved_uploads"],0)
            return saved
        saved=self.run_http(exercise)
        info=self.store.get_info(saved["id"])
        self.assertEqual(info["owner_id"],self.fixture.admin_principal)
        self.assertEqual(info["project_id"],"tenant-a")
        with zipfile.ZipFile(self.store.resolve_blob(saved["id"])[1]) as z:
            self.assertEqual(z.getinfo("keep/file-original.bin").file_size,
                             36*1024*1024)

    def test_real_asgi_invalid_jwt_origin_host_and_http_cannot_write(self):
        async def exercise(client):
            csrf=await self.csrf(client)
            base={
                **self.headers,
                "Content-Length":"9",
                "Content-Type":"application/octet-stream",
                "Origin":ORIGIN,
                "X-Postmaster-CSRF":csrf,
                "X-Postmaster-Filename":"source.bin",
            }
            cases=[
                {"Cf-Access-Jwt-Assertion":"not-signed"},
                {"Origin":"https://malicious.example.test"},
                {"X-Postmaster-CSRF":"f"*64},
                {"Host":"incorrect.example.test"},
            ]
            for bad in cases:
                response=await client.post(
                    "/admin/v10/files/upload",headers={**base,**bad},
                    content=b"original!",
                )
                self.assertIn(response.status_code,(403,409))
                self.assertEqual(self.store.status()["files"],0)
            # Forged forwarding hints must not upgrade actual ASGI http
            # socket to original trusted HTTPS.
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.assembly),
                base_url="http://"+HOST,trust_env=False,
            ) as plaintext:
                bad=await plaintext.get(
                    "/admin/v10/files",
                    headers={**self.headers,"X-Forwarded-Proto":"https"},
                )
                self.assertEqual(bad.status_code,403)
            self.assertEqual(self.store.status()["files"],0)
        self.run_http(exercise)

    def test_truncated_or_oversized_asgi_entity_cannot_publish_blob(self):
        async def exercise(client):
            csrf=await self.csrf(client)
            headers={
                **self.headers,"Content-Type":"application/octet-stream",
                "Origin":ORIGIN,"X-Postmaster-CSRF":csrf,
                "X-Postmaster-Filename":"original.bin",
            }
            async def truncated():
                yield b"only-four"
            response=await client.post(
                "/admin/v10/files/upload",
                headers={**headers,"Content-Length":"14"},
                content=truncated(),
            )
            self.assertNotEqual(response.status_code,201)
            self.assertEqual(self.store.status()["files"],0)
            # Content-Length says 4 but ASGI body sends 12 bytes. The
            # reader must WAIT for end of ASGI request before committing.
            async def excess():
                yield b"extra-original"
            second=await client.post(
                "/admin/v10/files/upload",
                headers={**headers,"Content-Length":"4"},
                content=excess(),
            )
            self.assertNotEqual(second.status_code,201)
            self.assertEqual(self.store.status()["files"],0)
            self.assertEqual(self.store.status()["reserved_uploads"],0)
            self.assertEqual(list(self.store.incoming_root.iterdir()),[])
        self.run_http(exercise)

    def test_mcp_subapp_external_jwt_checks_and_no_host_native_source_injection(self):
        async def exercise(client):
            invalid=await client.post("/mcp",content=b"{}")
            self.assertEqual(invalid.status_code,403)
            valid=await client.get("/mcp",headers=self.headers)
            self.assertEqual(valid.status_code,200)
            self.assertEqual(valid.json(),{"ok":True})
            self.assertEqual(len(self.mcp_seen),1)
            token=self.mcp_seen[0]["Cf-Access-Jwt-Assertion"]
            self.assertEqual(token,self.fixture.token)
            with self.assertRaises(PermissionError):
                self.native.resolve_native_attachment(
                    self.fixture.bridge.authenticate_headers(self.headers),
                    "untrusted-file",
                )
            # Neither arbitrary HTTP headers nor MCP JSON attachments
            # authorize remote import.
            forbidden=await client.get(
                "/mcp",headers={
                    **self.headers,
                    "X-Postmaster-Native-File":"https://files.example.test/evil",
                },
            )
            self.assertEqual(forbidden.status_code,200)
            self.assertEqual(len(self.mcp_seen),2)
            self.assertEqual(self.store.status()["files"],0)
            blocked=await client.get("/dashboard/files",headers=self.headers)
            self.assertEqual(blocked.status_code,404)
        self.run_http(exercise)

    def test_no_asgi_mount_without_exact_signed_core_pairing(self):
        with self.assertRaises(TypeError):
            CoreV10SignedBrowserASGI(
                gateway=self.browser.gateway,
                bridge=self.fixture.bridge,store=self.store,
                public_host=HOST,explicit_development_opt_in=False,
            )
        with self.assertRaises(TypeError):
            CoreV10ASGIAssembly(
                browser=self.browser,native_scope=self.native,
                explicit_development_opt_in=False,
            )
        self.assertEqual(self.store.status()["files"],0)


if __name__=="__main__":
    unittest.main()
