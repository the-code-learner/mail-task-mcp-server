"""Real loopback TLS/HTTP acceptance for the opt-in v10 File Store gateway.

Private ephemeral certificate, listener, signed Cloudflare Access JWT and
original Core session. No Portainer/live data, external network or v9 routes.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from io import BytesIO
import hashlib
import ipaddress
from pathlib import Path
import re
import ssl
import tempfile
import threading
import unittest
from urllib.parse import quote
from wsgiref.simple_server import make_server, WSGIRequestHandler
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx

import test_v10_signed_wit_access_gateway as fixtures
from postmaster.system_settings_v10 import SystemSettingsV10
from postmaster.file_store import FileStore


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, fmt, *args):
        return


class ActualTLSv10FileUploadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.VerifiedCoreAccessWitGatewayTests.setUpClass()

    def setUp(self):
        fixture=fixtures.VerifiedCoreAccessWitGatewayTests(
            "test_requires_explicit_opt_in_and_separate_host_csrf_secrets",
        )
        fixture.setUp()
        self.fixture=fixture
        self.addCleanup(fixture.doCleanups)
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        data=Path(temp.name)
        settings=SystemSettingsV10(
            str(data/"settings.db"),
            environment={
                "FILE_STORE_MAX_BYTES":str(48*1024*1024),
                "FILE_STORE_MAX_TOTAL_BYTES":str(96*1024*1024),
            },
        )
        self.store=FileStore(
            db_path=str(data/"files.db"),
            root=str(data/"files"),
            settings=settings,
        )
        fixture.gateway=fixture.new_gateway(
            settings=settings,
            file_store_status=self.store.status,
            file_upload=self.store,
        )
        private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime.now(timezone.utc)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])
        leaf=(
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),critical=False)
            .sign(private,hashes.SHA256())
        )
        cert=data/"cert.pem"
        key=data/"key.pem"
        cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key.write_bytes(private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
        key.chmod(0o600)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(cert),str(key))
        def gateway_over_test_tls(environ,start_response):
            # The actual listener socket is TLS-wrapped; WSGI's original
            # scheme comes from the test listener, not HTTP proxy headers.
            environ["wsgi.url_scheme"]="https"
            return fixture.gateway(environ,start_response)
        server=make_server(
            "127.0.0.1",0,gateway_over_test_tls,
            handler_class=_QuietHandler,
        )
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        self.server=server
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(),server.server_close(),thread.join(timeout=3)))
        self.base=f"https://127.0.0.1:{server.server_port}"
        self.client=httpx.Client(
            verify=str(cert),trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(45.0),
        )
        self.addCleanup(self.client.close)
        self.headers={
            "Host":fixtures.HOST,
            "Cf-Access-Jwt-Assertion":fixture.token,
        }

    def _csrf(self):
        response=self.client.get(
            self.base+"/admin/v10/files",headers=self.headers,
        )
        self.assertEqual(response.status_code,200)
        match=re.search(r'data-csrf="([0-9a-f]{64})"',response.text)
        self.assertIsNotNone(match)
        return match.group(1)

    def test_real_private_tls_upload_zip_large_and_recover_exact_blob(self):
        csrf=self._csrf()
        stream=BytesIO()
        with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED) as archive:
            archive.writestr(
                "payload/keep.bin",
                b"abcdef0123456789"*(36*1024*1024//16),
            )
        payload=stream.getvalue()
        response=self.client.post(
            self.base+"/admin/v10/files/upload",
            headers={
                **self.headers,
                "Origin":fixtures.ORIGIN,
                "Content-Type":"application/octet-stream",
                "X-Postmaster-CSRF":csrf,
                "X-Postmaster-Filename":quote("v10 Original È.zip",safe="-_.!~*'()"),
            },
            content=payload,
        )
        self.assertEqual(response.status_code,201,response.text[:300])
        self.assertEqual(response.headers.get("cache-control"),"no-store, private, max-age=0")
        saved=response.json()["file"]
        self.assertEqual(saved["size_bytes"],len(payload))
        self.assertEqual(saved["sha256"],hashlib.sha256(payload).hexdigest())
        info=self.store.get_info(saved["id"])
        self.assertEqual(info["project_id"],"tenant-a")
        self.assertEqual(info["owner_id"],self.fixture.admin_principal)
        with zipfile.ZipFile(self.store.resolve_blob(saved["id"])[1]) as archive:
            entry=archive.getinfo("payload/keep.bin")
            self.assertEqual(entry.file_size,36*1024*1024)
            self.assertEqual(entry.CRC,zipfile.crc32(
                b"abcdef0123456789"*(36*1024*1024//16)
            ))
        self.assertEqual(self.store.status()["files"],1)
        self.assertEqual(self.store.status()["reserved_uploads"],0)
        # Full original bytes travel BACK over the same authenticated,
        # encrypted socket. This also proves no 512 KiB WSGI body buffer.
        downloaded=self.client.get(
            self.base+"/admin/v10/files/download/"+saved["id"],
            headers=self.headers,
        )
        self.assertEqual(downloaded.status_code,200)
        self.assertEqual(downloaded.headers["content-type"],"application/octet-stream")
        self.assertEqual(
            downloaded.headers["content-disposition"].startswith("attachment;"),True
        )
        self.assertEqual(downloaded.content,payload)
        self.assertEqual(hashlib.sha256(downloaded.content).hexdigest(),
                         saved["sha256"])

    def test_real_tls_unsigned_and_bad_origin_cannot_modify_core(self):
        csrf=self._csrf()
        common={
            **self.headers,
            "Origin":fixtures.ORIGIN,
            "Content-Type":"application/octet-stream",
            "X-Postmaster-CSRF":csrf,
            "X-Postmaster-Filename":"original.bin",
        }
        for header_override in (
            {"Cf-Access-Jwt-Assertion":"wrong"},
            {"Origin":"https://evil.example.test"},
            {"X-Postmaster-CSRF":"f"*64},
        ):
            with self.subTest(header_override=header_override):
                result=self.client.post(
                    self.base+"/admin/v10/files/upload",
                    headers={**common,**header_override},
                    content=b"cannot-be-written",
                )
                self.assertIn(result.status_code,(403,409))
                self.assertEqual(self.store.status()["files"],0)
        # TLS is genuine: without explicitly trusting the ephemeral CA,
        # the same socket refuses a client rather than passing plain HTTP.
        with httpx.Client(verify=True,trust_env=False,timeout=4.0) as wrong_ca:
            with self.assertRaises(httpx.ConnectError):
                wrong_ca.get(self.base+"/admin/v10/files",headers=self.headers)


if __name__=="__main__":
    unittest.main()
