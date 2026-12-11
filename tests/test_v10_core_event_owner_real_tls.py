"""10 actual 127.0.0.1 TLS + RS256 JWT + Core WAL event review tests.

A real local TCP socket, pinned self-signed test certificate, genuine
TLS handshakes, ephemeral RSA-signed Access JWT and live Core SQLite
sessions are exercised. Host is opt-in and stopped after each test.
No live user machine, Portainer, external network, guest or provider.
"""
from __future__ import annotations

import asyncio
from datetime import datetime,timedelta,timezone
from html.parser import HTMLParser
import hashlib
import http.client
import ipaddress
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from urllib.parse import urlencode
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from postmaster.plugin_core_event_owner_tls_v10 import (
    CoreOriginalOwnerTLSHostDenied,
    OriginalCoreEventOwnerLoopbackTLSV10,
)
import test_v10_core_event_owner_review_asgi as _source_fixture

_PATH="/v10/core-event-review"
_HOST="127.0.0.1"
_PORT=8443


class _Inputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields={}
    def handle_starttag(self,tag,attrs):
        if tag=="input":
            d=dict(attrs)
            if d.get("type")=="hidden":
                self.fields[d["name"]]=d["value"]


class RealOriginalEventOwnerTLSAndRS256Tests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        _source_fixture.RealRS256ToOriginalOwnerEventASGITests.setUpClass()

    async def asyncSetUp(self):
        self.fixture=_source_fixture.RealRS256ToOriginalOwnerEventASGITests(
            "test_real_rs256_original_owner_get_only_owned_uncertain_events",
        )
        await self.fixture.asyncSetUp()
        self.addCleanup(self.fixture.doCleanups)
        env=patch.dict(
            os.environ,{"POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1"},
        )
        env.start()
        self.addCleanup(env.stop)
        self.tlsdir=self.fixture.root/"tls"
        self.tlsdir.mkdir(mode=0o700)
        key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME,"127.0.0.1"),
        ])
        now=datetime.now(timezone.utc)
        cert=(
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]),critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=True,path_length=None),
                critical=True,
            )
            .sign(private_key=key,algorithm=hashes.SHA256())
        )
        self.cert=self.tlsdir/"original-ephemeral-cert.pem"
        self.key=self.tlsdir/"original-ephemeral-key.pem"
        self.cert.write_bytes(cert.public_bytes(
            serialization.Encoding.PEM,
        ))
        self.key.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        self.cert.chmod(0o600)
        self.key.chmod(0o600)
        self.digest=hashlib.sha256(cert.public_bytes(
            serialization.Encoding.DER,
        )).hexdigest()
        self.host=OriginalCoreEventOwnerLoopbackTLSV10(
            app=self.fixture.app,
            tls_cert_file=self.cert,tls_key_file=self.key,
            expected_cert_sha256=self.digest,
            explicit_development_opt_in=True,
        )
        self.pinned=ssl.create_default_context(cafile=str(self.cert))
        self.assertTrue(self.pinned.check_hostname)
        self.assertEqual(self.pinned.verify_mode,ssl.CERT_REQUIRED)
        receipt=await self.host.start()
        self.assertEqual(receipt.local_port,_PORT)
        self.assertEqual(receipt.certificate_sha256,self.digest)
        self.assertFalse(receipt.external_guest_or_provider_enabled)
        self.assertFalse(receipt.public_network_bound)
        self.assertFalse(receipt.production_ready)

    async def asyncTearDown(self):
        await self.host.stop()
        self.assertIsNone(self.host.port)

    def sync_request(
        self,method="GET",path=_PATH,*,fields=None,token=None,
        send_jwt=True,origin=None,context=None,extra_headers=None,
    ):
        # The strict original ASGI rejects hop-by-hop Connection headers:
        # close the actual TLS transport explicitly in finally instead.
        headers={}
        if send_jwt:
            headers["Cf-Access-Jwt-Assertion"]=(
                self.fixture.token if token is None else token
            )
        if method=="POST":
            headers["Content-Type"]="application/x-www-form-urlencoded"
            headers["Origin"]=(
                "https://127.0.0.1:8443" if origin is None else origin
            )
            headers["Sec-Fetch-Site"]="same-origin"
        if extra_headers:
            headers.update(extra_headers)
        body=None
        if method=="POST":
            body=urlencode(fields or {}).encode()
        client=http.client.HTTPSConnection(
            _HOST,_PORT,timeout=5,
            context=self.pinned if context is None else context,
        )
        try:
            client.request(method,path,body=body,headers=headers)
            tls=client.sock.version()
            response=client.getresponse()
            data=response.read(65537)
            return response.status,data.decode("utf-8"),{
                k.lower():v for k,v in response.getheaders()
            },tls
        finally:
            client.close()

    async def request(self,*args,**kw):
        return await asyncio.to_thread(self.sync_request,*args,**kw)

    async def stage(self):
        form={
            "csrf":self.fixture.csrf(),
            "event_id":self.fixture.event,
            "claim_hash":self.fixture.claim,
            "confirm":"stage",
        }
        code,body,headers,tls=await self.request(
            "POST",_PATH+"/stage",fields=form,
        )
        self.assertEqual(code,200,body)
        parser=_Inputs()
        parser.feed(body)
        self.assertEqual(set(parser.fields),{
            "csrf","event_id","claim_hash","session_sha256",
            "nonce","expires_epoch","review_mac",
        })
        return parser.fields,tls

    async def test_real_pinned_tls_handshake_delivers_original_signed_owner_event(self):
        self.fixture.disable()
        code,body,headers,tls=await self.request()
        self.assertEqual(code,200,body)
        self.assertIn(self.fixture.event,body)
        self.assertIn(tls,("TLSv1.2","TLSv1.3"))
        self.assertEqual(headers["cache-control"],
                         "no-store, private, max-age=0")
        self.assertIn("default-src 'none'",headers["content-security-policy"])
        self.assertEqual(self.fixture.handoff.audit_all()["in_doubt"],1)

    async def test_actual_tls_two_signed_post_confirmations_terminally_quarantine(self):
        self.fixture.disable()
        signed,tls=await self.stage()
        code,body,_,tls2=await self.request(
            "POST",_PATH+"/confirm",
            fields={**signed,"confirm":"quarantine"},
        )
        self.assertEqual(code,200,body)
        self.assertIn("Event quarantined",body)
        self.assertIn(tls,("TLSv1.2","TLSv1.3"))
        self.assertIn(tls2,("TLSv1.2","TLSv1.3"))
        self.assertEqual(
            self.fixture.handoff.audit_all()["operator_review"],1,
        )
        self.assertEqual(self.fixture.source.audit_all()["event_count"],1)
        self.assertFalse(
            self.fixture.authority.is_active_installation(
                self.fixture.artifact,tenant_id="tenant-a",generation=1,
            )
        )

    async def test_untrusted_ca_fails_actual_tls_before_jwt_or_owner_data(self):
        default=ssl.create_default_context()
        with self.assertRaises(ssl.SSLCertVerificationError):
            await self.request(context=default)
        self.assertEqual(self.fixture.handoff.audit_all()["in_doubt"],1)

    async def test_no_access_jwt_returns_403_over_authenticated_tls(self):
        code,body,_,tls=await self.request(send_jwt=False)
        self.assertEqual(code,403)
        self.assertEqual(body,"")
        self.assertIn(tls,("TLSv1.2","TLSv1.3"))
        self.assertEqual(self.fixture.handoff.audit_all()["in_doubt"],1)

    async def test_rogue_signed_jwt_fails_even_with_trusted_tls_certificate(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        rogue=rsa.generate_private_key(
            public_exponent=65537,key_size=2048,
        )
        token=self.fixture.sign(key=rogue)
        code,body,_,_=await self.request(token=token)
        self.assertEqual(code,403)
        self.assertNotIn(self.fixture.event,body)

    async def test_signed_jwt_owner_session_revoke_denies_real_tls_get(self):
        self.fixture.authority.revoke_session_by_host(
            self.fixture.identity.host_session_id,
            authorized_actor=self.fixture.caller.principal_id,
            user_confirmed=True,
        )
        code,body,_,_=await self.request()
        self.assertEqual(code,403)
        self.assertNotIn(self.fixture.event,body)

    async def test_cross_origin_https_post_is_denied_before_owner_review(self):
        code,body,_,_=await self.request(
            "POST",_PATH+"/stage",fields={
                "csrf":self.fixture.csrf(),
                "event_id":self.fixture.event,
                "claim_hash":self.fixture.claim,
                "confirm":"stage",
            },origin="https://attacker.example.invalid",
        )
        self.assertEqual(code,403)
        self.assertNotIn(self.fixture.event,body)
        self.assertEqual(self.fixture.handoff.audit_all()["in_doubt"],1)

    async def test_untrusted_http_host_is_denied_by_actual_https_socket(self):
        code,body,_,_=await self.request(extra_headers={
            "Host":"attacker.example.invalid",
        })
        self.assertEqual(code,403)
        self.assertNotIn(self.fixture.event,body)

    async def test_actual_https_mcp_mail_or_admin_routes_never_mount(self):
        for path in ("/mcp","/admin","/v10/mail/send"):
            with self.subTest(path=path):
                code,body,_,_=await self.request("GET",path)
                self.assertEqual(code,404)
                self.assertNotIn(self.fixture.event,body)

    async def test_real_host_stop_restart_never_rearms_original_uncertain_event(self):
        self.fixture.disable()
        code,body,_,_=await self.request()
        self.assertEqual(code,200)
        self.assertIn(self.fixture.event,body)
        await self.host.stop()
        self.assertIsNone(self.host.port)
        self.assertEqual(self.fixture.handoff.audit_all()["in_doubt"],1)
        again=await self.host.start()
        self.assertEqual(again.local_port,_PORT)
        code,body,_,_=await self.request()
        self.assertEqual(code,200)
        self.assertIn(self.fixture.event,body)
        self.assertEqual(self.fixture.handoff.audit_all()["in_doubt"],1)
        self.assertEqual(
            self.fixture.handoff.audit_all()["attempts_replayable_after_crash"],
            0,
        )


if __name__=="__main__":
    unittest.main()
