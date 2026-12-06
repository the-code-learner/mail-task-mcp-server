"""Real TLS handshake and authenticated Core HTTPS over LOCAL LOOPBACK only.

This intentionally tests the real SSL/TCP/http.client path without internet,
third-party services, stored secrets or privileged ports. The DNS-public-IP
gate is independently tested in test_v10_core_pinned_https.py. ONLY inside
this fixture, the numeric public-IP dial is redirected to an ephemeral
127.0.0.1 test server; the production transport is never modified.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_egress_credentials_v10 import CoreBearerCredentialVault
from postmaster.plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner, CoreHttpsDestination, EgressDenied,
)
from postmaster.plugin_core_pinned_https_v10 import (
    CoreHttpsTransportDenied, CorePinnedHttpsTransport,
)
from postmaster.plugin_core_egress_quota_v10 import (
    CoreEgressQuotaGate, CoreEgressQuotaPolicy, EgressQuotaDenied,
)
from postmaster.plugin_permissions_v10 import PermissionBroker,PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker, ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact

A=TrustedCaller("alice","tenant-a")
ART=VerifiedArtifact("com.postmaster.egress","inst_egressdemo1","b"*64)
CA_NAME="Postmaster v10 Test CA - NOT A REAL AUTHORITY"
HOST="api.linkedin.com"
BODY=b'{"ok":1}'


def issue_ca_and_leaf(folder:Path, *, leaf_hostname:str=HOST):
    """Ephemeral self-signed CA and SAN leaf, never persisted to repository."""
    now=datetime.now(timezone.utc)
    ca_key=ec.generate_private_key(ec.SECP256R1())
    ca_subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,CA_NAME)])
    ca=(x509.CertificateBuilder()
        .subject_name(ca_subject).issuer_name(ca_subject)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1))
        .not_valid_after(now+timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True,content_commitment=False,
            key_encipherment=False,data_encipherment=False,
            key_agreement=False,key_cert_sign=True,crl_sign=True,
            encipher_only=False,decipher_only=False,
        ),critical=True).sign(ca_key,hashes.SHA256()))
    server_key=ec.generate_private_key(ec.SECP256R1())
    leaf_subject=x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME,leaf_hostname),
    ])
    leaf=(x509.CertificateBuilder()
          .subject_name(leaf_subject).issuer_name(ca_subject)
          .public_key(server_key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(hours=1))
          .not_valid_after(now+timedelta(days=1))
          .add_extension(
              x509.SubjectAlternativeName([x509.DNSName(leaf_hostname)]),
              critical=False,
          )
          .add_extension(
              x509.BasicConstraints(ca=False,path_length=None),critical=True,
          )
          .add_extension(
              x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
              critical=False,
          ).sign(ca_key,hashes.SHA256()))
    ca_path=folder/"test-ca.pem"
    cert_path=folder/"test-leaf.pem"
    key_path=folder/"test-leaf.key"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(server_key.private_bytes(
        serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    key_path.chmod(0o600)
    return ca_path,cert_path,key_path


class LocalTlsPeer:
    """One loopback-only server; records SNI and raw actual HTTP bytes."""

    def __init__(self,cert_path:Path,key_path:Path, *,
                 response_status:int=200,
                 headers:dict[str,str]|None=None,
                 body:bytes=BODY,
                 release_response:threading.Event|None=None):
        self.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(str(cert_path),str(key_path))
        self.sni=[]
        self.ctx.set_servername_callback(
            lambda _sock,name,_ctx:self.sni.append(name),
        )
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.listener.bind(("127.0.0.1",0))
        self.listener.listen(4)
        self.listener.settimeout(0.25)
        self.port=self.listener.getsockname()[1]
        self.stop=threading.Event()
        self.sent=threading.Event()
        self.release_response=release_response
        self.requests=[]
        self.errors=[]
        self.response_status=response_status
        self.headers=headers or {"Content-Type":"application/json"}
        self.body=body
        self.thread=threading.Thread(
            target=self._serve,daemon=True,
        )
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                raw,_=self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                raw.settimeout(3)
                with self.ctx.wrap_socket(raw,server_side=True) as tls:
                    req=b""
                    while b"\r\n\r\n" not in req and len(req)<32768:
                        chunk=tls.recv(4096)
                        if not chunk:
                            break
                        req+=chunk
                    if b"\r\n\r\n" in req:
                        header,body=req.split(b"\r\n\r\n",1)
                        for line in header.split(b"\r\n"):
                            if line.lower().startswith(b"content-length:"):
                                length=int(line.split(b":",1)[1].strip())
                                while len(body)<length and len(body)<32768:
                                    chunk=tls.recv(min(4096,length-len(body)))
                                    if not chunk:break
                                    body+=chunk
                        req=header+b"\r\n\r\n"+body
                    self.requests.append(req)
                    self.sent.set()
                    if self.release_response is not None:
                        self.release_response.wait(timeout=5)
                    reason="OK" if self.response_status==200 else "Other"
                    response=(f"HTTP/1.1 {self.response_status} {reason}\r\n"
                        +f"Content-Length: {len(self.body)}\r\n"
                        +"Connection: close\r\n"
                        +"".join(f"{k}: {v}\r\n" for k,v in self.headers.items())
                        +"\r\n").encode("ascii")+self.body
                    tls.sendall(response)
            except (OSError,ValueError,ssl.SSLError) as exc:
                self.errors.append(type(exc).__name__)
                raw.close()

    def close(self):
        self.stop.set()
        if self.release_response is not None:
            self.release_response.set()
        self.listener.close()
        self.thread.join(timeout=3)
        if self.thread.is_alive():
            raise AssertionError("loopback TLS fixture thread did not terminate")


class RealCoreTlsLoopbackTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder=Path(self.temp.name)
        self.ca,self.cert,self.key=issue_ca_and_leaf(self.folder)
        self.broker=PermissionBroker(self.folder/"broker.sqlite")
        self.scoped=ScopedPermissionBroker(self.broker)
        self.auth=CoreAuthorityLedger(self.broker)
        self.auth.activate_installation_by_host(
            ART,tenant_id="tenant-a",generation=4,
            authorized_actor="alice",user_confirmed=True,
        )
        self.session=self.auth.start_session_by_host(
            A,authenticated_actor="alice",verified_login=True,
            ttl_seconds=3600,
        )
        self.planner=CoreEgressPolicyPlanner(
            authority=self.auth,scoped=self.scoped,
        )
        self.transport=CorePinnedHttpsTransport(
            timeout_seconds=2,max_response_bytes=1024,
        )
        self.vault=CoreBearerCredentialVault(authority=self.auth)
        self.quota=CoreEgressQuotaGate(
            policy=CoreEgressQuotaPolicy(
                max_attempts=3,window_seconds=60,max_inflight=1,
            ),
        )
        self.network_stack=None
        self.peers=[]

    def endpoint(self, *, auth_mode="none",method="GET"):
        self.planner.register_by_host(
            CoreHttpsDestination(
                "linkedin_api","https://api.linkedin.com",
                "/v2/me",auth_mode=auth_mode,method=method,
            ),tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        self.auth.set_actor_access_by_host(
            A,resource_id="linkedin_api",capability="network.http.request",
            allowed=True,authorized_actor="alice",user_confirmed=True,
        )
        self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",ART,4),
            PermissionRequest("network.http","request"),
            scope="selected",visibility="none",
            allowed_resources=("linkedin_api",),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )

    def bind_secret(self):
        return self.vault.bind_by_host(
            tenant_id="tenant-a",artifact=ART,generation=4,
            destination_id="linkedin_api",
            bearer_token="LocalFixtureTokenOnly"+"X"*25,
            expires_at=int(time.time())+600,
            authorized_actor="alice",user_confirmed=True,
        )

    def lease(self,payload=None):
        return self.planner.prepare_by_host(
            caller=A,artifact=ART,runner_generation=4,
            host_session_id=self.session,destination_id="linkedin_api",
            payload=payload,
        )

    def server(self,*,cert=None,key=None,**kwargs):
        peer=LocalTlsPeer(cert or self.cert,key or self.key,**kwargs)
        self.peers.append(peer)
        self.addCleanup(peer.close)
        return peer

    def patch_real_tls(self,peer:LocalTlsPeer,*, ca=None):
        """Only this test redirects 8.8.8.8:443 to a loopback fixture.

        The REAL Python socket and REAL SSLContext perform handshake,
        certificate/hostname verification, SNI and HTTP bytes.
        """
        real_create=socket.create_connection
        original_ctx=ssl.create_default_context
        dials=[]
        def local_dial(address,timeout=None,*args,**kwargs):
            dials.append(address)
            if address!=("8.8.8.8",443):
                raise AssertionError("transport attempted an unapproved IP/port")
            return real_create(("127.0.0.1",peer.port),timeout,*args,**kwargs)
        def ctx_factory(*args,**kwargs):
            # Real default_context with an ephemeral private CA, not
            # CERT_NONE, not check_hostname=False and not a fake handshake.
            return original_ctx(*args,cafile=str(ca or self.ca),**kwargs)
        patches=[
            mock.patch(
                "postmaster.plugin_core_pinned_https_v10._resolve_pinned",
                return_value="8.8.8.8",
            ),
            mock.patch(
                "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
                side_effect=local_dial,
            ),
            mock.patch(
                "postmaster.plugin_core_pinned_https_v10.ssl.create_default_context",
                side_effect=ctx_factory,
            ),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return dials

    def execute(self, *,lease=None, credentials=False,quota=True):
        return self.transport.execute_by_host(
            planner=self.planner,
            lease=lease or self.lease(),
            credential_vault=self.vault if credentials else None,
            quota_gate=self.quota if quota else None,
        )

    def test_real_tls_ca_chain_sni_and_host_header(self):
        self.endpoint()
        peer=self.server()
        dials=self.patch_real_tls(peer)
        receipt=self.execute()
        self.assertEqual(receipt.json_value,{"ok":1})
        self.assertEqual(receipt.status,200)
        self.assertEqual(dials,[("8.8.8.8",443)])
        self.assertTrue(peer.sent.wait(timeout=2))
        self.assertEqual(peer.sni,[HOST])
        request=peer.requests[0]
        self.assertIn(b"GET /v2/me HTTP/1.1\r\n",request)
        self.assertIn(b"Host: api.linkedin.com\r\n",request)
        self.assertNotIn(b"Authorization:",request)
        self.assertEqual(self.quota.status_by_host().in_flight,0)

    def test_real_tls_bearer_post_is_scoped_and_not_returned_to_guest(self):
        self.endpoint(auth_mode="bearer",method="POST")
        self.bind_secret()
        peer=self.server()
        self.patch_real_tls(peer)
        receipt=self.execute(
            lease=self.lease({"message":"Hello","id":123}),
            credentials=True,
        )
        self.assertEqual(receipt.json_value,{"ok":1})
        self.assertEqual(peer.sni,[HOST])
        request=peer.requests[0]
        self.assertIn(b"POST /v2/me HTTP/1.1",request)
        self.assertIn(b"Authorization: Bearer LocalFixtureTokenOnly",request)
        self.assertIn(b'{"id":123,"message":"Hello"}',request)
        self.assertNotIn("LocalFixtureTokenOnly",repr(receipt))
        self.assertNotIn("LocalFixtureTokenOnly",repr(self.vault.audit_metadata_by_host()))

    def test_real_tls_valid_ca_wrong_hostname_rejected_before_http(self):
        self.endpoint()
        _,wrong_cert,wrong_key=issue_ca_and_leaf(
            self.folder,leaf_hostname="evil.example.net",
        )
        peer=self.server(cert=wrong_cert,key=wrong_key)
        self.patch_real_tls(peer)
        with self.assertRaises(CoreHttpsTransportDenied):
            self.execute()
        self.assertEqual(peer.requests,[])
        self.assertEqual(self.quota.status_by_host().in_flight,0)

    def test_real_tls_untrusted_root_rejected_before_http(self):
        self.endpoint()
        other=tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        wrong_ca,_,_=issue_ca_and_leaf(Path(other.name))
        peer=self.server()
        self.patch_real_tls(peer,ca=wrong_ca)
        with self.assertRaises(CoreHttpsTransportDenied):
            self.execute()
        self.assertEqual(peer.requests,[])
        self.assertEqual(self.quota.status_by_host().in_flight,0)

    def test_real_https_redirect_rejected_and_not_followed(self):
        self.endpoint()
        peer=self.server(
            response_status=302,headers={
                "Content-Type":"application/json",
                "Location":"https://127.0.0.1/private",
            },
        )
        dials=self.patch_real_tls(peer)
        with self.assertRaises(CoreHttpsTransportDenied):
            self.execute()
        self.assertEqual(dials,[("8.8.8.8",443)])
        self.assertEqual(len(peer.requests),1)

    def test_real_tls_single_use_lease_stops_replay_before_tcp(self):
        self.endpoint()
        peer=self.server()
        dials=self.patch_real_tls(peer)
        lease=self.lease()
        self.execute(lease=lease)
        with self.assertRaises(EgressDenied):
            self.execute(lease=lease)
        self.assertEqual(dials,[("8.8.8.8",443)])
        self.assertEqual(len(peer.requests),1)


if __name__=="__main__":
    unittest.main()
