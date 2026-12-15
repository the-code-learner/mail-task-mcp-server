"""Actual private-address TLS service, restricted stream, isolated CI netns."""
from datetime import datetime,timedelta,timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import ssl
import time
import subprocess
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from test_v10_operator_remote_head_service import RealOperatorRemoteHeadServiceCLITests
from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient

_IP="10.77.0.2"
_STREAM="a"*64


class PrivateNetworkAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.getenv("V10_PRIVATE_NETWORK_ISOLATED_CI"),"1")
        self.base=RealOperatorRemoteHeadServiceCLITests()
        self.addCleanup(self.base.doCleanups)
        self.base.setUp()
        f=self.base.fixture
        now=datetime.now(timezone.utc)
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"isolated private authority")])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-timedelta(hours=1)).not_valid_after(now+timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address(_IP))]),critical=False)
              .sign(key,hashes.SHA256()))
        self.cert=f._write_private("private-network-cert.pem",cert.public_bytes(serialization.Encoding.PEM))
        self.key=f._write_private("private-network-key.pem",key.private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        self.pin=hashlib.sha256(self.cert.read_bytes()).hexdigest()
        with socket.socket() as sock:
            sock.bind((_IP,0))
            self.port=sock.getsockname()[1]
        self.argv=self.base.args()
        for arg,value in (("--tls-server-cert",self.cert),("--tls-private-key",self.key)):
            self.argv[self.argv.index(arg)+1]=str(value)
        self.argv += ["--explicit-private-network-preproduction","--bind-private-ip",_IP,
                      "--bind-port",str(self.port),"--allowed-stream",_STREAM]

    def start(self):
        b=self.base
        b.process=subprocess.Popen(self.argv,cwd=b.fixture.root,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,text=True,env=os.environ.copy(),start_new_session=True)
        ready,_,_=select.select([b.process.stdout],[],[],7)
        self.assertTrue(ready)
        row=json.loads(b.process.stdout.readline())
        self.assertEqual(row["status"],"private_network_tls_ready")
        self.assertEqual(row["private_network_port"],self.port)
        self.assertTrue(row["single_stream_network_scope_enforced"])
        self.assertFalse(row["live_cutover_authorized"])

    def client(self,**changes):
        f=self.base.fixture
        params=dict(url=f"https://{_IP}:{self.port}",stream=_STREAM,operator_token=f.token,
            trust_public_key=f.public,ca_file=self.cert,expected_ca_sha256=self.pin,
            expected_remote_server_name=_IP,explicit_private_network_preproduction=True)
        params.update(changes)
        return V10TrustedRemoteHeadClient(**params)

    def test_REAL_private_address_scoped_CAS_restart_and_other_stream_refusal(self):
        self.start()
        self.assertEqual(self.client().read()[:2],(0,None))
        self.client().publish(generation=1,head_sha256="b"*64,expected_previous_head_sha256=None)
        with self.assertRaises(PermissionError):
            self.client(stream="c"*64).read()
        with self.assertRaises(PermissionError):
            self.client(stream="c"*64).publish(generation=1,head_sha256="d"*64,expected_previous_head_sha256=None)
        self.base._close()
        # Real restart on the exact same scoped endpoint, including TCP
        # TIME_WAIT after serving a valid signed request.
        self.start()
        self.assertEqual(self.client().read()[:2],(1,"b"*64))

    def test_client_requires_explicit_private_literal_and_exact_CA_pin(self):
        for changes in ({"explicit_private_network_preproduction":False},
                        {"expected_ca_sha256":None},{"expected_ca_sha256":"0"*64},
                        {"expected_remote_server_name":"8.8.8.8","url":"https://8.8.8.8:8443"},
                        {"expected_remote_server_name":"localhost","url":"https://localhost:8443"}):
            with self.assertRaises(PermissionError):
                self.client(**changes)

    def test_service_rejects_unscoped_or_wildcard_listener_before_DB_change(self):
        before=self.base._remote_files()
        for args in ([v for v in self.argv if v!="--explicit-private-network-preproduction"],
                     [*self.argv[:-2]],
                     [*self.argv[:self.argv.index("--bind-private-ip")+1],"0.0.0.0",
                      *self.argv[self.argv.index("--bind-private-ip")+2:]]):
            self.base.deny(args)
        self.assertEqual(self.base._remote_files(),before)

    def test_REAL_incomplete_TLS_handshake_does_not_block_healthy_signed_read(self):
        self.start()
        with socket.create_connection((_IP,self.port),timeout=2) as stalled:
            time.sleep(.15)
            self.assertEqual(self.client().read()[:2],(0,None))
            self.assertEqual(self.client().publish(generation=1,head_sha256="b"*64,
                expected_previous_head_sha256=None)["trusted_external_generation"],1)
        self.assertEqual(self.client().read()[:2],(1,"b"*64))

    def test_REAL_bounded_slots_recover_after_stalled_handshakes(self):
        from v10_remote_monotonic_head_authority import _PRIVATE_MAX_CONNECTIONS
        self.start()
        sockets=[]
        try:
            for _ in range(_PRIVATE_MAX_CONNECTIONS):
                sockets.append(socket.create_connection((_IP,self.port),timeout=2))
            time.sleep(.25)
            with self.assertRaises(PermissionError):
                self.client().read()
            # Idle TLS handshakes expire; bounded pool admits valid traffic.
            time.sleep(2.4)
            self.assertEqual(self.client().read()[:2],(0,None))
        finally:
            for sock in sockets:
                sock.close()

    def test_REAL_duplicate_auth_and_trickled_headers_never_advance(self):
        self.start()
        ctx=ssl.create_default_context(cafile=str(self.cert))
        ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        token=self.base.fixture.token
        def connect():
            return ctx.wrap_socket(socket.create_connection((_IP,self.port),timeout=2),
                                   server_hostname=_IP)
        with connect() as sock:
            req=("POST /v1/advance HTTP/1.1\r\nHost: "+_IP+
                 "\r\nAuthorization: Bearer "+token+
                 "\r\nAuthorization: Bearer "+token+
                 "\r\nContent-Length: 2\r\n\r\n{}").encode("ascii")
            sock.sendall(req)
            self.assertIn(b" 401 ",sock.recv(4096))
        with connect() as slow:
            slow.sendall(b"GET /v1/head HTTP/1.1\r\nX-Slow: ")
            start=time.monotonic()
            # Traffic arrives more often than idle timeout, but the
            # absolute per-connection deadline still terminates it.
            while time.monotonic()-start<7.2:
                try:
                    slow.sendall(b"x")
                except OSError:
                    break
                time.sleep(.4)
            try:
                slow.settimeout(1)
                self.assertEqual(slow.recv(1),b"")
            except (ssl.SSLError,ConnectionResetError):
                pass
        self.assertEqual(self.client().read()[:2],(0,None))
