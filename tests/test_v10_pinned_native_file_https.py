"""v10 native-file HTTPS: real pinned numeric TCP, SNI, CA, ZIP and SSRF.

No internet, Portainer, external API, production file or privileged listener.
Both the DNS result and the dial's public numeric IP are verified. Test-only
dial mapping redirects the *already pinned* public IP to a local TLS peer,
which records original TLS SNI and raw Host/request headers.
"""
from __future__ import annotations

from io import BytesIO
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import unittest
from unittest import mock
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from postmaster.file_store import FileStore
from postmaster.native_file_https_pinned_v10 import (
    _file_https_destination, open_pinned_https_file_v10,
)
from postmaster.plugin_core_dns_deadline_v10 import (
    CoreHttpDeadlineExceeded,
)
from postmaster.remote_file import RemoteFileError
from postmaster.remote_file_stream_v10 import import_openai_file_v10
from test_v10_core_pinned_https import dns
from test_v10_core_real_tls_loopback import LocalTlsPeer


class RealNativeFilePinnedTlsTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        self.store=FileStore(
            db_path=str(self.root/"files.db"),
            root=str(self.root/"files"),
            max_bytes=50*1024*1024,
            max_total_bytes=75*1024*1024,
        )
        self.origin="files.example.test"
        self.original_socket_dial=socket.create_connection
        self.original_ssl_context=ssl.create_default_context
        self.addresses=[]
        self.hosts=[]
        self.source={
            "download_url":f"https://{self.origin}/signed-archive?token=PRIVATE_QUERY_TOKEN",
            "file_id":"authorized-native-chatgpt-input",
            "file_name":"source.zip",
            "mime_type":"application/zip",
        }
        self.verifications=[]

    def _peer(self,host,body=b"verified-bytes",*,status=200,headers=None,
              release_response=None):
        folder=self.root/host
        folder.mkdir(exist_ok=True)
        now=datetime.now(timezone.utc)
        if not hasattr(self,"_test_ca_key"):
            # All simulated CDN hosts belong to ONE ephemeral test CA,
            # avoiding OpenSSL duplicate-subject chain ambiguity.
            self._test_ca_key=ec.generate_private_key(ec.SECP256R1())
            self._test_ca_name=x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME,"Postmaster v10 native temporary CA"),
            ])
            cert=(
                x509.CertificateBuilder()
                .subject_name(self._test_ca_name).issuer_name(self._test_ca_name)
                .public_key(self._test_ca_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(days=1))
                .not_valid_after(now+timedelta(days=2))
                .add_extension(x509.BasicConstraints(ca=True,path_length=0),
                               critical=True)
                .sign(self._test_ca_key,hashes.SHA256())
            )
            self._test_ca_path=self.root/"single-test-ca.pem"
            self._test_ca_path.write_bytes(
                cert.public_bytes(serialization.Encoding.PEM)
            )
        server_key=ec.generate_private_key(ec.SECP256R1())
        leaf_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,host)])
        leaf=(
            x509.CertificateBuilder()
            .subject_name(leaf_name).issuer_name(self._test_ca_name)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(hours=1))
            .not_valid_after(now+timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]),
                           critical=False)
            .add_extension(x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            ]),critical=False)
            .sign(self._test_ca_key,hashes.SHA256())
        )
        cert=folder/"test-leaf.pem"
        key=folder/"test-leaf.key"
        cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key.write_bytes(server_key.private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        key.chmod(0o600)
        peer=LocalTlsPeer(
            cert,key,response_status=status,headers=headers,body=body,
            release_response=release_response,
        )
        self.addCleanup(peer.close)
        return self._test_ca_path,peer

    def _patch_tls(self,ip_to_peer,host_to_ip,ca_files,*,trust=True):
        bundle=self.root/"test-only-trust-bundle.pem"
        bundle.write_bytes(b"".join(p.read_bytes() for p in ca_files))
        def isolated_dns(hostname,timeout):
            self.assertLessEqual(timeout,10)
            self.hosts.append(hostname)
            return [dns(host_to_ip[hostname])]
        def only_validated_numeric_ip(address,timeout=None,*args,**kwargs):
            self.addresses.append(address)
            if (address[1]!=443 or address[0] not in ip_to_peer):
                raise AssertionError("unapproved numeric IP/port dial")
            return self.original_socket_dial(
                ("127.0.0.1",ip_to_peer[address[0]].port),
                timeout,*args,**kwargs,
            )
        def test_private_context(*args,**kwargs):
            return self.original_ssl_context(
                cafile=str(bundle) if trust else None,
            )
        patches=(
            mock.patch(
                "postmaster.native_file_https_pinned_v10.resolve_records_in_subprocess",
                side_effect=isolated_dns,
            ),
            mock.patch(
                "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
                side_effect=only_validated_numeric_ip,
            ),
            mock.patch(
                "postmaster.native_file_https_pinned_v10.ssl.create_default_context",
                side_effect=test_private_context,
            ),
        )
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def _import(self,source=None,reauthorize=None):
        def trusted_core_session_fence():
            self.verifications.append(True)
        return import_openai_file_v10(
            store=self.store,
            source=source or self.source,
            owner_id="original-signed-principal",
            project_id="tenant-a",
            reauthorize=reauthorize or trusted_core_session_fence,
        )

    def _assert_empty(self):
        self.assertEqual(self.store.status()["files"],0)
        self.assertEqual(self.store.status()["reserved_uploads"],0)
        self.assertEqual(list(self.store.incoming_root.iterdir()),[])

    def test_real_two_hop_redirect_revalidates_each_ip_and_original_tls_sni(self):
        first_ca,first_peer=self._peer(
            self.origin,status=302,
            headers={
                "Location":"https://cdn.example.test/v10/blob?signature=HIDDEN",
                "Content-Type":"text/plain",
            },
            body=b"redirect",
        )
        final_ca,final_peer=self._peer(
            "cdn.example.test",body=b"exact-original-native-input",
            headers={"Content-Type":"application/octet-stream"},
        )
        self._patch_tls(
            {"8.8.8.8":first_peer,"1.1.1.1":final_peer},
            {self.origin:"8.8.8.8","cdn.example.test":"1.1.1.1"},
            [first_ca,final_ca],
        )
        result=self._import()
        self.assertTrue(result["ok"])
        self.assertEqual(self.hosts,[self.origin,"cdn.example.test"])
        self.assertEqual(self.addresses,[("8.8.8.8",443),("1.1.1.1",443)])
        self.assertEqual(first_peer.sni,[self.origin])
        self.assertEqual(final_peer.sni,["cdn.example.test"])
        self.assertIn(b"Host: files.example.test\r\n",first_peer.requests[0])
        self.assertIn(b"Host: cdn.example.test\r\n",final_peer.requests[0])
        self.assertIn(b"GET /signed-archive?token=PRIVATE_QUERY_TOKEN HTTP/1.1",
                      first_peer.requests[0])
        self.assertIn(b"GET /v10/blob?signature=HIDDEN HTTP/1.1",
                      final_peer.requests[0])
        self.assertEqual(len(self.verifications),1)
        info=result["file"]
        self.assertEqual(info["sha256"],
                         hashlib.sha256(b"exact-original-native-input").hexdigest())
        self.assertEqual(self.store.raw_bytes(info["id"])[1],
                         b"exact-original-native-input")
        self.assertEqual(info["project_id"],"tenant-a")
        self.assertEqual(info["owner_id"],"original-signed-principal")

    def test_real_pinned_36_mib_zip_no_second_dns_and_verified_original(self):
        buffer=BytesIO()
        with zipfile.ZipFile(buffer,"w",compression=zipfile.ZIP_STORED) as archive:
            archive.writestr(
                "original/payload.bin",
                b"1234567890ABCDEF"*(36*1024*1024//16),
            )
        payload=buffer.getvalue()
        self.assertGreater(len(payload),36*1024*1024)
        ca,peer=self._peer(
            self.origin,body=payload,
            headers={"Content-Type":"application/zip"},
        )
        self._patch_tls(
            {"8.8.8.8":peer},{self.origin:"8.8.8.8"},[ca],
        )
        saved=self._import()["file"]
        self.assertEqual(self.hosts,[self.origin])
        self.assertEqual(self.addresses,[("8.8.8.8",443)])
        self.assertEqual(peer.sni,[self.origin])
        self.assertEqual(saved["sha256"],hashlib.sha256(payload).hexdigest())
        self.assertEqual(saved["size_bytes"],len(payload))
        with zipfile.ZipFile(self.store.resolve_blob(saved["id"])[1]) as archive:
            entry=archive.getinfo("original/payload.bin")
            self.assertEqual(entry.file_size,36*1024*1024)
            self.assertEqual(entry.CRC,zipfile.crc32(
                b"1234567890ABCDEF"*(36*1024*1024//16),
            ))
        self.assertEqual(self.store.status()["reserved_uploads"],0)

    def test_untrusted_root_or_wrong_cert_host_denies_before_any_file_bytes(self):
        # Trust a proper test CA, but the verified leaf is for an attacker
        # hostname. TLS SNI remains the approved host and must fail closed.
        ca,peer=self._peer("wrong.example.test",body=b"do-not-import")
        self._patch_tls(
            {"8.8.8.8":peer},{self.origin:"8.8.8.8"},[ca],
        )
        with self.assertRaises(RemoteFileError):
            self._import()
        self.assertEqual(self.addresses,[("8.8.8.8",443)])
        self.assertEqual(peer.requests,[])
        self._assert_empty()

    def test_private_redirect_is_rejected_without_second_dns_or_dial(self):
        ca,peer=self._peer(
            self.origin,status=302,
            headers={"Location":"https://127.0.0.1/admin/private"},
        )
        self._patch_tls(
            {"8.8.8.8":peer},{self.origin:"8.8.8.8"},[ca],
        )
        with self.assertRaises(RemoteFileError):
            self._import()
        self.assertEqual(self.hosts,[self.origin])
        self.assertEqual(self.addresses,[("8.8.8.8",443)])
        self._assert_empty()

    def test_http_partial_response_and_ambiguous_headers_cannot_commit(self):
        for status, headers in (
            (206,{"Content-Type":"application/octet-stream"}),
            (200,{"Content-Length":"1"}),
            (200,{"Content-Encoding":"gzip"}),
            (200,{"Transfer-Encoding":"chunked"}),
        ):
            with self.subTest(status=status, headers=headers):
                ca,peer=self._peer(
                    self.origin,status=status,headers=headers,body=b"payload",
                )
                with mock.patch(
                    "postmaster.native_file_https_pinned_v10.resolve_records_in_subprocess",
                    return_value=[dns("8.8.8.8")],
                ),mock.patch(
                    "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
                    side_effect=lambda *a,**k:self.original_socket_dial(
                        ("127.0.0.1",peer.port),a[1] if len(a)>1 else k.get("timeout"),
                    ),
                ),mock.patch(
                    "postmaster.native_file_https_pinned_v10.ssl.create_default_context",
                    side_effect=lambda *a,**k:self.original_ssl_context(cafile=str(ca)),
                ):
                    with self.assertRaises(RemoteFileError):
                        self._import()
                self._assert_empty()

    def test_all_dns_answers_must_be_public_and_no_dial_on_mixed_records(self):
        with mock.patch(
            "postmaster.native_file_https_pinned_v10.resolve_records_in_subprocess",
            return_value=[dns("8.8.8.8"),dns("127.0.0.1")],
        ) as resolver,mock.patch(
            "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
            side_effect=AssertionError("SSRF dial should be impossible"),
        ) as dial:
            with self.assertRaises(RemoteFileError):
                self._import()
        resolver.assert_called_once_with(self.origin,10.0)
        dial.assert_not_called()
        self._assert_empty()

    def test_bounded_isolated_dns_timeout_cannot_connect(self):
        with mock.patch(
            "postmaster.native_file_https_pinned_v10.resolve_records_in_subprocess",
            side_effect=CoreHttpDeadlineExceeded("test isolated DNS expired"),
        ),mock.patch(
            "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
            side_effect=AssertionError("DNS failure must never dial"),
        ) as dial:
            with self.assertRaises(RemoteFileError):
                self._import()
        dial.assert_not_called()
        self._assert_empty()

    def test_authority_revoked_after_complete_verified_tls_before_commit(self):
        ca,peer=self._peer(self.origin,body=b"secret-original")
        self._patch_tls(
            {"8.8.8.8":peer},{self.origin:"8.8.8.8"},[ca],
        )
        def revoked():
            raise PermissionError("original Core session has been revoked")
        with self.assertRaises(PermissionError):
            self._import(reauthorize=revoked)
        self.assertEqual(peer.sni,[self.origin])
        self._assert_empty()
        self.assertEqual(
            len(list(self.store.blob_root.glob("[0-9a-f][0-9a-f]/*"))),0,
        )

    def test_absolute_transfer_timeout_interrupts_trickling_tls_peer(self):
        release=threading.Event()
        ca,peer=self._peer(
            self.origin,body=b"no-response-without-hold-release",
            release_response=release,
        )
        self._patch_tls(
            {"8.8.8.8":peer},{self.origin:"8.8.8.8"},[ca],
        )
        try:
            with self.assertRaises(RemoteFileError):
                with open_pinned_https_file_v10(
                    self.source["download_url"],max_transfer_seconds=0.25,
                ) as response:
                    response.iter_raw().__next__()
            self.assertTrue(peer.sent.is_set())
            self._assert_empty()
        finally:
            release.set()

    def test_invalid_budget_refuses_source_before_tls_and_never_ingests(self):
        for invalid in (0,-1,3601):
            with self.subTest(invalid=invalid):
                with mock.patch(
                    "postmaster.native_file_https_pinned_v10.resolve_records_in_subprocess",
                    return_value=[dns("8.8.8.8")],
                ),mock.patch(
                    "postmaster.plugin_core_pinned_https_v10.socket.create_connection",
                    side_effect=AssertionError("invalid transfer budget dialed"),
                ) as dial:
                    with self.assertRaises(RemoteFileError):
                        with open_pinned_https_file_v10(
                            self.source["download_url"],
                            max_transfer_seconds=invalid,
                        ):
                            self.fail("source opened despite invalid budget")
                dial.assert_not_called()
        self._assert_empty()

    def test_strict_request_target_and_authority_parser(self):
        for url in (
            "http://files.example.test/archive",
            "https://127.0.0.1/secret",
            "https://[::1]/private",
            "https://user:password@files.example.test/archive",
            "https://files.example.test:8080/archive",
            "https://files.example.test/archive#fragment",
            "https://files.example.test//bad path",
            "https://files.example.test/archive\r\nX-Injected: yes",
            "https://files.example.test\\evil",
            "https://files..example.test/archive",
            "https://files.example.test/?a=\nheader",
        ):
            with self.subTest(url=url),self.assertRaises(RemoteFileError):
                _file_https_destination(url)
        self.assertEqual(
            _file_https_destination(
                "https://files.example.test:443/assets.zip?token=SIGNED"
            ),
            ("files.example.test","/assets.zip?token=SIGNED"),
        )


if __name__=="__main__":
    unittest.main()
