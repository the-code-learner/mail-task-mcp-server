"""Real loopback TLS/CA and actual HTTP Registry v2 protocol acceptance.

All bytes, v1/v2 signatures and original identity pins are ephemeral synthetic
fixtures. Nothing calls GHCR, Docker, real v9, sender, Portainer or plugins.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import (
    make_v10_canonical_signed_registry_distribution_link_v2,
)
from postmaster.core_v10_owner_signed_https_registry_readback import (
    V10OwnerHTTPSRegistryDenied,
    verify_v10_owner_signed_https_registry_readback,
)
from test_v10_signed_registry_raw_readback import (
    V10OwnerSignedRealRegistryBytesTests,
)

_NAMESPACE = "postmaster-v10-local-ci-only"
_CI_ENV = {
    "GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux",
    "POSTMASTER_V10_DEV_ONLY": "1",
    "POSTMASTER_V10_PERSISTENCE_DEV_ONLY": "1",
}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _issue_server_cert(ca_dir, suffix):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(
        x509.oid.NameOID.COMMON_NAME, "v10-isolated-local-registry",
    )])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1))
        .not_valid_after(now+timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .sign(key, hashes.SHA256()))
    certificate = ca_dir / ("server" + suffix + ".pem")
    private = ca_dir / ("key" + suffix + ".pem")
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    certificate.chmod(0o600)
    private.chmod(0o600)
    return certificate, private


class _RegistryHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.requests.append((self.path, dict(self.headers)))
        response = self.server.responses.get(self.path)
        if response is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        status, body, media, extras = response
        self.send_response(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        for key, value in extras.items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

    def log_message(self, *args):
        pass


class OriginalSignedActualHTTPSRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="v10-ci-private-tls-registry-",dir="/tmp")
        cls.directory = Path(cls.tmp.name)
        cls.cert, key = _issue_server_cert(cls.directory, "-valid")
        cls.bad_cert, _ = _issue_server_cert(cls.directory, "-untrusted")
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _RegistryHandler)
        cls.server.responses = {}
        cls.server.requests = []
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server_context.load_cert_chain(str(cls.cert), keyfile=str(key))
        cls.server.socket = server_context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]
        cls.repo = "127.0.0.1:" + str(cls.port) + "/" + _NAMESPACE

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls.tmp.cleanup()

    def setUp(self):
        fixture=V10OwnerSignedRealRegistryBytesTests(
            "test_exact_owner_signed_index_child_config_accept_without_deployment"
        )
        fixture.setUp()
        self.fixture=fixture
        self.signer=fixture.signer
        self.root=fixture.root
        self.child=fixture.leaf
        self.config=fixture.config
        self.owner=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=fixture.owner.public_ed25519_key,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,channel="beta",sequence_floor=1,
            previous_version="v10.0.0-beta.1",
        )
        self.resign()
        self.server.requests.clear()
        self.reset_responses()

    def resign(self):
        self.v1=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",channel="beta",
            source_commit="a"*40,sequence=2,image_repository=self.repo,
            oci_sha256=_sha(self.root),archive_sha256="b"*64,
        )
        self.v2=make_v10_canonical_signed_registry_distribution_link_v2(
            owner_policy=self.owner,
            version="v10.0.0-beta.2",sequence=2,
            source_commit="a"*40,v1_signed_manifest_sha256=_sha(self.v1),
            original_archive_sha256="b"*64,
            original_archive_primary_oci_leaf_sha256="c"*64,
            original_image_store_id_sha256="d"*64,
            original_rootfs_diffids=[
                "sha256:"+"1"*64,"sha256:"+"2"*64,
            ],
            registry_top_manifest_sha256=_sha(self.root),
            registry_runnable_manifest_sha256=_sha(self.child),
            registry_config_sha256=_sha(self.config),
        )

    def reset_responses(self):
        self.root_path="/v2/"+_NAMESPACE+"/manifests/sha256:"+_sha(self.root)
        self.child_path="/v2/"+_NAMESPACE+"/manifests/sha256:"+_sha(self.child)
        self.config_path="/v2/"+_NAMESPACE+"/blobs/sha256:"+_sha(self.config)
        self.server.responses={
            self.root_path:(200,self.root,
                "application/vnd.oci.image.index.v1+json",
                {"Docker-Content-Digest":"sha256:"+_sha(self.root)}),
            self.child_path:(200,self.child,
                "application/vnd.oci.image.manifest.v1+json",
                {"Docker-Content-Digest":"sha256:"+_sha(self.child)}),
            self.config_path:(200,self.config,
                "application/octet-stream",
                {"Docker-Content-Digest":"sha256:"+_sha(self.config)}),
        }

    def run_audit(self,**changes):
        kwargs=dict(
            v1_manifest_bytes=self.v1,
            v1_detached_signature=self.signer.sign(self.v1),
            v2_link_manifest_bytes=self.v2,
            v2_detached_signature=self.signer.sign(self.v2),
            owner_policy=self.owner,
            independently_pinned_source_commit="a"*40,
            independently_pinned_archive_sha256="b"*64,
            independently_pinned_local_oci_leaf_sha256="c"*64,
            independently_pinned_original_store_id_sha256="d"*64,
            independently_pinned_rootfs_diffids=[
                "sha256:"+"1"*64,"sha256:"+"2"*64,
            ],
            independently_pinned_original_runtime_config=self.fixture.runtime,
            ci_loopback_ca_file=self.cert,
            explicit_ci_loopback_only=True,
            explicit_preproduction_readonly_only=True,
        )
        kwargs.update(changes)
        with patch.dict(os.environ,_CI_ENV):
            return verify_v10_owner_signed_https_registry_readback(**kwargs)

    def fail(self,**changes):
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.run_audit(**changes)

    def altered_response(self,path,**changes):
        status,body,media,headers=self.server.responses[path]
        data=dict(status=status,body=body,media=media,headers=dict(headers))
        data.update(changes)
        self.server.responses[path]=(
            data["status"],data["body"],data["media"],data["headers"]
        )

    def test_REAL_HTTPS_CA_signed_index_child_config_and_no_deploy(self):
        result=self.run_audit()
        self.assertTrue(result["actual_approved_registry_https_digest_bytes_verified"])
        self.assertTrue(result["actual_tls_origin_hostname_and_trust_chain_verified"])
        self.assertTrue(result["ci_ephemeral_localhost_registry_only"])
        self.assertFalse(result["real_external_registry_or_GHCR_publisher_verified"])
        self.assertFalse(result["image_downloaded_or_installed"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(
            [x[0] for x in self.server.requests],
            [self.root_path,self.child_path,self.config_path],
        )

    def test_REAL_HTTPS_signed_direct_leaf_without_index(self):
        self.root=self.child
        self.resign()
        self.root_path="/v2/"+_NAMESPACE+"/manifests/sha256:"+_sha(self.root)
        self.server.responses={
            self.root_path:(200,self.root,
                "application/vnd.oci.image.manifest.v1+json",
                {"Docker-Content-Digest":"sha256:"+_sha(self.root)}),
            self.config_path:(200,self.config,
                "application/octet-stream",
                {"Docker-Content-Digest":"sha256:"+_sha(self.config)}),
        }
        got=self.run_audit()
        self.assertFalse(got["registry_index_selected_exactly_one_linux_amd64"])
        self.assertEqual(len(self.server.requests),2)

    def test_signature_fails_before_network(self):
        self.fail(v2_detached_signature=b"\0"*64)
        self.assertEqual(self.server.requests,[])

    def test_wrong_owner_public_key_fails_before_network(self):
        other=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=b"\x03"*32,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,channel="beta",sequence_floor=1,
        )
        self.fail(owner_policy=other)
        self.assertEqual(self.server.requests,[])

    def test_wrong_source_archive_pin_fails_before_network(self):
        self.fail(independently_pinned_archive_sha256="0"*64)
        self.assertEqual(self.server.requests,[])

    def test_untrusted_certificate_is_denied_by_actual_TLS(self):
        self.fail(ci_loopback_ca_file=self.bad_cert)

    def test_untrusted_system_CA_cannot_silently_replace_CI_CA(self):
        self.fail(ci_loopback_ca_file=None)

    def test_no_CI_mode_denied_before_network(self):
        self.fail(explicit_ci_loopback_only=False)
        self.assertEqual(self.server.requests,[])

    def test_no_explicit_preproduction_permission_denied(self):
        self.fail(explicit_preproduction_readonly_only=False)
        self.assertEqual(self.server.requests,[])

    def test_REAL_HTTPS_302_redirect_to_other_host_denied(self):
        self.altered_response(self.root_path,status=302,
                              headers={"Location":"https://evil.invalid/"})
        self.fail()
        self.assertEqual(len(self.server.requests),1)

    def test_REAL_HTTPS_401_bearer_challenge_denied_no_token(self):
        self.altered_response(self.root_path,status=401,headers={
            "WWW-Authenticate":'Bearer realm="https://evil.invalid/token"'
        })
        self.fail()
        self.assertEqual(len(self.server.requests),1)
        self.assertNotIn("Authorization",self.server.requests[0][1])

    def test_REAL_HTTPS_wrong_root_digest_header_denied(self):
        self.altered_response(self.root_path,headers={
            "Docker-Content-Digest":"sha256:"+"e"*64,
        })
        self.fail()

    def test_REAL_HTTPS_missing_required_root_digest_header_denied(self):
        self.altered_response(self.root_path,headers={})
        self.fail()

    def test_REAL_HTTPS_config_body_tamper_after_remote_digest_denied(self):
        self.altered_response(self.config_path,body=self.config+b" ")
        self.fail()

    def test_REAL_HTTPS_child_body_tamper_after_remote_digest_denied(self):
        self.altered_response(self.child_path,body=self.child+b" ")
        self.fail()

    def test_REAL_HTTPS_root_body_tamper_after_remote_digest_denied(self):
        self.altered_response(self.root_path,body=self.root+b" ")
        self.fail()

    def test_REAL_HTTPS_HTML_instead_of_OCI_content_type_denied(self):
        self.altered_response(self.root_path,media="text/html")
        self.fail()

    def test_REAL_HTTPS_gzip_content_encoding_denied(self):
        self.altered_response(self.root_path,headers={
            "Docker-Content-Digest":"sha256:"+_sha(self.root),
            "Content-Encoding":"gzip",
        })
        self.fail()

    def test_REAL_HTTPS_206_partial_response_denied(self):
        self.altered_response(self.root_path,status=206)
        self.fail()

    def test_REAL_HTTPS_proxy_environment_cannot_redirect_exact_origin(self):
        with patch.dict(os.environ,{
            "HTTPS_PROXY":"http://127.0.0.1:1",
            "HTTP_PROXY":"http://127.0.0.1:1",
        }):
            receipt=self.run_audit()
        self.assertTrue(receipt[
            "http_redirects_proxies_operator_credentials_or_mutable_tags_used"
        ] is False)

    def test_REAL_HTTPS_unapproved_registry_namespace_denied_before_network(self):
        forged_repo="registry.example.invalid/"+_NAMESPACE
        other=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.fixture.owner.public_ed25519_key,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=forged_repo,channel="beta",sequence_floor=1,
        )
        v1=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",channel="beta",source_commit="a"*40,
            sequence=2,image_repository=forged_repo,
            oci_sha256=_sha(self.root),archive_sha256="b"*64,
        )
        v2=make_v10_canonical_signed_registry_distribution_link_v2(
            owner_policy=other,
            version="v10.0.0-beta.2",sequence=2,source_commit="a"*40,
            v1_signed_manifest_sha256=_sha(v1),original_archive_sha256="b"*64,
            original_archive_primary_oci_leaf_sha256="c"*64,
            original_image_store_id_sha256="d"*64,
            original_rootfs_diffids=["sha256:"+"1"*64,"sha256:"+"2"*64],
            registry_top_manifest_sha256=_sha(self.root),
            registry_runnable_manifest_sha256=_sha(self.child),
            registry_config_sha256=_sha(self.config),
        )
        self.fail(
            owner_policy=other,
            v1_manifest_bytes=v1,
            v1_detached_signature=self.signer.sign(v1),
            v2_link_manifest_bytes=v2,
            v2_detached_signature=self.signer.sign(v2),
        )
        self.assertEqual(self.server.requests,[])



class AnonymousGHCRPublicPullTokenContractTests(unittest.TestCase):
    """No off-host contact: fake GHCR /token HTTP at a fixed origin ONLY."""

    def setUp(self):
        from postmaster.core_v10_owner_signed_https_registry_readback import (
            _anonymous_public_ghcr_pull_token, _parse_anonymous_ghcr_token,
        )
        self.obtain=_anonymous_public_ghcr_pull_token
        self.parse=_parse_anonymous_ghcr_token
        self.body=b'{"token":"eyJhbGciOiJFZERTQSJ9.eyJwdWxsIjp0cnVlfQ.signature"}'
        self.status=200
        self.content_type="application/json"
        self.location=None
        self.events=[]
        self.namespace="the-code-learner/postmaster-v10"

    def fake_connection(self):
        owner=self
        class Response:
            @property
            def status(self):
                return owner.status
            def getheader(self,key,default=None):
                m={
                    "Content-Type":owner.content_type,
                    "Content-Length":str(len(owner.body)),
                    "Location":owner.location,
                }
                return m.get(key,default)
            def read(self,limit):
                return owner.body[:limit]
        class Connection:
            def __init__(self,host,port,context,timeout):
                owner.events.append(("connect",host,port,timeout))
            def request(self,method,path,headers):
                owner.events.append(("request",method,path,dict(headers)))
            def getresponse(self):
                return Response()
            def close(self):
                owner.events.append(("close",))
        return Connection

    def request(self,namespace=None):
        with patch(
            "postmaster.core_v10_owner_signed_https_registry_readback.http.client.HTTPSConnection",
            self.fake_connection(),
        ):
            return self.obtain(
                self.namespace if namespace is None else namespace,
                ssl.create_default_context(),
            )

    def test_fixed_ghcr_token_host_443_public_pull_scope_only(self):
        got=self.request()
        self.assertIn("signature",got)
        self.assertEqual(self.events[0][1:3],("ghcr.io",443))
        self.assertEqual(self.events[1][1],"GET")
        self.assertEqual(
            self.events[1][2],
            "/token?scope=repository:the-code-learner/postmaster-v10:pull&service=ghcr.io",
        )
        self.assertNotIn("Authorization",self.events[1][3])
        self.assertEqual(self.events[-1],("close",))

    def test_anonymous_token_accepts_noncanonical_standard_JSON(self):
        self.body=b' { "expires_in": 120, "token" : "abcdefghijklmnop" } '
        self.assertEqual(self.request(),"abcdefghijklmnop")
        self.assertEqual(len([x for x in self.events if x[0]=="request"]),1)

    def test_anonymous_token_rejects_nonfinite_JSON(self):
        self.body=b'{"token":"abcdefghijklmnop","expires_in":NaN}'
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()

    def test_anonymous_token_must_be_nonempty_print_never(self):
        self.body=b'{"token":""}'
        with self.assertRaises(V10OwnerHTTPSRegistryDenied) as err:
            self.request()
        self.assertNotIn("token",str(err.exception).lower())

    def test_anonymous_token_duplicate_json_keys_denied(self):
        self.body=b'{"token":"aaaaaaaaaaaaaaaa","token":"bbbbbbbbbbbbbbbb"}'
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()

    def test_token_extra_fields_and_basic_credentials_denied(self):
        self.body=b'{"token":"aaaaaaaaaaaaaaaa","refresh_token":"bbbbbbbbbbbbbbbb"}'
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()

    def test_token_401_challenge_does_not_redirect_or_retry(self):
        self.status=401
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()
        self.assertEqual(len([x for x in self.events if x[0]=="request"]),1)

    def test_token_wrong_content_type_denied(self):
        self.content_type="text/html"
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()

    def test_token_redirect_to_any_host_denied(self):
        self.status=302
        self.location="https://example.invalid/evil"
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()
        self.assertEqual(len([x for x in self.events if x[0]=="request"]),1)

    def test_token_oversized_response_denied(self):
        self.body=b"x"*8193
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()

    def test_token_invalid_expiration_denied(self):
        self.body=b'{"token":"aaaaaaaaaaaaaaaa","expires_in":86400}'
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.request()

    def test_token_foreign_namespace_or_path_traversal_denied_before_connect(self):
        for namespace in ("../other", "Other/Foo", "a//b", "foo/../bar", "other:push"):
            self.events.clear()
            with self.subTest(namespace=namespace):
                with self.assertRaises(V10OwnerHTTPSRegistryDenied):
                    self.request(namespace)
                self.assertEqual(self.events,[])

    def test_exact_anonymous_bearer_only_sent_to_ghcr_host(self):
        from postmaster.core_v10_owner_signed_https_registry_readback import _get_exact
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            _get_exact(
                "127.0.0.1",443,self.namespace,ssl.create_default_context(),
                "manifests","sha256:"+"a"*64,
                frozenset({"application/vnd.oci.image.index.v1+json"}),
                1024,anonymous_ghcr_token="a"*20,
            )


class OriginalSourceBuiltTLSRelayBridgeTests(unittest.TestCase):
    """Fast fixture rehearsal of exact source-built Docker Registry → TLS bridge.

    The mandatory full OCI workflow then repeats with the original compiled
    Core+Rust actual Docker-save image and actual Registry v2 pushed bytes.
    """

    def setUp(self):
        fixture=V10OwnerSignedRealRegistryBytesTests(
            "test_exact_owner_signed_index_child_config_accept_without_deployment"
        )
        fixture.setUp()
        self.fixture=fixture
        self.kwargs=dict(
            registry_root=fixture.root,
            registry_child=fixture.leaf,
            registry_config=fixture.config,
            signer=fixture.signer,
            original_source_commit="a"*40,
            original_archive_sha256="b"*64,
            original_oci_leaf_sha256="c"*64,
            original_image_store_sha256="d"*64,
            original_diffids=["sha256:"+"1"*64,"sha256:"+"2"*64],
            original_full_runtime_config=fixture.runtime,
            explicit_ephemeral_ci_only=True,
        )

    def bridge(self, **updates):
        from v10_local_registry_real_tls_original_byte_relay import (
            attest_original_source_built_registry_with_real_private_TLS,
        )
        data={**self.kwargs, **updates}
        with patch.dict(os.environ,_CI_ENV):
            return attest_original_source_built_registry_with_real_private_TLS(
                **data,
            )

    def test_REAL_original_OCI_index_child_config_private_signed_TLS_bridge(self):
        row=self.bridge()
        self.assertTrue(row[
            "source_built_real_registry_byte_copy_reverified_over_real_CA_authenticated_TLS"
        ])
        self.assertTrue(row[
            "source_built_real_registry_OCI_bytes_bound_to_physical_reopened_two_owner_test_signatures"
        ])
        self.assertTrue(row[
            "source_built_actual_OCI_root_child_config_immutable_TLS_GETs_verified"
        ])
        self.assertFalse(row["real_GHCR_origin_or_publisher_contacted"])
        self.assertFalse(row["production_ready"])
        self.assertFalse(row["live_cutover_authorized"])

    def test_REAL_original_OCI_signed_TLS_refuses_runtime_source_mismatch(self):
        with self.assertRaises(PermissionError):
            self.bridge(original_full_runtime_config={
                **self.fixture.runtime, "User":"0:0",
            })

    def test_REAL_original_OCI_signed_TLS_refuses_deployment_mode(self):
        with self.assertRaises(PermissionError):
            self.bridge(explicit_ephemeral_ci_only=False)


if __name__=="__main__":
    unittest.main()
