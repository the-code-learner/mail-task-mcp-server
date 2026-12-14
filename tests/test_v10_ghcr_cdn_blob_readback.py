"""GHCR OCI blob 307 fixed CDN contract + fully signed remote root/child/config.

No actual external GHCR access, real publisher key or user data. The real
localhost CA/X509 transport is separately exercised by the existing suite.
"""
from __future__ import annotations

import hashlib
import json
import ssl
import unittest
from unittest.mock import patch

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import (
    make_v10_canonical_signed_registry_distribution_link_v2,
)
from postmaster.core_v10_owner_signed_https_registry_readback import (
    V10OwnerHTTPSRegistryDenied, _get_exact,
    verify_v10_owner_signed_https_registry_readback,
    _cdn_target_ghcr_blob_only,
)
from test_v10_signed_registry_raw_readback import (
    V10OwnerSignedRealRegistryBytesTests,
)

_NAMESPACE="the-code-learner/postmaster-v10"
_REPO="ghcr.io/"+_NAMESPACE
_TOKEN="abcdefghijklmnopqrstuvwxyzabcdef"
_OCI_INDEX="application/vnd.oci.image.index.v1+json"
_OCI_LEAF="application/vnd.oci.image.manifest.v1+json"
_OCI_CONFIG="application/octet-stream"


def digest(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


class MockHTTPSReply:
    def __init__(self,status,body=b"",media=None,headers=None):
        self.status=status
        self.body=body
        self._headers={
            "Content-Type":media,
            "Content-Length":str(len(body)),
            **(headers or {}),
        }

    def getheader(self,key,default=None):
        value=self._headers.get(key)
        return default if value is None else value

    def read(self,limit):
        return self.body[:limit]


class GHCRAnonymousExactCDNBlobTests(unittest.TestCase):
    def setUp(self):
        fixture=V10OwnerSignedRealRegistryBytesTests(
            "test_exact_owner_signed_index_child_config_accept_without_deployment"
        )
        fixture.setUp()
        self.fixture=fixture
        self.owner=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=fixture.owner.public_ed25519_key,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,
            channel="beta", sequence_floor=1,
            previous_version="v10.0.0-beta.1",
        )
        self.root=fixture.root
        self.child=fixture.leaf
        self.config=fixture.config
        self.sign()
        self.url="https://pkg-containers.githubusercontent.com/ghcr1/blobs/"+digest(self.config)+"?se=signed-and-scoped&sp=r"
        self.token_reply=MockHTTPSReply(
            200,json.dumps({"token":_TOKEN}).encode(),media="application/json",
        )
        self.config_reply=MockHTTPSReply(
            307,media="application/octet-stream",
            headers={"Location":self.url},
        )
        self.cdn_reply=MockHTTPSReply(
            200,self.config,media="application/octet-stream",
        )
        self.response_overrides={}
        self.events=[]

    def sign(self):
        self.v1=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",channel="beta",sequence=2,
            source_commit="a"*40,image_repository=_REPO,
            oci_sha256=digest(self.root)[7:],
            archive_sha256="b"*64,
        )
        self.v2=make_v10_canonical_signed_registry_distribution_link_v2(
            owner_policy=self.owner,
            version="v10.0.0-beta.2",sequence=2,
            source_commit="a"*40,
            v1_signed_manifest_sha256=digest(self.v1)[7:],
            original_archive_sha256="b"*64,
            original_archive_primary_oci_leaf_sha256="c"*64,
            original_image_store_id_sha256="d"*64,
            original_rootfs_diffids=["sha256:"+"1"*64,"sha256:"+"2"*64],
            registry_top_manifest_sha256=digest(self.root)[7:],
            registry_runnable_manifest_sha256=digest(self.child)[7:],
            registry_config_sha256=digest(self.config)[7:],
        )

    def fake_connection(self):
        case=self
        class Connection:
            def __init__(self,host,port,context,timeout):
                case.events.append(("connect",host,port,context.check_hostname))
                self.host=host
            def request(self,method,path,headers):
                self.path=path
                case.events.append(("request",self.host,method,path,dict(headers)))
            def getresponse(self):
                case.events.append(("response",self.host))
                if (self.host,self.path) in case.response_overrides:
                    return case.response_overrides[(self.host,self.path)]
                if self.host=="ghcr.io":
                    if self.path.startswith("/token?"):
                        return case.token_reply
                    if self.path=="/v2/"+_NAMESPACE+"/manifests/"+digest(case.root):
                        return MockHTTPSReply(200,case.root,_OCI_INDEX,headers={
                            "Docker-Content-Digest":digest(case.root)
                        })
                    if self.path=="/v2/"+_NAMESPACE+"/manifests/"+digest(case.child):
                        return MockHTTPSReply(200,case.child,_OCI_LEAF)
                    if self.path=="/v2/"+_NAMESPACE+"/blobs/"+digest(case.config):
                        return case.config_reply
                elif self.host=="pkg-containers.githubusercontent.com":
                    if self.path==case.url.split(".com",1)[1]:
                        return case.cdn_reply
                return MockHTTPSReply(404)
            def close(self):
                case.events.append(("close",self.host))
        return Connection

    def audit(self,**changes):
        kwargs=dict(
            v1_manifest_bytes=self.v1,
            v1_detached_signature=self.fixture.signer.sign(self.v1),
            v2_link_manifest_bytes=self.v2,
            v2_detached_signature=self.fixture.signer.sign(self.v2),
            owner_policy=self.owner,
            independently_pinned_source_commit="a"*40,
            independently_pinned_archive_sha256="b"*64,
            independently_pinned_local_oci_leaf_sha256="c"*64,
            independently_pinned_original_store_id_sha256="d"*64,
            independently_pinned_rootfs_diffids=[
                "sha256:"+"1"*64,"sha256:"+"2"*64,
            ],
            independently_pinned_original_runtime_config=self.fixture.runtime,
            explicit_preproduction_readonly_only=True,
        )
        kwargs.update(changes)
        with patch(
            "postmaster.core_v10_owner_signed_https_registry_readback.http.client.HTTPSConnection",
            self.fake_connection(),
        ):
            return verify_v10_owner_signed_https_registry_readback(**kwargs)

    def rejected(self,**changes):
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            self.audit(**changes)

    def test_owner_signed_GHCR_root_child_and_CONFIG_307_CDN_SHA_checked(self):
        got=self.audit()
        self.assertTrue(got["actual_approved_registry_https_digest_bytes_verified"])
        self.assertTrue(got["supplied_registry_bytes_match_both_owner_signatures"])
        self.assertFalse(got["ci_ephemeral_localhost_registry_only"])
        self.assertFalse(got["real_external_registry_or_GHCR_publisher_verified"])
        self.assertFalse(got["production_ready"])
        self.assertFalse(got["live_cutover_authorized"])
        outgoing=[x for x in self.events if x[0]=="request"]
        self.assertEqual(len(outgoing),5) # token, root, child, config, CDN
        self.assertEqual(outgoing[-1][1],"pkg-containers.githubusercontent.com")
        self.assertNotIn("Authorization",outgoing[-1][-1])
        self.assertEqual(outgoing[3][-1].get("Authorization"),"Bearer "+_TOKEN)
        self.assertTrue(all(x[0]!="connect" or x[3] for x in self.events))

    def test_CDN_wrong_compressed_config_SHA_rejected(self):
        self.cdn_reply=MockHTTPSReply(200,b"substituted",_OCI_CONFIG)
        self.rejected()

    def test_CDN_wrong_length_rejected(self):
        self.cdn_reply=MockHTTPSReply(200,self.config,_OCI_CONFIG,headers={"Content-Length":"1"})
        self.rejected()

    def test_CDN_redirect_second_hop_rejected(self):
        self.cdn_reply=MockHTTPSReply(307,headers={"Location":self.url})
        self.rejected()
        self.assertEqual(len([x for x in self.events if x[0]=="request"]),5)

    def test_CDN_401_challenge_does_not_send_auth(self):
        self.cdn_reply=MockHTTPSReply(401,headers={"WWW-Authenticate":"Basic evil"})
        self.rejected()
        outgoing=[x for x in self.events if x[0]=="request"]
        self.assertNotIn("Authorization",outgoing[-1][-1])

    def test_CDN_206_partial_response_denied(self):
        self.cdn_reply=MockHTTPSReply(206,self.config,_OCI_CONFIG,headers={"Content-Range":"bytes 0-4/10"})
        self.rejected()

    def test_CDN_wrong_MIME_denied(self):
        self.cdn_reply=MockHTTPSReply(200,self.config,"text/html")
        self.rejected()

    def test_CDN_wrong_content_encoding_denied(self):
        self.cdn_reply=MockHTTPSReply(200,self.config,_OCI_CONFIG,headers={"Content-Encoding":"gzip"})
        self.rejected()

    def test_CDN_wrong_registry_digest_header_denied(self):
        self.cdn_reply=MockHTTPSReply(200,self.config,_OCI_CONFIG,headers={"Docker-Content-Digest":"sha256:"+"0"*64})
        self.rejected()

    def test_GHCR_302_instead_of_one_307_denied(self):
        self.config_reply=MockHTTPSReply(302,headers={"Location":self.url})
        self.rejected()
        self.assertEqual(len([x for x in self.events if x[0]=="connect" and x[1]=="pkg-containers.githubusercontent.com"]),0)

    def test_GHCR_manifest_redirect_not_permitted(self):
        self.response_overrides[("ghcr.io","/v2/"+_NAMESPACE+"/manifests/"+digest(self.root))]=MockHTTPSReply(
            307,headers={"Location":self.url},
        )
        self.rejected()
        self.assertEqual(len([x for x in self.events if x[0]=="connect" and x[1]=="pkg-containers.githubusercontent.com"]),0)

    def test_wrong_owner_signature_is_rejected_before_TOKEN(self):
        self.rejected(v1_detached_signature=b"X"*64)
        self.assertEqual(self.events,[])

    def test_CDN_url_must_be_https_approved_origin_path_and_bounded(self):
        bad=[
            "http://pkg-containers.githubusercontent.com/ghcr1/blobs/"+digest(self.config)+"?token=x",
            "https://evil.example/ghcr1/blobs/"+digest(self.config)+"?token=x",
            "https://pkg-containers.githubusercontent.com.evil.example/ghcr1/blobs/"+digest(self.config)+"?a=x",
            "https://user:pass@pkg-containers.githubusercontent.com/ghcr1/blobs/"+digest(self.config)+"?a=x",
            "https://pkg-containers.githubusercontent.com:444/ghcr1/blobs/"+digest(self.config)+"?a=x",
            "https://pkg-containers.githubusercontent.com/ghcr1/blobs/"+digest(self.config)+"?a=x#fragment",
            "https://pkg-containers.githubusercontent.com/ghcr1/blobs/"+digest(self.config),
            "/ghcr1/blobs/"+digest(self.config)+"?a=x",
            "https://pkg-containers.githubusercontent.com/ghcr1/blobs/%2e%2e?a=x",
            "https://pkg-containers.githubusercontent.com/ghcr1/blobs/"+digest(self.config)+"?a=x\nHost:evil",
            "https://pkg-containers.githubusercontent.com/ghcr1/blobs/"+digest(self.config)+"?a="+"x"*12000,
            "https://pkg-containers.githubusercontent.com/other/blob?x",
            "https://pkg-containers.githubusercontent.com\\@evil/ghcr1/blobs/"+digest(self.config)+"?a=x",
        ]
        for value in bad:
            with self.subTest(value=value[:55]):
                self.config_reply=MockHTTPSReply(307,headers={"Location":value})
                self.events.clear()
                self.rejected()
                self.assertEqual(
                    len([x for x in self.events if x[0]=="connect" and x[1]=="pkg-containers.githubusercontent.com"]),0,
                )

    def test_CDN_allows_only_fixed_GHCR_signed_blob_path(self):
        self.assertEqual(
            _cdn_target_ghcr_blob_only(self.url,digest(self.config)),
            self.url.split(".com",1)[1],
        )

    def test_ghcr_bearer_never_delivered_to_non443_origin(self):
        with self.assertRaises(V10OwnerHTTPSRegistryDenied):
            _get_exact(
                "ghcr.io",8443,_NAMESPACE,ssl.create_default_context(),
                "blobs",digest(self.config),frozenset({_OCI_CONFIG}),
                len(self.config)+1,anonymous_ghcr_token=_TOKEN,
            )
        self.assertEqual(self.events,[])


if __name__=="__main__":
    unittest.main()
