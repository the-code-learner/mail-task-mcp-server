"""Real TLS complete signed root/index+config+ALL OCI layer material.

Uses disposable self-signed X509, real TLS socket, real Ed25519 signatures,
no external network, Docker, GHCR push, plugin, v9 or production effects.
"""
from __future__ import annotations

import gzip
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import (
    make_v10_canonical_signed_registry_distribution_link_v2,
)
from postmaster.core_v10_owner_signed_https_full_layer_readback import (
    V10OwnerHTTPSFullLayersDenied,
    verify_v10_owner_signed_https_complete_image_layers,
    _get_full_layer,
)
from test_v10_owner_signed_https_registry_readback import (
    _issue_server_cert,_RegistryHandler,_CI_ENV,
)
from test_v10_signed_registry_raw_readback import (
    V10OwnerSignedRealRegistryBytesTests,
)

_NAMESPACE="postmaster-v10-local-ci-only"
_OCI_CONFIG="application/vnd.oci.image.config.v1+json"
_OCI_LEAF="application/vnd.oci.image.manifest.v1+json"
_OCI_INDEX="application/vnd.oci.image.index.v1+json"
_OCI_GZIP="application/vnd.oci.image.layer.v1.tar+gzip"


def raw(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


class CompleteSourceSignedRealHTTPSLayersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix="v10-ci-real-full-layers-tls-",dir="/tmp")
        cls.directory=Path(cls.tmp.name)
        cls.cert, key=_issue_server_cert(cls.directory,"-full-layers")
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),_RegistryHandler)
        cls.server.responses={}
        cls.server.requests=[]
        cls.server.daemon_threads=True
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cls.cert),keyfile=str(key))
        cls.server.socket=ctx.wrap_socket(cls.server.socket,server_side=True)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
        cls.port=cls.server.server_address[1]
        cls.repo="127.0.0.1:"+str(cls.port)+"/"+_NAMESPACE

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
        self.raw_layers=[
            b"plain original python core byte layer\n"*96,
            b"plain original Rust runner byte layer\n"*144,
        ]
        self.compressed=[
            gzip.compress(data,mtime=0) for data in self.raw_layers
        ]
        self.diffids=["sha256:"+sha(data) for data in self.raw_layers]
        self.runtime=fixture.runtime
        self.config=raw({
            "os":"linux","architecture":"amd64",
            "rootfs":{"type":"layers","diff_ids":self.diffids},
            "config":self.runtime,
        })
        self.layers=[
            {
                "mediaType":_OCI_GZIP,"digest":"sha256:"+sha(body),
                "size":len(body),
            } for body in self.compressed
        ]
        self.leaf=raw({
            "schemaVersion":2,"mediaType":_OCI_LEAF,
            "config":{
                "mediaType":_OCI_CONFIG,
                "digest":"sha256:"+sha(self.config),
                "size":len(self.config),
            },
            "layers":self.layers,
        })
        self.index=raw({
            "schemaVersion":2,"mediaType":_OCI_INDEX,
            "manifests":[{
                "mediaType":_OCI_LEAF,
                "digest":"sha256:"+sha(self.leaf),
                "size":len(self.leaf),
                "platform":{"os":"linux","architecture":"amd64"},
            }],
        })
        self.owner=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=fixture.owner.public_ed25519_key,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=self.repo,
            channel="beta",sequence_floor=1,
            previous_version="v10.0.0-beta.1",
        )
        self.resign()
        self.server.requests.clear()
        self.responses()

    def resign(self):
        self.v1=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.2",channel="beta",sequence=2,
            source_commit="a"*40,image_repository=self.repo,
            oci_sha256=sha(self.index),archive_sha256="b"*64,
        )
        self.v2=make_v10_canonical_signed_registry_distribution_link_v2(
            owner_policy=self.owner,
            version="v10.0.0-beta.2",sequence=2,
            source_commit="a"*40,
            v1_signed_manifest_sha256=sha(self.v1),
            original_archive_sha256="b"*64,
            original_archive_primary_oci_leaf_sha256="c"*64,
            original_image_store_id_sha256="d"*64,
            original_rootfs_diffids=self.diffids,
            registry_top_manifest_sha256=sha(self.index),
            registry_runnable_manifest_sha256=sha(self.leaf),
            registry_config_sha256=sha(self.config),
        )

    def responses(self):
        base="/v2/"+_NAMESPACE
        self.server.responses={
            base+"/manifests/sha256:"+sha(self.index):
                (200,self.index,_OCI_INDEX,{"Docker-Content-Digest":"sha256:"+sha(self.index)}),
            base+"/manifests/sha256:"+sha(self.leaf):
                (200,self.leaf,_OCI_LEAF,{"Docker-Content-Digest":"sha256:"+sha(self.leaf)}),
            base+"/blobs/sha256:"+sha(self.config):
                (200,self.config,"application/octet-stream",{"Docker-Content-Digest":"sha256:"+sha(self.config)}),
        }
        for item,body in zip(self.layers,self.compressed):
            self.server.responses[base+"/blobs/"+item["digest"]]=(
                200,body,"application/octet-stream",{
                    "Docker-Content-Digest":item["digest"],
                },
            )

    def run_verify(self,**change):
        args=dict(
            v1_manifest_bytes=self.v1,
            v1_detached_signature=self.signer.sign(self.v1),
            v2_link_manifest_bytes=self.v2,
            v2_detached_signature=self.signer.sign(self.v2),
            owner_policy=self.owner,
            independently_pinned_source_commit="a"*40,
            independently_pinned_archive_sha256="b"*64,
            independently_pinned_local_oci_leaf_sha256="c"*64,
            independently_pinned_original_store_id_sha256="d"*64,
            independently_pinned_rootfs_diffids=self.diffids,
            independently_pinned_original_runtime_config=self.runtime,
            ci_loopback_ca_file=self.cert,
            explicit_ci_loopback_only=True,
            explicit_preproduction_readonly_only=True,
        )
        args.update(change)
        with patch.dict(os.environ,_CI_ENV):
            return verify_v10_owner_signed_https_complete_image_layers(**args)

    def rejected(self,**changes):
        with self.assertRaises(V10OwnerHTTPSFullLayersDenied):
            self.run_verify(**changes)

    def test_REAL_TLS_all_original_signed_raw_layers_compressed_and_uncompressed(self):
        report=self.run_verify()
        self.assertTrue(report["signed_source_runtime_and_registry_metadata_reverified_over_TLS"])
        self.assertTrue(report["all_OCI_layers_full_compressed_digest_verified_over_TLS"])
        self.assertTrue(report["all_OCI_layers_full_uncompressed_original_diffIDs_verified"])
        self.assertEqual(report["layer_count"],2)
        self.assertEqual(report["compressed_layer_bytes_verified"],sum(map(len,self.compressed)))
        self.assertEqual(report["uncompressed_layer_bytes_verified"],sum(map(len,self.raw_layers)))
        self.assertTrue(report["ci_ephemeral_localhost_registry_only"])
        self.assertFalse(report["external_publisher_or_GHCR_upload_provenance_verified"])
        self.assertFalse(report["production_ready"])
        self.assertFalse(report["live_cutover_authorized"])
        self.assertEqual(len(self.server.requests),6) # root, child, config; child again; 2 layers

    def test_REAL_TLS_second_layer_content_swapped_after_manifest_SHA_refused(self):
        path="/v2/"+_NAMESPACE+"/blobs/"+self.layers[1]["digest"]
        self.server.responses[path]=(
            200,self.compressed[0],"application/octet-stream",{
                "Docker-Content-Digest":self.layers[1]["digest"],
            },
        )
        self.rejected()

    def test_REAL_TLS_second_layer_diffID_from_independent_source_denied(self):
        self.rejected(independently_pinned_rootfs_diffids=[
            self.diffids[0],"sha256:"+"f"*64,
        ])
        self.assertEqual(self.server.requests,[])

    def test_REAL_TLS_owner_signature_refused_before_any_TLS(self):
        self.rejected(v2_detached_signature=b"X"*64)
        self.assertEqual(self.server.requests,[])

    def test_REAL_TLS_partial_content_206_denied(self):
        path="/v2/"+_NAMESPACE+"/blobs/"+self.layers[0]["digest"]
        status,body,media,headers=self.server.responses[path]
        self.server.responses[path]=(206,body,media,headers)
        self.rejected()

    def test_REAL_TLS_malformed_gzip_bytes_refused(self):
        path="/v2/"+_NAMESPACE+"/blobs/"+self.layers[0]["digest"]
        status,body,media,headers=self.server.responses[path]
        self.server.responses[path]=(200,b"malformed",media,headers)
        self.rejected()

    def test_REAL_TLS_second_layer_missing_denied(self):
        self.server.responses.pop("/v2/"+_NAMESPACE+"/blobs/"+self.layers[1]["digest"])
        self.rejected()

    def test_REAL_TLS_after_owner_signatures_wrong_CA_refused(self):
        import pathlib
        with tempfile.TemporaryDirectory(prefix="v10-wrong-ca-",dir="/tmp") as name:
            cert,_=_issue_server_cert(pathlib.Path(name),"-bad")
            self.rejected(ci_loopback_ca_file=cert)

    def test_REAL_TLS_unexpected_extra_registry_blob_denied(self):
        path="/v2/"+_NAMESPACE+"/blobs/"+self.layers[0]["digest"]
        status,body,media,headers=self.server.responses[path]
        self.server.responses[path]=(200,body+b"trailing",media,headers)
        self.rejected()

    def test_REAL_TLS_CI_flag_absent_denied_before_any_network(self):
        self.rejected(explicit_ci_loopback_only=False)
        self.assertEqual(self.server.requests,[])


if __name__=="__main__":
    unittest.main()
