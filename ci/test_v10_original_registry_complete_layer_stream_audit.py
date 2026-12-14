"""Real bounded gzip/tar OCI stream layer SHA + original diff ID tests.

Runs nonroot in disposable GitHub Linux Actions; no Docker socket or
external network, no production data, no real publisher/guest/plugin.
"""
from __future__ import annotations

import gzip
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import io
import json
import os
import threading
import unittest
from unittest.mock import patch

from v10_original_registry_complete_layer_stream_audit import (
    V10OriginalLayerMaterialDenied,
    verify_oci_layer_stream,
    verify_original_source_built_registry_all_layers,
    _registry_local_blob,
    _GZIP,
    _TAR,
)

_G = "application/vnd.oci.image.layer.v1.tar+gzip"
_T = "application/vnd.oci.image.layer.v1.tar"


def _id(data: bytes) -> str:
    return "sha256:"+hashlib.sha256(data).hexdigest()


class _SmallChunks(io.BytesIO):
    def read(self, n: int = -1) -> bytes:
        return super().read(min(n,17))


class OriginalV10StreamingOCILayerUnitTests(unittest.TestCase):
    def setUp(self):
        self.raw=(b"tar entry bytes / no actual filesystem extraction\n" * 150)
        self.compressed=gzip.compress(self.raw,mtime=0)
        self.kwargs=dict(
            compressed_sha256=_id(self.compressed),
            compressed_length=len(self.compressed),
            uncompressed_diffid=_id(self.raw),
            media_type=_G,
        )

    def stream(self,data=None,**change):
        return verify_oci_layer_stream(
            source=io.BytesIO(self.compressed if data is None else data),
            **{**self.kwargs, **change},
        )

    def denied(self,data=None,**change):
        with self.assertRaises(V10OriginalLayerMaterialDenied):
            self.stream(data,**change)

    def test_real_gzip_layer_compressed_and_uncompressed_SHA_match(self):
        got=self.stream()
        self.assertTrue(got["compressed_descriptor_SHA256_verified"])
        self.assertTrue(got["uncompressed_rootfs_diffID_SHA256_verified"])
        self.assertEqual(got["compressed_bytes"],len(self.compressed))
        self.assertEqual(got["uncompressed_bytes"],len(self.raw))

    def test_real_uncompressed_OCI_tar_diffID_equals_compressed_sha(self):
        got=self.stream(
            self.raw,compressed_sha256=_id(self.raw),
            compressed_length=len(self.raw),media_type=_T,
        )
        self.assertEqual(got["uncompressed_bytes"],len(self.raw))

    def test_real_small_chunk_stream_not_assume_full_HTTP_read(self):
        got=verify_oci_layer_stream(
            source=_SmallChunks(self.compressed),**self.kwargs,
        )
        self.assertEqual(got["compressed_bytes"],len(self.compressed))

    def test_compressed_descriptor_digest_tamper_denied(self):
        self.denied(compressed_sha256="sha256:"+"e"*64)

    def test_independent_original_uncompressed_diffid_tamper_denied(self):
        self.denied(uncompressed_diffid="sha256:"+"f"*64)

    def test_layer_descriptor_size_short_denied(self):
        self.denied(compressed_length=len(self.compressed)-1)

    def test_layer_descriptor_size_long_denied(self):
        self.denied(compressed_length=len(self.compressed)+1)

    def test_trailing_gzip_garbage_denied_even_with_correct_compressed_digest(self):
        appended=self.compressed+b"FAKE"
        self.denied(appended,
                    compressed_sha256=_id(appended),
                    compressed_length=len(appended))

    def test_concatenated_gzip_members_denied(self):
        appended=self.compressed+gzip.compress(b"FORGED SECOND",mtime=0)
        self.denied(appended,
                    compressed_sha256=_id(appended),
                    compressed_length=len(appended))

    def test_truncated_gzip_footer_denied(self):
        truncated=self.compressed[:-5]
        self.denied(truncated,
                    compressed_sha256=_id(truncated),
                    compressed_length=len(truncated))

    def test_compression_bomb_fails_bounded_output(self):
        large=b"x"*(256*1024)
        blob=gzip.compress(large,mtime=0)
        self.denied(
            blob,compressed_sha256=_id(blob),compressed_length=len(blob),
            uncompressed_diffid=_id(large),max_uncompressed_bytes=8192,
        )

    def test_zstd_without_pinned_decoder_denied_not_silently_trusted(self):
        self.denied(media_type="application/vnd.oci.image.layer.v1.tar+zstd")

    def test_plain_tar_must_not_accept_gzip_as_uncompressed(self):
        self.denied(media_type=_T)

    def test_zero_and_bool_descriptor_size_denied(self):
        for size in (0,-1,True):
            with self.subTest(size=size):
                self.denied(compressed_length=size)

    def test_gzip_invalid_header_is_denied(self):
        fake=b"NotGZIP"
        self.denied(fake,compressed_sha256=_id(fake),
                    compressed_length=len(fake))


class _LayerHandler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"

    def do_GET(self):
        server=self.server
        server.requests.append(self.path)
        data=server.payloads.get(self.path)
        if data is None:
            self.send_response(404)
            self.send_header("Content-Length","0")
            self.end_headers()
            return
        body,media,digest=data
        self.send_response(server.status)
        self.send_header("Content-Type",media)
        self.send_header("Content-Length",str(len(body)+server.length_delta))
        self.send_header("Docker-Content-Digest",digest if not server.bad_digest else "sha256:"+"0"*64)
        if server.inject_encoding:
            self.send_header("Content-Encoding","gzip")
        self.send_header("Connection","close")
        self.end_headers()
        if server.status==200:
            try: self.wfile.write(body)
            except BrokenPipeError: pass

    def log_message(self,*args): pass


class OriginalV10RealHTTPRegistryLayerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),_LayerHandler)
        cls.server.daemon_threads=True
        cls.worker=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.worker.start()
        cls.port=cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.worker.join(timeout=5)

    def setUp(self):
        self.raw_a=b"AAA"+(b"original/source/core/wheel" * 100)
        self.raw_b=b"BBB"+(b"original/source/rust/runner" * 100)
        self.gzip_a=gzip.compress(self.raw_a,mtime=0)
        self.gzip_b=gzip.compress(self.raw_b,mtime=0)
        self.desc=[
            {"mediaType":_G,"digest":_id(self.gzip_a),"size":len(self.gzip_a)},
            {"mediaType":_G,"digest":_id(self.gzip_b),"size":len(self.gzip_b)},
        ]
        self.manifest=json.dumps({
            "schemaVersion":2,
            "mediaType":"application/vnd.oci.image.manifest.v1+json",
            "layers":self.desc,
        },sort_keys=True,separators=(",",":")).encode()
        self.diffs=[_id(self.raw_a),_id(self.raw_b)]
        server=self.server
        server.payloads={
            "/v2/postmaster-v10-local-ci-only/blobs/"+_id(blob):
            (blob,"application/octet-stream",_id(blob))
            for blob in (self.gzip_a,self.gzip_b)
        }
        server.status=200
        server.requests=[]
        server.length_delta=0
        server.bad_digest=False
        server.inject_encoding=False

    def accept(self,**change):
        kwargs=dict(
            registry_runnable_manifest_bytes=self.manifest,
            independently_pinned_original_rootfs_diffids=self.diffs,
            previous_dual_signed_registry_readback={
                "supplied_registry_bytes_match_both_owner_signatures":True,
                "remote_config_full_runtime_and_original_rootfs_pins_match":True,
                "production_ready":False,
                "live_cutover_authorized":False,
            },
            registry_port=self.port,
            explicit_ephemeral_ci_only=True,
        )
        kwargs.update(change)
        env={
            "GITHUB_ACTIONS":"true","RUNNER_OS":"Linux",
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
        }
        with patch.dict(os.environ,env):
            return verify_original_source_built_registry_all_layers(**kwargs)

    def denied(self,**change):
        with self.assertRaises(V10OriginalLayerMaterialDenied):
            self.accept(**change)

    def test_actual_real_loopback_HTTP_every_layer_GZIP_SHA_diffid(self):
        got=self.accept()
        self.assertTrue(got["actual_original_registry_full_compressed_layers_SHA256_verified"])
        self.assertTrue(got["actual_original_registry_every_layer_decompressed_diffID_matched"])
        self.assertEqual(got["original_source_built_full_layer_count"],2)
        self.assertEqual(got["decompressed_layer_bytes_verified"],len(self.raw_a)+len(self.raw_b))
        self.assertEqual(len(self.server.requests),2)
        self.assertFalse(got["production_ready"])
        self.assertFalse(got["live_cutover_authorized"])

    def test_real_HTTP_server_substituted_diffID_denied(self):
        self.denied(independently_pinned_original_rootfs_diffids=[
            self.diffs[0],"sha256:"+"a"*64,
        ])

    def test_real_HTTP_server_substituted_blob_content_denied(self):
        path="/v2/postmaster-v10-local-ci-only/blobs/"+self.desc[0]["digest"]
        self.server.payloads[path]=(self.gzip_b,"application/octet-stream",self.desc[0]["digest"])
        self.denied()

    def test_real_HTTP_unauthorized_bearer_401_denied_without_retry(self):
        self.server.status=401
        self.denied()
        self.assertEqual(len(self.server.requests),1)

    def test_real_HTTP_wrong_digest_header_denied(self):
        self.server.bad_digest=True
        self.denied()

    def test_real_HTTP_wrong_content_length_denied(self):
        self.server.length_delta=1
        self.denied()

    def test_real_HTTP_gzip_content_encoding_denied(self):
        self.server.inject_encoding=True
        self.denied()

    def test_real_HTTP_one_missing_layer_denied(self):
        self.server.payloads.pop(
            "/v2/postmaster-v10-local-ci-only/blobs/"+self.desc[1]["digest"]
        )
        self.denied()

    def test_before_signed_dual_metadata_gate_no_network(self):
        self.denied(previous_dual_signed_registry_readback={
            "supplied_registry_bytes_match_both_owner_signatures":False,
            "remote_config_full_runtime_and_original_rootfs_pins_match":True,
            "production_ready":False,"live_cutover_authorized":False,
        })
        self.assertEqual(self.server.requests,[])

    def test_untrusted_or_duplicate_layer_descriptor_denied_no_network(self):
        dup=json.dumps({
            "schemaVersion":2,
            "mediaType":"application/vnd.oci.image.manifest.v1+json",
            "layers":[self.desc[0],self.desc[0]],
        }).encode()
        self.denied(registry_runnable_manifest_bytes=dup)
        self.assertEqual(self.server.requests,[])


if __name__=="__main__":
    unittest.main()
