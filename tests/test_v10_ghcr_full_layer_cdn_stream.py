"""GHCR full OCI compressed/uncompressed streaming after ONE fixed-CDN 307.

Pure HTTPS transport double, no external GHCR/CDN traffic or publisher auth.
Real signed X509/TLS/complete-image tests are separate, mandatory alongside.
"""
from __future__ import annotations

import gzip
import hashlib
import ssl
import unittest
from unittest.mock import patch

from postmaster.core_v10_owner_signed_https_full_layer_readback import (
    V10OwnerHTTPSFullLayersDenied,
    _get_full_layer,
)

_MEDIA="application/vnd.oci.image.layer.v1.tar+gzip"
_CDN="pkg-containers.githubusercontent.com"
_NS="the-code-learner/postmaster-v10"


def _sha(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


class MockStreamingResponse:
    def __init__(self,status,body=b"",media=None,headers=None):
        self.status=status
        self.raw=body
        self.offset=0
        self.headers={
            "Content-Type":media,
            "Content-Length":str(len(body)),
            **(headers or {}),
        }

    def getheader(self,k,default=None):
        value=self.headers.get(k)
        return default if value is None else value

    def read(self,requested):
        # Behave like real buffered HTTPResponse across multiple reads.
        length=min(requested,63)
        part=self.raw[self.offset:self.offset+length]
        self.offset+=len(part)
        return part


class GHCRExactCDNFullOCIStreamingContractTests(unittest.TestCase):
    def setUp(self):
        self.raw=b"postmaster CI source-built python + rust OCI original tar\n"*100
        self.compressed=gzip.compress(self.raw,mtime=0)
        self.digest=_sha(self.compressed)
        self.diffid=_sha(self.raw)
        self.url="https://"+_CDN+"/ghcr1/blobs/"+self.digest+"?se=2026-12-14&sp=read"
        self.origin=MockStreamingResponse(307,headers={"Location":self.url})
        self.cdn=MockStreamingResponse(200,self.compressed,"application/octet-stream")
        self.events=[]

    def patched_connection(self):
        case=self
        class HTTPSConnection:
            def __init__(self,host,port,context,timeout):
                case.events.append(("connect",host,port,context.check_hostname))
                self.host=host
            def request(self,method,path,headers):
                case.events.append(("request",self.host,method,path,dict(headers)))
            def getresponse(self):
                return case.origin if self.host=="ghcr.io" else case.cdn
            def close(self):
                case.events.append(("close",self.host))
        return HTTPSConnection

    def run_layer(self,**change):
        args=dict(
            host="ghcr.io",port=443,namespace=_NS,
            context=ssl.create_default_context(),
            bearer="abcdefghijklmnopqrstuvwxyzabcdef",
            layer_sha256=self.digest,
            signed_length=len(self.compressed),
            media_type=_MEDIA,
            original_diffid=self.diffid,
        )
        args.update(change)
        with patch(
            "postmaster.core_v10_owner_signed_https_full_layer_readback.http.client.HTTPSConnection",
            self.patched_connection(),
        ):
            return _get_full_layer(**args)

    def rejected(self,**change):
        with self.assertRaises(V10OwnerHTTPSFullLayersDenied):
            self.run_layer(**change)

    def test_exact_CDN_redirect_full_compressed_and_source_uncompressed_digests(self):
        result=self.run_layer()
        self.assertTrue(result["compressed_descriptor_SHA256_verified"])
        self.assertTrue(result["uncompressed_rootfs_diffID_SHA256_verified"])
        self.assertEqual(result["uncompressed_bytes"],len(self.raw))
        self.assertEqual(
            [x[1] for x in self.events if x[0]=="connect"],
            ["ghcr.io",_CDN],
        )
        requests=[x for x in self.events if x[0]=="request"]
        self.assertEqual(len(requests),2)
        self.assertIn("Authorization",requests[0][-1])
        self.assertNotIn("Authorization",requests[1][-1])
        self.assertEqual(requests[0][2],"GET")
        self.assertEqual(requests[1][2],"GET")

    def test_modified_CDN_blob_cannot_match_original_compressed_digest(self):
        self.cdn=MockStreamingResponse(200,self.compressed+b"corruption","application/octet-stream")
        self.rejected()

    def test_wrong_uncompressed_original_diffID_is_denied(self):
        self.rejected(original_diffid="sha256:"+"0"*64)

    def test_wrong_CDN_length_is_denied_before_unbounded_read(self):
        self.cdn=MockStreamingResponse(
            200,self.compressed,"application/octet-stream",
            {"Content-Length":str(len(self.compressed)+1)},
        )
        self.rejected()

    def test_CDN_second_redirect_is_denied(self):
        self.cdn=MockStreamingResponse(307,headers={"Location":self.url})
        self.rejected()
        self.assertEqual(len([x for x in self.events if x[0]=="request"]),2)

    def test_nonallowlisted_redirect_denied_without_contacting_foreign_host(self):
        self.origin=MockStreamingResponse(
            307,headers={"Location":"https://evil.example/ghcr1/blobs/"+self.digest+"?x=1"},
        )
        self.rejected()
        self.assertEqual(
            [x[1] for x in self.events if x[0]=="connect"],
            ["ghcr.io"],
        )

    def test_302_not_Oci_blob_redirect_is_denied(self):
        self.origin=MockStreamingResponse(302,headers={"Location":self.url})
        self.rejected()
        self.assertEqual(len([x for x in self.events if x[0]=="connect"]),1)

    def test_CDN_206_partial_response_is_denied(self):
        self.cdn=MockStreamingResponse(
            206,self.compressed,"application/octet-stream",
            {"Content-Range":"bytes 0-63/100"},
        )
        self.rejected()


if __name__=="__main__":
    unittest.main()
