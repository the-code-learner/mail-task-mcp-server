"""Real Registry v2 OCI INDEX + attestation validation negative cases."""
from __future__ import annotations

import hashlib
import json
import unittest

from v10_local_registry_exact_image_identity import (
    V10RealRegistryIdentityDenied,
)
from v10_local_registry_index_attestation import (
    select_original_v10_runnable_from_remote_index,
)

_SHA=lambda b:"sha256:"+hashlib.sha256(b).hexdigest()


def _json(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode("ascii")


class RealRegistryOriginalOCIIndexAttestationTests(unittest.TestCase):
    def setUp(self):
        self.config=b'{"original":"source-config-id"}'
        self.config_digest=_SHA(self.config)
        self.runnable={
            "schemaVersion":2,
            "mediaType":"application/vnd.oci.image.manifest.v1+json",
            "config":{
                "mediaType":"application/vnd.oci.image.config.v1+json",
                "digest":self.config_digest,
                "size":len(self.config),
            },
            "layers":[{
                "mediaType":"application/vnd.oci.image.layer.v1.tar+gzip",
                "digest":_SHA(b"image-layer"),"size":11,
            }],
        }
        self.attconfig=b"{}"
        self.in_toto=b'{"predicateType":"https://slsa.dev/provenance/v1"}'
        self.attestation={
            "schemaVersion":2,
            "mediaType":"application/vnd.oci.image.manifest.v1+json",
            "config":{
                "mediaType":"application/vnd.oci.empty.v1+json",
                "digest":_SHA(self.attconfig),
                "size":len(self.attconfig),
            },
            "layers":[{
                "mediaType":"application/vnd.in-toto+json",
                "digest":_SHA(self.in_toto),
                "size":len(self.in_toto),
            }],
        }
        self.blobs={
            _SHA(self.attconfig):self.attconfig,
            _SHA(self.in_toto):self.in_toto,
        }
        self.index={
            "schemaVersion":2,
            "mediaType":"application/vnd.oci.image.index.v1+json",
            "manifests":[],
        }
        self.override={}
        self.include_attestation=True

    def _values(self):
        child=_json(self.runnable)
        cd=_SHA(child)
        self.index["manifests"]=[{
            "mediaType":"application/vnd.oci.image.manifest.v1+json",
            "digest":cd,"size":len(child),
            "platform":{"os":"linux","architecture":"amd64"},
        }]
        self.downloads={cd:child}
        if self.include_attestation:
            att=_json(self.attestation)
            ad=_SHA(att)
            self.index["manifests"].append({
                "mediaType":"application/vnd.oci.image.manifest.v1+json",
                "digest":ad,"size":len(att),
                "platform":{"os":"unknown","architecture":"unknown"},
                "annotations":{
                    "vnd.docker.reference.type":"attestation-manifest",
                    "vnd.docker.reference.digest":cd,
                },
            })
            self.downloads[ad]=att
        root=_json(self.index)
        return root,_SHA(root)

    def verify(self,*,root=None,digest=None,configs=None,download=None):
        value,sha=self._values()
        if root is not None:value=root
        if digest is not None:sha=digest
        blobs=self.blobs if configs is None else configs
        children=self.downloads if download is None else download
        return select_original_v10_runnable_from_remote_index(
            root_bytes=value,root_digest=sha,
            expected_original_docker_image_id=self.config_digest,
            fetch_manifest=lambda name:children[name],
            fetch_blob=lambda name:blobs[name],
        )

    def test_index_two_children_exact_runnable_and_in_toto_accepted(self):
        result=self.verify()
        self.assertTrue(result.index_authenticated)
        self.assertTrue(result.original_in_toto_attestation_verified)
        self.assertEqual(result.runnable_digest,_SHA(result.runnable_manifest_bytes))
        self.assertNotEqual(result.root_digest,result.runnable_digest)

    def test_index_single_original_runnable_without_attestation_accepted(self):
        self.include_attestation=False
        result=self.verify()
        self.assertTrue(result.index_authenticated)
        self.assertFalse(result.original_in_toto_attestation_verified)

    def test_docker_v2_manifest_list_with_child_accepted(self):
        self.index["mediaType"]="application/vnd.docker.distribution.manifest.list.v2+json"
        self.include_attestation=False
        result=self.verify()
        self.assertTrue(result.index_authenticated)

    def test_tampered_top_index_digest_denied(self):
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(digest="sha256:"+"f"*64)

    def test_index_runnable_manifest_byte_substitution_denied(self):
        root,digest=self._values()
        child=self.downloads.copy()
        real=next(x for x in self.index["manifests"] if
                  x["platform"]["os"]=="linux")
        child[real["digest"]]+=b"\n"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(root=root,digest=digest,download=child)

    def test_index_without_linux_amd64_runtime_denied(self):
        self.include_attestation=False
        self._values()
        self.index["manifests"][0]["platform"]["architecture"]="arm64"
        raw=_json(self.index)
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(root=raw,digest=_SHA(raw))

    def test_attestation_additional_bounded_OCI_annotation_is_metadata_only(self):
        self._values()
        self.index["manifests"][1]["annotations"][
            "org.opencontainers.image.ref.name"
        ]="preproduction-registry-rehearsal"
        root=_json(self.index)
        selected=self.verify(root=root,digest=_SHA(root))
        self.assertTrue(selected.index_authenticated)
        self.assertTrue(selected.original_in_toto_attestation_verified)

    def test_attestation_unbounded_OCI_annotation_fails_closed(self):
        self._values()
        self.index["manifests"][1]["annotations"][
            "org.opencontainers.image.ref.name"
        ]="x"*513
        root=_json(self.index)
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(root=root,digest=_SHA(root))

    def test_in_toto_references_foreign_runnable_denied(self):
        self._values()
        self.index["manifests"][1]["annotations"][
            "vnd.docker.reference.digest"
        ]="sha256:"+"a"*64
        raw=_json(self.index)
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(root=raw,digest=_SHA(raw))

    def test_original_attestation_layer_blob_replacement_denied(self):
        altered=self.blobs.copy()
        altered[_SHA(self.in_toto)]=b"forged"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(configs=altered)

    def test_original_attestation_config_blob_replacement_denied(self):
        altered=self.blobs.copy()
        altered[_SHA(self.attconfig)]=b"forged"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(configs=altered)

    def test_duplicate_runnable_image_or_two_attestations_denied(self):
        self._values()
        self.index["manifests"].append(dict(self.index["manifests"][0]))
        root=_json(self.index)
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(root=root,digest=_SHA(root))

    def test_unknown_platform_or_unrelated_descriptor_denied(self):
        self._values()
        self.index["manifests"][1]["platform"]={"os":"linux","architecture":"arm64"}
        root=_json(self.index)
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(root=root,digest=_SHA(root))

    def test_index_descriptor_config_digest_must_match_local_original_image(self):
        self.runnable["config"]["digest"]="sha256:"+"f"*64
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_unrelated_unsigned_nested_index_denied(self):
        self.include_attestation=False
        self._values()
        self.index["manifests"][0]["mediaType"]="application/vnd.oci.image.index.v1+json"
        raw=_json(self.index)
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(root=raw,digest=_SHA(raw))


if __name__=="__main__":
    unittest.main()
