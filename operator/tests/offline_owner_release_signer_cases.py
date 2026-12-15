"""Real private Ed25519 key files and physical OCI TAR; isolated Linux only."""
import gzip
import hashlib
import json
import os
import sys
from pathlib import Path
import tarfile
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_v10_ci_offline_image_archive_gate import RealOfflineImageArchiveAdmissibilityTests
from test_v10_signed_registry_raw_readback import raw,sha,OCI_LEAF,OCI_INDEX,OCI_CONFIG,OCI_LAYER
from v10_owner_offline_release_signer import sign_from_owner_intent,_SCHEMA
from v10_local_dual_signed_distribution_publisher import _FILES


class OfflineOwnerReleaseSignerTests(unittest.TestCase):
    def setUp(self):
        a=RealOfflineImageArchiveAdmissibilityTests()
        self.addCleanup(a.doCleanups)
        a.setUp()
        self.a=a
        a.labels["org.opencontainers.image.version"]="10.0.0-beta.1"
        self.folder=Path(a.private.name)
        self.signer=Ed25519PrivateKey.generate()
        s=self.signer.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
        p=self.signer.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        keydir=self.folder/"key-custody"
        keydir.mkdir(mode=0o700)
        self.seed=keydir/"seed.raw"
        self.seed.write_bytes(s)
        self.seed.chmod(0o600)
        self.key=self.write("public.raw",p)
        self.out=self.folder/"signed-output"
        self.intent={"schema":_SCHEMA,"archive":str(a.archive),
            "release_public_key_file":str(self.key),"release_public_key_sha256":sha(p),
            "owner":{"image_repository":"ghcr.io/the-code-learner/postmaster-v10","channel":"beta",
                     "previous_version":None,"sequence_floor":0},
            "version":"v10.0.0-beta.1","sequence":1,"output":str(self.out)}
        self.material()

    def write(self,name,data):
        p=self.folder/name
        p.write_bytes(data)
        p.chmod(0o600)
        return p

    def material(self):
        a=self.a
        digest=a._create_oci()
        a.archive.chmod(0o600)
        with tarfile.open(a.archive,"r:") as t:
            leaf=json.load(t.extractfile("index.json"))["manifests"][0]["digest"][7:]
            manifest=json.load(t.extractfile("blobs/sha256/"+leaf))
            config=t.extractfile("blobs/sha256/"+manifest["config"]["digest"][7:]).read()
            layer=t.extractfile("blobs/sha256/"+manifest["layers"][0]["digest"][7:]).read()
        compressed=gzip.compress(layer,mtime=0)
        child=raw({"schemaVersion":2,"mediaType":OCI_LEAF,
            "config":{"mediaType":OCI_CONFIG,"digest":"sha256:"+sha(config),"size":len(config)},
            "layers":[{"mediaType":OCI_LAYER,"digest":"sha256:"+sha(compressed),"size":len(compressed)}]})
        root=raw({"schemaVersion":2,"mediaType":OCI_INDEX,"manifests":[{"mediaType":OCI_LEAF,
            "digest":"sha256:"+sha(child),"size":len(child),"platform":{"os":"linux","architecture":"amd64"}}]})
        self.intent["review_pins"]={"expected_archive_sha256":digest,"expected_source_sha":"a"*40,
            "expected_leaf_sha256":leaf,"expected_store_id_sha256":"d"*64,"run_id":"100","run_attempt":"1"}
        self.intent["registry"]={}
        for n,b in zip(("root","runnable","config"),(root,child,config)):
            self.intent["registry"][n+"_file"]=str(self.write(n+".json",b))
            self.intent["registry"][n+"_sha256"]=sha(b)
        self.save()

    def save(self):
        data=raw(self.intent)
        self.path=self.write("intent.json",data)
        self.digest=sha(data)

    def call(self,**changes):
        return sign_from_owner_intent(**{**dict(intent_file=self.path,expected_intent_sha256=self.digest,
            signer_seed_file=self.seed,explicit_offline_owner_signing=True),**changes})

    def test_REAL_physical_archive_and_registry_root_signed_separately_and_no_replay(self):
        # Production errors are intentionally redacted. In this disposable
        # fixture report only code locations/types, never exception values.
        failures=[]
        def trace(frame,event,arg):
            name=Path(frame.f_code.co_filename).name
            if event=="exception" and name.startswith(("v10_","core_v10_")):
                failures.append((name,frame.f_lineno,arg[0].__name__))
            return trace
        old_trace=sys.gettrace()
        try:
            sys.settrace(trace)
            r=self.call()
        except PermissionError:
            self.fail("Synthetic signer refusal frames: "+repr(failures[-20:]))
        finally:
            sys.settrace(old_trace)
        self.assertTrue(r["three_detached_signatures_verified"])
        self.assertFalse(r["registry_transport_or_layers_verified"])
        self.assertFalse(r["release_feed_published"])
        self.assertFalse(r["live_cutover_authorized"])
        self.assertEqual(set(p.name for p in (self.out/"publication").iterdir()),set(_FILES))
        b=self.out/"publication"
        self.signer.public_key().verify((b/_FILES[1]).read_bytes(),(b/_FILES[0]).read_bytes())
        self.signer.public_key().verify((b/_FILES[3]).read_bytes(),(b/_FILES[2]).read_bytes())
        o=self.out/"offline"
        self.signer.public_key().verify((o/"offline-signature.ed25519").read_bytes(),(o/"offline-manifest.json").read_bytes())
        self.assertNotEqual(json.loads((o/"offline-manifest.json").read_bytes())["image_ref"],
                            json.loads((b/_FILES[0]).read_bytes())["image_ref"])
        before={p:p.read_bytes() for p in self.out.rglob("*") if p.is_file()}
        with self.assertRaises(PermissionError):
            self.call()
        self.assertEqual(before,{p:p.read_bytes() for p in self.out.rglob("*") if p.is_file()})

    def test_wrong_intent_or_key_pin_or_legacy_repo_leaves_no_output(self):
        with self.assertRaises(PermissionError):
            self.call(expected_intent_sha256="0"*64)
        self.intent["release_public_key_sha256"]="0"*64
        self.save()
        with self.assertRaises(PermissionError):
            self.call()
        self.intent["release_public_key_sha256"]=sha(self.key.read_bytes())
        self.intent["owner"]["image_repository"]="ghcr.io/the-code-learner/mail-task-mcp-server"
        self.save()
        with self.assertRaises(PermissionError):
            self.call()
        self.assertFalse(self.out.exists())

    def test_validly_pinned_wrong_registry_config_or_archive_refused(self):
        p=Path(self.intent["registry"]["config_file"])
        config=json.loads(p.read_bytes())
        config["config"]["User"]="0:0"
        p.write_bytes(raw(config))
        self.intent["registry"]["config_sha256"]=sha(p.read_bytes())
        self.save()
        with self.assertRaises(PermissionError):
            self.call()
        self.material()
        with self.a.archive.open("ab") as f:
            f.write(b"changed")
        with self.assertRaises(PermissionError):
            self.call()
        self.assertFalse(self.out.exists())

    def test_beta_label_mismatch_and_wrong_signer_refused(self):
        self.a.labels["org.opencontainers.image.version"]="10.0.0-beta.2"
        self.material()
        with self.assertRaises(PermissionError):
            self.call()
        self.a.labels["org.opencontainers.image.version"]="10.0.0-beta.1"
        self.material()
        self.seed.write_bytes(b"x"*32)
        with self.assertRaises(PermissionError):
            self.call()
        self.assertFalse(self.out.exists())
