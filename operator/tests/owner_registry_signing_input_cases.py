"""Real HTTPS digest-only registry metadata acquisition from a physical OCI TAR."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from offline_owner_release_signer_cases import OfflineOwnerReleaseSignerTests
from test_v10_owner_signed_https_full_layer_readback import CompleteSourceSignedRealHTTPSLayersTests
from test_v10_signed_registry_raw_readback import raw,sha
from v10_owner_registry_signing_input import collect_from_owner_intent,_SCHEMA,_DENIAL


class OwnerRegistrySigningInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        CompleteSourceSignedRealHTTPSLayersTests.setUpClass()
        cls.addClassCleanup(CompleteSourceSignedRealHTTPSLayersTests.tearDownClass)

    def setUp(self):
        f=self.f=OfflineOwnerReleaseSignerTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        image=self.image=CompleteSourceSignedRealHTTPSLayersTests()
        image.setUp()
        self.addCleanup(image.doCleanups)
        registry=f.intent["registry"]
        image.index=Path(registry["root_file"]).read_bytes()
        image.leaf=Path(registry["runnable_file"]).read_bytes()
        image.config=Path(registry["config_file"]).read_bytes()
        image.responses()
        self.output=f.folder/"unsigned-registry-input"
        self.intent={"schema":_SCHEMA,"archive":f.intent["archive"],
            "release_public_key_file":f.intent["release_public_key_file"],
            "release_public_key_sha256":f.intent["release_public_key_sha256"],
            "owner":{**f.intent["owner"],"image_repository":image.repo},
            "version":f.intent["version"],"review_pins":f.intent["review_pins"],
            "expected_registry_root_sha256":sha(image.index),"output":str(self.output)}
        self.save()

    def save(self):
        data=raw(self.intent)
        self.path=self.f.write("registry-input-intent.json",data)
        self.digest=sha(data)

    def collect(self,**changes):
        return collect_from_owner_intent(**{**dict(intent_file=self.path,
            expected_intent_sha256=self.digest,explicit_preproduction_readonly_only=True,
            ci_loopback_ca_file=self.image.cert),**changes})

    def test_REAL_TLS_metadata_matches_original_archive_and_signer_input(self):
        result=self.collect()
        self.assertTrue(result["raw_metadata_https_digest_verified"])
        self.assertTrue(result["original_runtime_and_ordered_diffids_match"])
        self.assertFalse(result["registry_layers_verified"])
        self.assertFalse(result["owner_release_signature_verified"])
        self.assertFalse(result["live_cutover_authorized"])
        for n,b in zip(("root","runnable","config"),(self.image.index,self.image.leaf,self.image.config)):
            self.assertEqual((self.output/(n+".json")).read_bytes(),b)
        self.assertEqual(len(self.image.server.requests),3)
        with self.assertRaises(PermissionError):
            self.collect()
        self.assertEqual(len(self.image.server.requests),3)

    def test_wrong_intent_or_physical_archive_refused_before_network(self):
        with self.assertRaises(PermissionError):
            self.collect(expected_intent_sha256="0"*64)
        with self.f.a.archive.open("ab") as stream:
            stream.write(b"changed")
        with self.assertRaises(PermissionError):
            self.collect()
        self.assertFalse(self.output.exists())
        self.assertEqual(self.image.server.requests,[])

    def test_REAL_digest_correct_foreign_runtime_denied(self):
        im=self.image
        config=json.loads(im.config)
        config["config"]["User"]="0:0"
        im.config=raw(config)
        child=json.loads(im.leaf)
        child["config"]["digest"]="sha256:"+sha(im.config)
        child["config"]["size"]=len(im.config)
        im.leaf=raw(child)
        index=json.loads(im.index)
        index["manifests"][0]["digest"]="sha256:"+sha(im.leaf)
        index["manifests"][0]["size"]=len(im.leaf)
        im.index=raw(index)
        im.responses()
        self.intent["expected_registry_root_sha256"]=sha(im.index)
        self.save()
        with self.assertRaises(PermissionError):
            self.collect()
        self.assertFalse(self.output.exists())
        self.assertEqual(len(im.server.requests),3)

    def test_public_executable_no_loopback_or_legacy_registry_override(self):
        entry=Path(__file__).resolve().parents[1]/"v10_owner_registry_signing_input.py"
        for repository in (self.image.repo,"ghcr.io/the-code-learner/mail-task-mcp-server"):
            self.intent["owner"]["image_repository"]=repository
            self.save()
            args=[sys.executable,str(entry),"--intent-file",str(self.path),
                "--expected-intent-sha256",self.digest,"--explicit-preproduction-readonly-only"]
            r=subprocess.run(args,cwd=self.path.parent,env=os.environ.copy(),
                             capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,71)
            self.assertEqual(r.stdout,"")
            self.assertEqual(r.stderr.strip(),_DENIAL)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.image.server.requests,[])
