"""Actual signed input files, private-address witness and real TLS registry."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from private_network_release_publication_cases import PrivateNetworkReleasePublicationTests
from v10_verified_release_publication_cli import publish_from_owner_intent,_SCHEMA,_DENIAL
from v10_local_dual_signed_distribution_publisher import _FILES


class OwnerFilePublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        PrivateNetworkReleasePublicationTests.setUpClass()
        cls.addClassCleanup(PrivateNetworkReleasePublicationTests.doClassCleanups)

    def setUp(self):
        f=self.f=PrivateNetworkReleasePublicationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        h=f.network.base.fixture
        folder=h.root/"signed-input"
        folder.mkdir(mode=0o700)
        self.bundle=folder
        im=f.image
        for n,b in zip(_FILES,(im.v1,im.signer.sign(im.v1),im.v2,im.signer.sign(im.v2))):
            path=folder/n
            path.write_bytes(b)
            path.chmod(0o600)
        key=h._write_private("release-trust.raw",im.owner.public_ed25519_key)
        witness={k:str(v) if isinstance(v,Path) else v for k,v in f.bootstrap.items()
                 if k not in ("owner_policy","explicit_private_network_preproduction")}
        self.intent={"schema":_SCHEMA,"feed_root":str(f.root),"bundle_directory":str(folder),
            "release_public_key_file":str(key),"release_public_key_sha256":hashlib.sha256(key.read_bytes()).hexdigest(),
            "owner":{k:getattr(im.owner,k) for k in ("image_repository","channel","previous_version","sequence_floor")},
            "pins":f.pins,"runtime_config":im.runtime,"witness":witness}
        self.path=h.root/"publication-intent.json"
        self.write()

    def write(self):
        raw=json.dumps(self.intent,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        self.digest=hashlib.sha256(raw).hexdigest()

    def publish(self,**changes):
        args=dict(intent_file=self.path,expected_intent_sha256=self.digest,
            explicit_preproduction_publication=True,ci_loopback_ca_file=self.f.image.cert)
        return publish_from_owner_intent(**{**args,**changes})

    def assert_no_publication(self):
        self.assertFalse((self.f.root/"beta").exists())
        self.assertEqual(self.f.client().read()[:2],(0,None))
        self.assertEqual(self.f.image.server.requests,[])

    def test_REAL_files_verified_publication_to_scoped_witness(self):
        r=self.publish()
        self.assertEqual(r["release_sequence"],2)
        self.assertEqual(r["trusted_release_witness_generation"],1)
        self.assertTrue(r["complete_registry_material_verified_before_publication"])
        self.assertFalse(r["registry_image_uploaded"])
        self.assertFalse(r["live_cutover_authorized"])
        self.assertEqual(self.f.client().read()[:2],(1,r["trusted_release_pointer_sha256"]))
        self.assertEqual(len(self.f.image.server.requests),6)

    def test_wrong_intent_pin_or_signature_never_reaches_registry(self):
        with self.assertRaises(PermissionError):
            self.publish(expected_intent_sha256="0"*64)
        self.assert_no_publication()
        (self.bundle/_FILES[-1]).write_bytes(b"x"*64)
        with self.assertRaises(PermissionError):
            self.publish()
        self.assert_no_publication()

    def test_REAL_executable_has_no_loopback_override_or_legacy_feed(self):
        entry=Path(__file__).resolve().parents[1]/"v10_verified_release_publication_cli.py"
        args=[sys.executable,str(entry),"--intent-file",str(self.path),
              "--expected-intent-sha256",self.digest,"--explicit-preproduction-publication"]
        for change in (None,"github.com/the-code-learner/mail-task-mcp-server",
                       "ghcr.io/the-code-learner/mail-task-mcp-server"):
            if change is not None:
                self.intent["owner"]["image_repository"]=change
                self.write()
                args[args.index("--expected-intent-sha256")+1]=self.digest
            r=subprocess.run(args,cwd=self.path.parent,env=os.environ.copy(),
                             capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,71)
            self.assertEqual(r.stdout,"")
            self.assertEqual(r.stderr.strip(),_DENIAL)
            self.assert_no_publication()
