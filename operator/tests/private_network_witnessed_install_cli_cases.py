"""Real private-address witness, signed physical OCI TAR, and real TLS registry."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from private_network_release_publication_cases import PrivateNetworkReleasePublicationTests
from test_v10_witnessed_offline_install_preflight import WitnessedOfflineInstallPreflightTests
from v10_owner_witnessed_install_preflight_cli import verify_from_owner_intent,_SCHEMA,_DENIAL


class OwnerWitnessedInstallPreflightTests(unittest.TestCase):
    offline_manifest=WitnessedOfflineInstallPreflightTests.offline_manifest

    @classmethod
    def setUpClass(cls):
        PrivateNetworkReleasePublicationTests.setUpClass()
        cls.addClassCleanup(PrivateNetworkReleasePublicationTests.doClassCleanups)

    def setUp(self):
        f=self.f=PrivateNetworkReleasePublicationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        WitnessedOfflineInstallPreflightTests._prepare_archive_and_release(self,f,candidate_version='10.0.0-beta.2')
        self.offline_policy=f.image.owner
        offline=self.offline_manifest()
        h=f.network.base.fixture
        manifest=h._write_private("offline-manifest.json",offline)
        signature=h._write_private("offline-signature.raw",f.image.signer.sign(offline))
        key=h._write_private("offline-release-public.raw",f.image.owner.public_ed25519_key)
        witness={k:str(v) if isinstance(v,Path) else v for k,v in f.bootstrap.items()
                 if k not in ("owner_policy","explicit_private_network_preproduction")}
        self.intent={"schema":_SCHEMA,"feed_root":str(f.root),"archive":str(self.archive),
            "offline_manifest_file":str(manifest),"offline_signature_file":str(signature),
            "release_public_key_file":str(key),"release_public_key_sha256":hashlib.sha256(key.read_bytes()).hexdigest(),
            "owner":{k:getattr(f.image.owner,k) for k in ("image_repository","channel","previous_version","sequence_floor")},
            "pins":{"independently_pinned_source_commit":"a"*40,
                    "independently_pinned_archive_sha256":self.archive_sha,
                    "independently_pinned_original_store_id_sha256":self.store,
                    "expected_release_version":"v10.0.0-beta.2","expected_release_sequence":2},
            "witness":witness}
        self.path=h.root/"install-preflight.json"
        self.write()
        self.before=self.f.client().read()[:2]

    def write(self):
        raw=json.dumps(self.intent,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        self.digest=hashlib.sha256(raw).hexdigest()

    def verify(self,**changes):
        args=dict(intent_file=self.path,expected_intent_sha256=self.digest,
            explicit_preproduction_readonly_only=True,ci_loopback_ca_file=self.f.image.cert)
        return verify_from_owner_intent(**{**args,**changes})

    def test_REAL_files_private_witness_and_registry_match_physical_archive(self):
        result=self.verify()
        self.assertEqual(result["kind"],"postmaster.v10.preproduction.owner-witnessed-install-preflight.v1")
        self.assertEqual(result["local_signed_OCI_leaf_sha256"],self.leaf)
        self.assertNotEqual(result["remote_signed_registry_root_ref"].rsplit("@sha256:",1)[1],self.leaf)
        self.assertTrue(result["original_signed_offline_archive_and_current_witnessed_release_match"])
        self.assertTrue(result["candidate_version_config_label_verified"])
        self.assertFalse(result["installer_invoked"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(self.f.client().read()[:2],self.before)
        self.assertEqual(len(self.f.image.server.requests),5)
        self.assertEqual(hashlib.sha256(self.archive.read_bytes()).hexdigest(),self.archive_sha)

    def test_wrong_independent_intent_pin_or_version_or_archive_before_registry(self):
        with self.assertRaises(PermissionError):
            self.verify(expected_intent_sha256="0"*64)
        self.intent["pins"]["expected_release_sequence"]=3
        self.write()
        with self.assertRaises(PermissionError):
            self.verify()
        self.intent["pins"]["expected_release_sequence"]=2
        self.write()
        with self.archive.open("ab") as stream:
            stream.write(b"changed")
        with self.assertRaises(PermissionError):
            self.verify()
        self.assertEqual(self.f.image.server.requests,[])
        self.assertEqual(self.f.client().read()[:2],self.before)

    def test_public_executable_no_loopback_or_legacy_registry_override(self):
        entry=Path(__file__).resolve().parents[1]/"v10_owner_witnessed_install_preflight_cli.py"
        for repository in (self.intent["owner"]["image_repository"],
                           "ghcr.io/the-code-learner/mail-task-mcp-server"):
            self.intent["owner"]["image_repository"]=repository
            self.write()
            args=[sys.executable,str(entry),"--intent-file",str(self.path),
                "--expected-intent-sha256",self.digest,"--explicit-preproduction-readonly-only"]
            r=subprocess.run(args,cwd=self.path.parent,env=os.environ.copy(),
                             capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,71)
            self.assertEqual(r.stdout,"")
            self.assertEqual(r.stderr.strip(),_DENIAL)
        self.assertEqual(self.f.image.server.requests,[])
        self.assertEqual(self.f.client().read()[:2],self.before)
