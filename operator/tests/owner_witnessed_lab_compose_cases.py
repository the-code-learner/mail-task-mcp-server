"""Real witnessed registry + physical OCI to isolated owner Compose."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from private_network_witnessed_install_cli_cases import OwnerWitnessedInstallPreflightTests
from v10_owner_witnessed_lab_compose import materialize_from_owner_intent,_SCHEMA,_DOMAIN,_canonical

def sha(b):
    return hashlib.sha256(b).hexdigest()

class OwnerWitnessedLabComposeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        OwnerWitnessedInstallPreflightTests.setUpClass()
        cls.addClassCleanup(OwnerWitnessedInstallPreflightTests.doClassCleanups)

    def setUp(self):
        f=self.f=OwnerWitnessedInstallPreflightTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        t=tempfile.TemporaryDirectory(prefix="postmaster-v10-owner-lab-",dir="/tmp")
        self.addCleanup(t.cleanup)
        self.state=Path(t.name)
        self.state.chmod(0o700)
        archive_dir=f.archive.parent/"separate-archive"
        archive_dir.mkdir(mode=0o700)
        archive=archive_dir/"image.oci.tar"
        shutil.copyfile(f.archive,archive)
        archive.chmod(0o600)
        f.intent["archive"]=str(archive)
        f.write()
        def folder(name):
            p=self.state/name;p.mkdir(mode=0o700);return p
        def file(folder_name,name,b):
            p=self.state/folder_name/name
            p.write_bytes(b);p.chmod(0o600);return "/tmp/"+str(p.relative_to(self.state))
        for name in ("intent","release","operator","profile","profile-keys","profile-state",
                     "ledger","native","ipc","approval","workspace","signed"):
            folder(name)
        self.operator=Ed25519PrivateKey.generate()
        pub=self.operator.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        paths={"trusted_release_root_file":file("release","pub",Path(f.intent["release_public_key_file"]).read_bytes()),
            "operator_public_key_file":file("operator","pub",pub),
            "runtime_profile_file":file("profile","profile.json",b"{}"),
            "ledger_root":"/tmp/ledger","runtime_profile_key_root":"/tmp/profile-keys",
            "runtime_profile_state_root":"/tmp/profile-state","fresh_native_bootstrap_root":"/tmp/native",
            "fresh_native_ipc_root":"/tmp/ipc"}
        self.local={"schema":"postmaster.v10.preproduction.owner-file-backed-offline-handoff.v1",
            "mode":"fresh","source":{"archive":"/mnt/v10-real-source-oci/image.oci.tar",
                "commit":"a"*40,"archive_sha256":f.archive_sha,
                "release_source_repository":"the-code-learner/mail-task-mcp-server",
                "release_image_repository":f.intent["owner"]["image_repository"],"release_channel":"beta",
                "release_sequence_floor":f.intent["owner"]["sequence_floor"],
                "release_previous_version":f.intent["owner"]["previous_version"],
                **{k:file("signed",k,Path(f.intent[k2]).read_bytes()) for k,k2 in
                   (("release_manifest_file","offline_manifest_file"),("release_signature_file","offline_signature_file"),
                    ("release_public_key_file","release_public_key_file"))}},
            "installation":{"workspace":"/tmp/workspace"},"outputs":{}}
        local=_canonical(self.local)
        paths["intent_file"]=file("intent","intent.json",local)
        self.claim={"schema":"postmaster.v10.preproduction.owner-file-core-activation.v1",
            "decision":"APPROVE_ONE_ORIGINAL_NETWORKLESS_CORE_RUST_LIFETIME","mode":"fresh",
            "source_commit":"a"*40,"installation_intent_sha256":sha(local),
            "original_signed_archive_sha256":f.archive_sha,"independent_operator_public_key_sha256":sha(pub),
            "isolated_operator_lab_context_sha256":sha(_canonical({"mode":"fresh","intent":sha(local),
                "release_key":f.intent["release_public_key_sha256"],"backup_manifest":None})),
            "packaged_owner_runtime_image_bytes_verified":True,"packaged_owner_runtime_OCI_leaf_sha256":f.leaf,
            "production_ready":False,"live_cutover_authorized":False}
        paths["signed_operator_approval_file"]=file("approval","approval.json",self.approval())
        self.path=f.path.parent/"compose-intent.json"
        self.output=f.path.parent/"owner-lab.yaml"
        self.intent={"schema":_SCHEMA,"mode":"fresh","preflight_intent_file":str(f.path),
            "preflight_intent_sha256":f.digest,"expected_registry_root_ref":f.image.repo+"@sha256:"+sha(f.image.index) if hasattr(f,"image") else f.f.image.repo+"@sha256:"+sha(f.f.image.index),
            "state_root":str(self.state),"paths":paths,"installation_intent_sha256":sha(local),
            "release_public_key_sha256":f.intent["release_public_key_sha256"],
            "operator_public_key_sha256":sha(pub),"backup_manifest_sha256":None,"output":str(self.output)}
        self.save()

    def approval(self):
        return _canonical({"claim":self.claim,
            "signature_ed25519_base64":base64.b64encode(self.operator.sign(_DOMAIN+_canonical(self.claim))).decode("ascii")})

    def save(self):
        raw=_canonical(self.intent)
        self.path.write_bytes(raw);self.path.chmod(0o600)
        self.pin=sha(raw)

    def call(self):
        return materialize_from_owner_intent(intent_file=self.path,expected_intent_sha256=self.pin,
            explicit_isolated_lab_yaml_only=True,ci_loopback_ca_file=self.f.f.image.cert)

    def test_REAL_root_not_local_leaf_and_one_explicitly_profiled_service(self):
        receipt=self.call()
        self.assertFalse(receipt["docker_called"])
        obj=json.loads(self.output.read_bytes())
        core=obj["services"]["core"]
        self.assertEqual(core["image"],self.intent["expected_registry_root_ref"])
        self.assertNotEqual(core["image"].rsplit("@sha256:",1)[1],self.f.leaf)
        self.assertEqual(core["command"][:3],["--operator-core-lab","fresh","serve"])
        self.assertEqual(core["profiles"],["operator-lab"])
        self.assertEqual(core["network_mode"],"none")
        self.assertEqual(core["restart"],"no")
        self.assertTrue(core["init"] and core["read_only"])
        self.assertEqual({v["target"] for v in core["volumes"]},{"/tmp","/mnt/v10-real-source-oci"})
        self.assertFalse(obj["x-postmaster-deployment"]["live_cutover_authorized"])
        self.assertEqual(self.f.f.client().read()[:2],self.f.before)

    def test_wrong_owner_approval_or_mount_denied_before_registry(self):
        self.intent["paths"]["ledger_root"]="/data"
        self.save()
        with self.assertRaises(PermissionError):self.call()
        self.intent["paths"]["ledger_root"]="/tmp/ledger"
        self.save()
        p=self.state/"approval"/"approval.json"
        p.write_bytes(b"{}")
        with self.assertRaises(PermissionError):self.call()
        self.assertEqual(self.f.f.image.server.requests,[])
        self.assertFalse(self.output.exists())

    def test_REAL_wrong_registry_root_ref_never_materializes(self):
        self.intent["expected_registry_root_ref"]=self.f.f.image.repo+"@sha256:"+self.f.leaf
        self.save()
        with self.assertRaises(PermissionError):self.call()
        self.assertFalse(self.output.exists())
        self.assertEqual(len(self.f.f.image.server.requests),5)
