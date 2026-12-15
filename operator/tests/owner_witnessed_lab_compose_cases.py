"""Real witnessed registry + physical OCI to isolated owner Compose."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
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

    def assert_normalized_compose(self,expected_mode):
        # Parsing only. No engine access (the test runs with Docker socket
        # hidden and only loopback); do not change the generator's no-Docker contract.
        p=subprocess.run(["docker","compose","--project-directory",str(self.output.parent),
            "--env-file","/dev/null","--profile","operator-lab","-f",str(self.output),
            "config","--format","json"],
            env={"PATH":"/usr/bin:/bin","HOME":str(self.state),
                 "DOCKER_HOST":"unix:///nonexistent-postmaster-v10-test.sock"},
            capture_output=True,timeout=30,check=True)
        self.assertLessEqual(len(p.stdout),65536)
        row=json.loads(p.stdout)
        self.assertEqual(set(row["services"]),{"core"})
        core=row["services"]["core"]
        self.assertEqual(core["image"],self.intent["expected_registry_root_ref"])
        self.assertEqual(core["command"][:3],["--operator-core-lab",expected_mode,"serve"])
        self.assertEqual(core["network_mode"],"none")
        self.assertEqual(core["user"],"65532:65532")
        self.assertEqual(core["pull_policy"],"never")
        self.assertEqual(core["restart"],"no")
        self.assertTrue(core["init"] and core["read_only"])
        self.assertEqual(core["cap_drop"],["ALL"])
        self.assertFalse(core.get("ports"))
        self.assertFalse(core.get("privileged",False))
        self.assertEqual({(v["source"],v["target"],v.get("read_only",False)) for v in core["volumes"]},
            {(str(self.state),"/tmp",False),(str(Path(self.f.intent["archive"]).parent),"/mnt/v10-real-source-oci",True)})
        return core

    def as_upgrade(self):
        detached=self.state/"detached"
        detached.mkdir(mode=0o700)
        # This is the generator's manifest-pin check only. The actual
        # baked runtime performs the full detached V3 backup verification.
        manifest=detached/"postmaster-v9-backup-manifest.json"
        manifest.write_bytes(b'{"synthetic":"compose pin only"}')
        manifest.chmod(0o600)
        pin=sha(manifest.read_bytes())
        self.local["mode"]="upgrade"
        self.local["installation"].update(original_backup="/tmp/detached",pinned_manifest_sha256=pin)
        raw=_canonical(self.local)
        (self.state/"intent"/"intent.json").write_bytes(raw)
        self.intent.update(mode="upgrade",backup_manifest_sha256=pin,installation_intent_sha256=sha(raw))
        for suffix in ("bootstrap_root","ipc_root"):
            self.intent["paths"]["upgrade_native_"+suffix]=self.intent["paths"].pop("fresh_native_"+suffix)
        self.claim.update(mode="upgrade",installation_intent_sha256=sha(raw),
            isolated_operator_lab_context_sha256=sha(_canonical({"mode":"upgrade","intent":sha(raw),
                "release_key":self.intent["release_public_key_sha256"],"backup_manifest":pin})))
        (self.state/"approval"/"approval.json").write_bytes(self.approval())
        self.save()
        return manifest

    def test_REAL_upgrade_root_and_detached_backup_pin_normalize(self):
        self.as_upgrade()
        self.call()
        core=self.assert_normalized_compose("upgrade")
        command=core["command"]
        self.assertIn("--explicit-detached-v9-backup-copy",command)
        self.assertEqual(command[command.index("--expected-backup-manifest-sha256")+1],
                         self.intent["backup_manifest_sha256"])
        self.assertEqual(self.f.f.client().read()[:2],self.f.before)

    def test_mutated_detached_backup_or_witness_secret_inside_state_denied_before_registry(self):
        manifest=self.as_upgrade()
        original=manifest.read_bytes()
        manifest.write_bytes(original+b"changed")
        with self.assertRaises(PermissionError):self.call()
        manifest.write_bytes(original)
        # A valid owner token must not be copied into the writable Core state.
        token=self.state/"signed"/"witness.token"
        token.write_bytes(Path(self.f.intent["witness"]["operator_token_file"]).read_bytes())
        token.chmod(0o600)
        self.f.intent["witness"]["operator_token_file"]=str(token)
        self.f.write()
        self.intent["preflight_intent_sha256"]=self.f.digest
        self.save()
        with self.assertRaises(PermissionError):self.call()
        self.assertEqual(self.f.f.image.server.requests,[])
        self.assertFalse(self.output.exists())

    def test_REAL_witnessed_yaml_external_controller_signature_and_store_identity(self):
        from v10_owner_lab_local_image_review import (canonical,_DOMAIN,verify_envelope,verify_inspected_image)
        receipt=self.call()
        claim=receipt["unsigned_external_controller_review_claim"]
        signer=Ed25519PrivateKey.generate()
        public=signer.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        envelope=canonical({"claim":claim,"signature_ed25519_base64":
            base64.b64encode(signer.sign(_DOMAIN+canonical(claim))).decode("ascii")})
        inputs=dict(envelope=envelope,expected_envelope_sha256=sha(envelope),public=public,
            expected_public_sha256=sha(public),yaml_bytes=self.output.read_bytes(),ci_fixture=True)
        self.assertEqual(verify_envelope(**inputs),claim)
        # Exact signed config from real TLS readback, not a fabricated config.
        config=json.loads(self.f.f.image.config)
        row={"Id":"sha256:"+claim["registry_config_sha256"],"Os":"linux","Architecture":"amd64",
            "RepoDigests":[claim["registry_root_ref"]],"RootFS":{"Type":"layers","Layers":config["rootfs"]["diff_ids"]},
            "Config":config["config"]}
        self.assertTrue(verify_inspected_image(claim=claim,row=row,ci_fixture=True)["local_store_graph_and_runtime_match"])
        for bad in ({**row,"RepoDigests":[]},{**row,"Id":"sha256:"+"0"*64},
                    {**row,"Architecture":"arm64"},{**row,"RootFS":{"Type":"layers","Layers":["sha256:"+"0"*64]}},
                    {**row,"Config":{**row["Config"],"User":"0:0"}}):
            with self.assertRaises(PermissionError):verify_inspected_image(claim=claim,row=bad,ci_fixture=True)
        with self.assertRaises(PermissionError):verify_envelope(**{**inputs,"yaml_bytes":inputs["yaml_bytes"]+b" "})
        with self.assertRaises(PermissionError):verify_envelope(**{**inputs,"expected_public_sha256":"0"*64})
        with self.assertRaises(PermissionError):verify_envelope(**{**inputs,"ci_fixture":False})
        self.assertEqual(self.f.f.client().read()[:2],self.f.before)

    def test_REAL_fresh_witness_rechecked_for_distinct_expiring_launch(self):
        from v10_owner_lab_controller_launch import (_DOMAIN,_SCHEMA,verify_launch,match_fresh_report,_command_check)
        from v10_owner_lab_local_image_review import canonical
        receipt=self.call()
        claim=receipt["unsigned_external_controller_review_claim"]
        signer=Ed25519PrivateKey.generate()
        public=signer.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        body={"schema":_SCHEMA,"decision":"APPROVE_ONE_EXPLICIT_ISOLATED_LAB_CREATE_START",
              "review_envelope_sha256":"a"*64,"preflight_intent_file":str(self.f.path),
              "preflight_intent_sha256":self.f.digest,"not_before":100,"expires_at":160,
              "production_ready":False,"live_cutover_authorized":False}
        raw=canonical({"claim":body,"signature_ed25519_base64":
            base64.b64encode(signer.sign(_DOMAIN+canonical(body))).decode("ascii")})
        args=dict(raw=raw,pin=sha(raw),public=public,review_pin="a"*64,now=120)
        self.assertEqual(verify_launch(**args),body)
        for changes in ({"now":160},{"now":99},{"review_pin":"b"*64},{"pin":"b"*64}):
            with self.assertRaises(PermissionError):verify_launch(**{**args,**changes})
        report=self.f.verify()
        match_fresh_report(claim,report)
        with self.assertRaises(PermissionError):
            match_fresh_report(claim,{**report,"trusted_release_witness_generation":report["trusted_release_witness_generation"]+1})
        service=json.loads(self.output.read_bytes())["services"]["core"]
        _command_check(service,claim)
        with self.assertRaises(PermissionError):_command_check({**service,"command":service["command"]+["--unknown"]},claim)
        self.assertEqual(self.f.f.client().read()[:2],self.f.before)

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
        self.assert_normalized_compose("fresh")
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
