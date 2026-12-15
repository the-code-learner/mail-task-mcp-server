"""Pure signed active plan refusal gates; real effects in mandatory OCI CI."""
from __future__ import annotations
import base64
import hashlib
import json
import io
import tarfile
from pathlib import Path
import unittest
import os
import tempfile
from unittest.mock import patch
from v10_portainer_isolated_stack_rehearsal import _write_once,_FILES
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from v10_portainer_packaged_service_plan import (
    _DOMAIN,_compose,_flag_values,_archive_graph_identity,canonical,verify_isolated_packaged_service_stack_approval,readback_isolated_packaged_service_journal,
)


def public(k):
    return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)


class ActivePackagedServicePlanTests(unittest.TestCase):
    def flags(self,mode="fresh",action="serve"):
        args=[]
        for name in ("intent-file","trusted-release-root-file","operator-public-key-file","ledger-root",
                     "runtime-profile-file","runtime-profile-key-root","runtime-profile-state-root",
                     mode+"-native-bootstrap-root",mode+"-native-ipc-root","signed-operator-approval-file"):
            args.extend(("--"+name,"/tmp/private-"+name+"/fixture"))
        args+=["--independent-operator-key-sha256","a"*64,"--explicit-preproduction-only"]
        if action=="recover":
            args+=["--signed-recovery-approval-file","/tmp/recovery/approval.json",
                   "--expected-clean-generation","1","--expected-clean-head-sha256","b"*64,
                   "--expected-clean-profile-receipt-sha256","c"*64]
        return args

    def compose(self,**changes):
        return _compose(**{**dict(name="postmaster-v10-ci-abc",mode="fresh",action="serve",args=self.flags(),
            state=Path("/tmp/synthetic/fresh"),archive=Path("/tmp/owned-archive"),
            source="a"*40,archive_sha="b"*64,leaf="c"*64,image_id="sha256:"+"d"*64),**changes})

    def test_exact_single_service_init_no_pull_no_restart_and_only_two_binds(self):
        doc=json.loads(self.compose())
        self.assertEqual(set(doc["services"]),{"core"})
        core=doc["services"]["core"]
        self.assertEqual(core["image"],"sha256:"+"d"*64)
        self.assertTrue(core["init"] and core["read_only"])
        self.assertEqual((core["network_mode"],core["restart"],core["pull_policy"]),("none","no","never"))
        self.assertEqual(core["cap_drop"],["ALL"])
        self.assertEqual([(v["target"],v["read_only"]) for v in core["volumes"]],
                         [("/tmp",False),("/mnt/v10-real-source-oci",True)])
        self.assertNotIn("ports",core)
        self.assertFalse(doc["x-postmaster-deployment"]["production_ready"])

    def test_recovery_and_both_modes_exact_flag_schema(self):
        for mode in ("fresh","upgrade"):
            args=self.flags(mode,"recover")
            cfg=json.loads(self.compose(mode=mode,action="recover",args=args))
            self.assertEqual(cfg["services"]["core"]["command"],["--core",mode,"recover",*args])

    def test_no_unknown_flag_duplicate_or_mode_mix(self):
        for args in (self.flags()+["--extra","true"],self.flags()+["--explicit-preproduction-only"],
                     self.flags("upgrade"),self.flags("fresh","recover")):
            with self.assertRaises(PermissionError):
                self.compose(args=args)

    def test_no_path_traversal_dollar_or_docker_socket_argument(self):
        for path in ("/tmp/private/../x","/tmp/${TOKEN}/x","/var/run/docker.sock","/tmp//x"):
            args=self.flags()
            args[1]=path
            with self.assertRaises(PermissionError):
                self.compose(args=args)

    def test_mutable_image_or_unapproved_stack_name_denied(self):
        for changes in ({"image_id":"postmaster:latest"},{"name":"production-old-v9"},{"leaf":"0"*63}):
            with self.assertRaises(PermissionError):
                self.compose(**changes)

    def graph_fixture(self):
        blobs={}
        def blob(obj):
            raw=canonical(obj)
            digest=hashlib.sha256(raw).hexdigest()
            blobs["blobs/sha256/"+digest]=raw
            return {"digest":"sha256:"+digest,"size":len(raw)}
        runtime={"User":"65532:65532","Entrypoint":["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"],
                 "WorkingDir":"/opt/postmaster","Env":["A=B"],"Labels":{"source":"a"*40}}
        diff=["sha256:"+"a"*64]
        config=blob({"architecture":"amd64","os":"linux","config":runtime,"rootfs":{"type":"layers","diff_ids":diff}})
        layer="sha256:"+"b"*64
        leaf=blob({"schemaVersion":2,"config":config,"layers":[{"digest":layer}]})
        attestation=blob({"schemaVersion":2,"config":config,"layers":[]})
        attestation={**attestation,"annotations":{"vnd.docker.reference.type":"attestation-manifest",
                     "vnd.docker.reference.digest":leaf["digest"]},
                     "platform":{"os":"unknown","architecture":"unknown"}}
        index=blob({"schemaVersion":2,"manifests":[leaf,attestation]})
        blobs["index.json"]=canonical({"schemaVersion":2,"manifests":[index]})
        blobs["manifest.json"]=canonical([{"Config":"blobs/sha256/"+config["digest"][7:],
                                           "Layers":["blobs/sha256/"+layer[7:]]}])
        image={"Id":index["digest"],"Os":"linux","Architecture":"amd64","RootFS":{"Type":"layers","Layers":diff},
               "Config":runtime}
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w") as tar:
            for name,raw in blobs.items():
                m=tarfile.TarInfo(name)
                m.size=len(raw)
                tar.addfile(m,io.BytesIO(raw))
        return stream.getvalue(),image,leaf["digest"][7:],config["digest"],attestation["digest"]

    def graph_proof(self,raw,image,leaf):
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tar:
            return _archive_graph_identity(tar,leaf=leaf,image=image)

    def test_exact_index_manifest_or_config_id_and_complete_runtime(self):
        raw,image,leaf,config,attestation=self.graph_fixture()
        for identity in (image["Id"],"sha256:"+leaf,config):
            proof=self.graph_proof(raw,{**image,"Id":identity},leaf)
            self.assertEqual(proof["local_image_store_id"],identity)
            self.assertEqual(proof["archived_config_sha256"],config[7:])
            self.assertEqual(proof["archived_runnable_ancestor_sha256s"][-1],leaf)

    def test_no_attestation_unknown_id_wrong_leaf_rootfs_or_runtime(self):
        raw,image,leaf,config,attestation=self.graph_fixture()
        for changes in ({"Id":attestation},{"Id":"sha256:"+"c"*64},
                        {"RootFS":{"Type":"layers","Layers":["sha256:"+"d"*64]}},
                        {"Config":{**image["Config"],"User":"0:0"}},
                        {"Config":{**image["Config"],"Env":["A=changed"]}}):
            with self.assertRaises(PermissionError):
                self.graph_proof(raw,{**image,**changes},leaf)
        with self.assertRaises(PermissionError):
            self.graph_proof(raw,image,"c"*64)

    def approval(self,key,claim):
        return canonical({"claim":claim,"signature_ed25519_base64":
                          base64.b64encode(key.sign(_DOMAIN+canonical(claim))).decode("ascii")})

    def test_separate_controller_signature_exact_claim_and_key_pin(self):
        signer,owner,publisher=(Ed25519PrivateKey.generate() for _ in range(3))
        claim={"active_compose_sha256":hashlib.sha256(self.compose()).hexdigest(),
               "production_ready":False,"live_cutover_authorized":False}
        pub=public(signer)
        args=dict(expected_claim=claim,raw=self.approval(signer,claim),public=pub,
                  public_sha=hashlib.sha256(pub).hexdigest(),owner_public=public(owner),publisher_public=public(publisher))
        self.assertEqual(verify_isolated_packaged_service_stack_approval(**args),hashlib.sha256(args["raw"]).hexdigest())
        for changes in ({"public_sha":"0"*64},{"owner_public":pub},{"publisher_public":pub},
                        {"expected_claim":{**claim,"active_compose_sha256":"0"*64}},
                        {"raw":self.approval(owner,claim)}):
            with self.assertRaises(PermissionError):
                verify_isolated_packaged_service_stack_approval(**{**args,**changes})


    def test_active_journal_retained_prefix_and_all_four_crash_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="v10-ci-actual-core-container-123-",
                                         dir="/tmp") as parent, patch.dict(
                os.environ,{"GITHUB_ACTIONS":"true","GITHUB_RUN_ID":"123"}):
            root=Path(parent)/"external-controller"
            root.mkdir(mode=0o700)
            journal=root/"v10-stack-fresh-serve-test"
            journal.mkdir(mode=0o700)
            signer,owner,publisher=(Ed25519PrivateKey.generate() for _ in range(3))
            compose=self.compose()
            claim={"schema":"postmaster.v10.preproduction.packaged-service-stack-approval.v1",
                   "decision":"APPROVE_ONE_ISOLATED_CORE_STACK_CREATE_AND_OWN_DELETE_ONLY",
                   "job":journal.name,"name":"postmaster-v10-ci-abc",
                   "active_compose_sha256":hashlib.sha256(compose).hexdigest(),
                   "old_stack_id":1,"endpoint_id":2,
                   "old_stack_metadata_sha256":"a"*64,"old_stack_compose_sha256":"b"*64,
                   "production_ready":False,"live_cutover_authorized":False}
            approval=self.approval(signer,claim)
            for name,data in (("active-compose.yml",compose),("controller-approval.json",approval),
                              ("controller.pub",public(signer))):
                p=journal/name
                p.write_bytes(data)
                p.chmod(0o600)
            key=b"j"*32
            args=dict(journal=journal,run="123",expected_claim=claim,
                controller_public_sha=hashlib.sha256(public(signer)).hexdigest(),
                owner_public=public(owner),publisher_public=public(publisher),
                journal_key=key,explicit_offline_preproduction_only=True)
            intent=dict(v9_metadata_sha256="a"*64,v9_compose_sha256="b"*64,
                candidate_sha256=claim["active_compose_sha256"],v9_stack_id=1,
                endpoint_id=2,candidate_stack_name=claim["name"],
                operator_approval_sha256=hashlib.sha256(approval).hexdigest())
            bodies=[intent,{"stack_id":3},{"stack_id":3},
                    {"stack_id":3,"v9_metadata_sha256":"a"*64,"v9_compose_sha256":"b"*64}]
            macs=[]
            previous="0"*64
            for i,(name,body) in enumerate(zip(_FILES,bodies)):
                previous=_write_once(journal,name,body,key,previous)
                macs.append(previous)
                receipt=readback_isolated_packaged_service_journal(
                    **args,retained_count=1,retained_mac=macs[0])
                self.assertEqual(receipt["record_count"],i+1)
                self.assertEqual(receipt["candidate_stack_id"],None if i==0 else 3)
                self.assertFalse(receipt["current_remote_state_verified"])
                self.assertFalse(receipt["automatic_create_or_delete_authorized"])
            def verify(**changes):
                return readback_isolated_packaged_service_journal(**{
                    **args,"retained_count":4,"retained_mac":macs[-1],**changes})
            self.assertTrue(verify()["controller_signature_reverified"])
            for changes in ({"retained_mac":"0"*64},{"journal_key":b"k"*32},
                            {"controller_public_sha":"0"*64},{"owner_public":public(signer)},
                            {"explicit_offline_preproduction_only":False}):
                with self.assertRaises(PermissionError):
                    verify(**changes)
            p=journal/"active-compose.yml"
            p.write_bytes(compose+b" ")
            with self.assertRaises(PermissionError):
                verify()
            p.write_bytes(compose)
            extra=journal/"unexpected"
            extra.touch(mode=0o600)
            with self.assertRaises(PermissionError):
                verify()
            extra.unlink()
            p=journal/_FILES[-1]
            p.unlink()
            with self.assertRaises(PermissionError):
                verify()
            # Even a valid HMAC must not authorize the protected old ID.
            _write_once(journal,_FILES[-1],{**bodies[-1],"stack_id":1},key,macs[-2])
            with self.assertRaises(PermissionError):
                verify(retained_count=3,retained_mac=macs[-2])
