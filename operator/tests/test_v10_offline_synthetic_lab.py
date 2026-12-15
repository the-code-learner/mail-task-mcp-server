"""Physical receipt and fixed disposable lab policy, no Docker mutation."""
import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from test_v10_review_archive_receipt import ReviewArchiveReceiptTests
from v10_review_archive_receipt import review_receipt
import v10_offline_synthetic_lab as s


class OperatorLabTests(unittest.TestCase):
    def setUp(self):
        self.f=ReviewArchiveReceiptTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        r=review_receipt(**self.f.args)
        self.review=self.f.f.archive.parent/"review.json"
        raw=(json.dumps(r,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")
        self.review.write_bytes(raw)
        self.review.chmod(0o600)
        self.args=dict(archive=self.f.f.archive,review_file=self.review,
            expected_review_sha256=hashlib.sha256(raw).hexdigest(),
            expected_source_sha=r["source_commit"],expected_archive_sha256=r["archive_sha256"])

    def test_exact_physical_review_recomputed_before_docker(self):
        result=s._review(**self.args)
        self.assertTrue(result["whole_archive_and_oci_bytes_reaudited"])
        self.assertFalse(result["owner_release_signature_verified"])

    def test_missing_optin_bad_pin_and_ambient_docker_host_refused(self):
        with patch.object(s,"LocalEngine") as engine:
            with self.assertRaises(PermissionError):
                s.run_lab(**self.args)
            with self.assertRaises(PermissionError):
                s.run_lab(**{**self.args,"expected_review_sha256":"0"*64},
                    explicit_empty_disposable_vm=True)
            with patch.dict(os.environ,{"DOCKER_HOST":"tcp://example.invalid:2375"}):
                with self.assertRaises(PermissionError):
                    s.run_lab(**self.args,explicit_empty_disposable_vm=True)
            engine.assert_not_called()

    def test_nonempty_engine_refused_before_any_load(self):
        engine=s.LocalEngine.__new__(s.LocalEngine)
        with patch.object(engine,"inventory",return_value=(["existing"],[],[])), \
             patch.object(engine,"call") as call:
            with self.assertRaises(PermissionError):
                engine.empty()
            call.assert_not_called()

    def test_container_policy_refuses_mounts_ports_privilege_or_changed_image(self):
        mode=s._MODES[0][0]
        tmpfs="rw,nosuid,nodev,size=256m,mode=1777"
        cid="a"*64
        image="sha256:"+"b"*64
        row=dict(Id=cid,Image=image,Config=dict(Cmd=[mode],User="65532:65532"),
            HostConfig=dict(Init=True,NetworkMode="none",ReadonlyRootfs=True,Privileged=False,
                CapDrop=["ALL"],SecurityOpt=["no-new-privileges:true"],PidsLimit=256,
                Memory=3*1024**3,NanoCpus=2000000000,RestartPolicy={"Name":"no"},
                Tmpfs={"/tmp":tmpfs},IpcMode="private"),Mounts=[],State={"Running":False})
        s._container_policy(row,cid,image,mode,tmpfs)
        for k,v in (("Binds",["/data:/data"]),("PortBindings",{"8000/tcp":[{}]}),
                    ("Privileged",True),("NetworkMode","host"),("CapAdd",["SYS_ADMIN"])):
            with self.assertRaises(PermissionError):
                s._container_policy({**row,"HostConfig":{**row["HostConfig"],k:v}},cid,image,mode,tmpfs)
        with self.assertRaises(PermissionError):
            s._container_policy({**row,"Image":"other"},cid,image,mode,tmpfs)

    def test_probe_receipt_never_accepts_production_or_wrong_source(self):
        mode,kind,*_=s._MODES[0]
        row=dict(kind=kind,original_git_commit=self.args["expected_source_sha"],
            real_rust_wasmtime_self_test=True,nonroot=True,production_ready=False,
            live_cutover_authorized=False,test_count=6,real_original_v10_core_asgi_lifespan=True,
            real_sdk_mcp_file_tool=True,network="none")
        self.assertEqual(s._probe_receipt(json.dumps(row),row["original_git_commit"],mode,kind),6)
        for change in ({"production_ready":True},{"original_git_commit":"f"*40},{"test_count":5}):
            with self.assertRaises(PermissionError):
                s._probe_receipt(json.dumps({**row,**change}),row["original_git_commit"],mode,kind)
