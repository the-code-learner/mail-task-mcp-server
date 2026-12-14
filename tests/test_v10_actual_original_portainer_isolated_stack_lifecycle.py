"""ACTUAL original nine-service Ed25519 OCI→owner-HMAC→Portainer TLS API.

Portainer is an isolated in-process REST protocol simulator bound to 127.0.0.1
with REAL privately trusted X509, no Docker socket or host v9 stack. The
origin signer and first-party DATA+CODE/rollback receipt are REAL CI fixtures.
No fake source verifier and no activated services, mail or production state.
"""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from test_v10_actual_original_operator_single_handoff_bundle import (
    RealOriginalSingleSignedOperatorHandoffTests,
)
from test_v10_owner_signed_https_registry_readback import _issue_server_cert
from v10_single_offline_handoff_bundle import (
    assemble_v10_one_use_signed_offline_handoff_bundle,
)
from v10_portainer_isolated_stack_rehearsal import (
    V10OriginalPortainerIsolatedLifecycleDenied,
    rehearse_original_signed_v10_disposable_Portainer_stack,
)

_OLD_ID=41
_EID=7
_OLD_NAME="postmaster-v9-original"
_KEY="v10-isolated-portainer-owner-token-for-CI-only"
_PASS="synthetic-fake-mail-secret-not-a-real-account"


class _FakePortainer(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"

    def _record(self,method,body=None):
        self.server.requests.append((method,self.path,body))

    def _out(self,status,payload=None):
        body=(json.dumps(payload,separators=(",",":"),sort_keys=True).encode()
              if payload is not None else b"")
        self.send_response(status)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Connection","close")
        if payload is not None:self.send_header("Content-Type","application/json")
        self.end_headers()
        if body:
            try:self.wfile.write(body)
            except BrokenPipeError: pass

    def _authorized(self):
        if self.headers.get("X-API-Key")!=_KEY:
            self._out(401,{"message":"access denied"})
            return False
        if self.headers.get("Authorization") is not None:
            self._out(403,{"message":"no bearer authentication"})
            return False
        return True

    def do_GET(self):
        self._record("GET")
        if not self._authorized():return
        srv=self.server
        if self.path=="/api/stacks":
            self._out(200,[srv.legacy]+([srv.new] if srv.new else []))
        elif self.path==f"/api/stacks/{_OLD_ID}":
            obj=dict(srv.legacy)
            if srv.tamper_old:
                obj["Status"]=2
            self._out(200,obj)
        elif self.path==f"/api/stacks/{_OLD_ID}/file":
            self._out(200,{"StackFileContent":srv.legacy_compose})
        elif srv.new and self.path==f"/api/stacks/{srv.new['Id']}":
            self._out(200,srv.new)
        elif srv.new and self.path==f"/api/stacks/{srv.new['Id']}/file":
            self._out(200,{"StackFileContent":
                           srv.new_compose+"#modified" if srv.tamper_new
                           else srv.new_compose})
        else:
            self._out(404,{"message":"stack not found"})

    def do_POST(self):
        length=int(self.headers.get("Content-Length","0"))
        body=self.rfile.read(min(length,192*1024+1))
        self._record("POST",body)
        if not self._authorized():return
        srv=self.server
        if self.path!=f"/api/stacks/create/standalone/string?endpointId={_EID}":
            self._out(405,{"message":"wrong endpoint"});return
        if srv.new is not None:
            self._out(409,{"message":"already exists"});return
        data=json.loads(body)
        if (
            set(data)!={"Name","StackFileContent","Env"}
            or data["Env"]!=[]
            or not data["Name"].startswith("postmaster-v10-ci-")
            or "postmaster-v10-unreleased-candidate" not in data["StackFileContent"]
        ):
            self._out(400,{"message":"invalid one-use candidate"});return
        if srv.ambiguous_create:
            # Effect may have happened even though client never saw its Id.
            srv.new={"Id":58,"Name":data["Name"],"EndpointId":_EID,
                     "Type":2,"Status":1,"Env":[]}
            srv.new_compose=data["StackFileContent"]
            self._out(500,{"message":"simulated ambiguous transport failure"})
            return
        srv.new={"Id":58,"Name":data["Name"],"EndpointId":_EID,
                 "Type":2,"Status":1,"Env":[]}
        srv.new_compose=data["StackFileContent"]
        self._out(201,srv.new)

    def do_DELETE(self):
        self._record("DELETE")
        if not self._authorized():return
        srv=self.server
        if self.path==f"/api/stacks/58?endpointId={_EID}&removeVolumes=false" and srv.new:
            srv.new=None
            srv.new_compose=None
            self._out(204)
        else:
            self._out(403,{"message":"not authorized to delete original v9"})

    def do_PUT(self):
        self._record("PUT")
        self._out(403,{"message":"all stack updates forbidden"})

    def log_message(self,*args):pass


class RealOriginalSignedIsolatedPortainerLifecycleTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("source-built nonroot OCI with exact original v9 fixture required")
        d=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-portainer-ci-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.cert,private=_issue_server_cert(self.root,"-portainer")
        self.token=self.root/"owner-api-token"
        self.token.write_bytes(_KEY.encode())
        self.token.chmod(0o600)
        self.server=ThreadingHTTPServer(("127.0.0.1",0),_FakePortainer)
        self.server.daemon_threads=True
        self.server.legacy={
            "Id":_OLD_ID,"EndpointId":_EID,
            "Name":_OLD_NAME,"Type":2,"Status":1,
            "Env":[{"name":"MAIL_PASSWORD","value":_PASS},
                   {"name":"POSTMASTER_VERSION","value":"latest"}],
            "ResourceControl":None,
        }
        self.server.legacy_compose=(
            "services:\n  postmaster-v9:\n    image: original-v9-preserved\n"
        )
        self.server.new=None
        self.server.new_compose=None
        self.server.requests=[]
        self.server.tamper_old=False
        self.server.tamper_new=False
        self.server.ambiguous_create=False
        self.before=(json.dumps(self.server.legacy,sort_keys=True),
                     self.server.legacy_compose)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(self.cert),str(private))
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        self.worker=threading.Thread(
            target=self.server.serve_forever,daemon=True,
        )
        self.worker.start()
        self.addCleanup(self._close_server)
        self.owner=RealOriginalSingleSignedOperatorHandoffTests(
            "test_real_v9_nine_service_complete_upgrade_and_signed_OCI_to_one_YAML"
        )
        self.addCleanup(self.owner.doCleanups)
        self.owner.setUp()
        self.job=self.root/"operator-execution"
        self.job.mkdir(mode=0o700)
        self.hmac_key=os.urandom(32)
        self.call_count=0

    def _close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=4)

    def make_installed_original(self,mode):
        args=self.owner.call_args(mode)
        result=assemble_v10_one_use_signed_offline_handoff_bundle(**args)
        self.assertTrue(result["signed_actual_OCI_leaf_and_full_archive_verified"])
        self.assertFalse(result["production_ready"])
        return args

    def rehearse(self,args,*,cert=None,token=None,job=None,original_id=_OLD_ID):
        kwargs=dict(
            handoff_arguments=args,
            owner_private_tls_CA=self.cert if cert is None else cert,
            owner_private_api_key_file=self.token if token is None else token,
            exclusive_journal_root=self.root if job is None else job,
            journal_hmac_key=self.hmac_key,
            localhost_portainer_port=self.server.server_address[1],
            endpoint_id=_EID,
            original_v9_stack_id=original_id,
            original_v9_stack_name=_OLD_NAME,
            explicit_offline_preproduction_only=True,
        )
        env={"POSTMASTER_V10_OPERATOR_CI_ONLY":"1"}
        with patch.dict(os.environ,env):
            return rehearse_original_signed_v10_disposable_Portainer_stack(**kwargs)

    def assert_v9_original(self):
        self.assertEqual((json.dumps(self.server.legacy,sort_keys=True),
                          self.server.legacy_compose),self.before)
        self.owner.base.assert_original_untouched()
        for verb,path,_ in self.server.requests:
            self.assertNotEqual(verb,"PUT")
            self.assertFalse(verb=="DELETE" and f"/api/stacks/{_OLD_ID}" in path)
            self.assertNotIn("removeVolumes=true",path)

    def test_REAL_UPGRADE_original_nine_service_signed_handoff_TLS_Portainer_create_READ_DELETE(self):
        args=self.make_installed_original("upgrade")
        receipt=self.rehearse(args)
        self.assertTrue(receipt["actual_TLS_portainer_create_readback_then_delete_executed"])
        self.assertTrue(receipt["original_v9_stack_metadata_and_compose_unchanged"])
        self.assertTrue(receipt["rollback_completed_for_disposable_new_stack"])
        self.assertEqual(receipt["new_v10_stack_id_deleted"],58)
        self.assertFalse(receipt["production_ready"])
        self.assertFalse(receipt["live_cutover_authorized"])
        self.assertIsNone(self.server.new)
        self.assertEqual(
            [x[0] for x in self.server.requests].count("POST"),1,
        )
        self.assertEqual(
            [x[0] for x in self.server.requests].count("DELETE"),1,
        )
        for name in (
            "intent.v1.json","created.v1.json",
            "rollback-intent.v1.json","completed.v1.json",
        ):
            f=self.root/"one-use-portainer"/name
            self.assertTrue(f.is_file())
            self.assertEqual(f.stat().st_mode & 0o777,0o600)
            self.assertNotIn(_PASS,f.read_text())
        self.assert_v9_original()

    def test_REAL_FRESH_original_signed_OCI_TLS_Portainer_isolated_and_original_v9_untouched(self):
        args=self.make_installed_original("fresh")
        receipt=self.rehearse(args)
        self.assertTrue(receipt["actual_TLS_portainer_create_readback_then_delete_executed"])
        self.assertIsNone(self.server.new)
        self.assert_v9_original()

    def test_REAL_UPGRADE_original_receipt_tampering_refused_before_any_Portainer_call(self):
        args=self.make_installed_original("upgrade")
        receipt=self.owner.receipt
        data=json.loads(receipt.read_bytes())
        data["original_v9_rollback_verified"]=False
        receipt.write_bytes(json.dumps(data).encode())
        receipt.chmod(0o600)
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        self.assertEqual(self.server.requests,[])
        self.assert_v9_original()

    def test_REAL_TLS_wrong_CA_denied_before_API_and_no_stack_mutation(self):
        args=self.make_installed_original("upgrade")
        other,_=_issue_server_cert(self.root,"-foreign")
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args,cert=other)
        self.assertIsNone(self.server.new)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assert_v9_original()

    def test_REAL_TLS_wrong_private_API_token_denied_without_stack_creation(self):
        args=self.make_installed_original("fresh")
        self.token.write_bytes(b"0123456789abcdefghijk-incorrect-token")
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        self.assertIsNone(self.server.new)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assert_v9_original()

    def test_REAL_CI_Portainer_POST_ambiguous_result_never_retry_or_guess_delete(self):
        args=self.make_installed_original("upgrade")
        self.server.ambiguous_create=True
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        self.assertIsNotNone(self.server.new)
        events=[x[0] for x in self.server.requests]
        self.assertEqual(events.count("POST"),1)
        self.assertEqual(events.count("DELETE"),0)
        self.assertTrue((self.root/"one-use-portainer"/"intent.v1.json").is_file())
        self.assertFalse((self.root/"one-use-portainer"/"created.v1.json").exists())
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        self.assertEqual(
            [x[0] for x in self.server.requests].count("POST"),1,
        )
        self.assert_v9_original()

    def test_REAL_CI_Portainer_wrong_new_stack_compose_rolls_back_only_new_id(self):
        args=self.make_installed_original("upgrade")
        self.server.tamper_new=True
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        self.assertIsNone(self.server.new)
        self.assertEqual(
            [x[0] for x in self.server.requests].count("DELETE"),1,
        )
        self.assertFalse((self.root/"one-use-portainer"/"completed.v1.json").exists())
        self.assert_v9_original()

    def test_REAL_CI_v9_original_stack_wrong_id_denied_before_new_post(self):
        args=self.make_installed_original("upgrade")
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args,original_id=99)
        self.assertEqual(
            [x[0] for x in self.server.requests].count("POST"),0,
        )
        self.assert_v9_original()


if __name__=="__main__":
    unittest.main()
