"""ACTUAL original nine-service Ed25519 OCI→owner-HMAC→Portainer TLS API.

Portainer is an isolated in-process REST protocol simulator bound to 127.0.0.1
with REAL privately trusted X509, no Docker socket or host v9 stack. The
origin signer and first-party DATA+CODE/rollback receipt are REAL CI fixtures.
No fake source verifier and no activated services, mail or production state.
"""
from __future__ import annotations

import base64
import hashlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
from v10_portainer_isolated_journal_recovery import (
    verify_original_v10_portainer_one_use_crash_journal,
)
from v10_portainer_operator_approval import (
    original_v10_operator_approval_claim, _SIGNED_DOMAIN,
)
from v10_portainer_isolated_stack_rehearsal import _canonical


from v10_isolated_portainer_tls_simulator import (
    _FakePortainer,_OLD_ID,_EID,_OLD_NAME,_KEY,_PASS,
)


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
        self.approver=Ed25519PrivateKey.generate()
        public=self.approver.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.operator_pin=hashlib.sha256(public).hexdigest()
        self.public_file=self.root/"independent-operator-public.raw"
        self.public_file.write_bytes(public)
        self.public_file.chmod(0o600)
        self.approval_file=self.root/"independent-operator-consent.json"
        self.original_result=None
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
        self.original_result=result
        return args

    def independent_operator_approval(self,*,cert=None,job=None,
                                      original_id=_OLD_ID,
                                      receipt=None,modified_claim=None,
                                      signer=None):
        # The key exists only in this CI fixture, never in the Core/Runner
        # image, Portainer request/Compose, HMAC journal or operator code.
        signed=self.original_result if receipt is None else receipt
        self.assertIsNotNone(signed)
        root=self.root if job is None else job
        existing=(
            hashlib.sha256(_canonical(self.server.legacy)).hexdigest(),
            hashlib.sha256(self.server.legacy_compose.encode()).hexdigest(),
        )
        name="postmaster-v10-ci-"+hashlib.sha256(
            (signed["hmac_sha256"]+root.name).encode("ascii")
        ).hexdigest()[:20]
        claim=original_v10_operator_approval_claim(
            receipt=signed,
            existing_v9_sha256=existing,
            original_v9_stack_id=original_id,
            endpoint_id=_EID,
            local_tls_CA_sha256=hashlib.sha256(
                (self.cert if cert is None else cert).read_bytes()
            ).hexdigest(),
            local_tls_port=self.server.server_address[1],
            candidate_name=name,
            one_use_job_name=root.name,
        )
        if modified_claim is not None:
            claim={**claim,**modified_claim}
        sign=self.approver if signer is None else signer
        raw=_SIGNED_DOMAIN+_canonical(claim)
        payload={
            "claim":claim,
            "signature_ed25519_base64":base64.b64encode(
                sign.sign(raw)
            ).decode("ascii"),
        }
        self.approval_file.write_bytes(_canonical(payload))
        self.approval_file.chmod(0o600)
        return claim

    def rehearse(self,args,*,cert=None,token=None,job=None,
                 original_id=_OLD_ID,sign_approval=True):
        if sign_approval:
            self.independent_operator_approval(
                cert=cert,job=job,original_id=original_id,
            )
        kwargs=dict(
            handoff_arguments=args,
            owner_private_tls_CA=self.cert if cert is None else cert,
            owner_private_api_key_file=self.token if token is None else token,
            exclusive_journal_root=self.root if job is None else job,
            journal_hmac_key=self.hmac_key,
            operator_public_key_file=self.public_file,
            signed_operator_approval_file=self.approval_file,
            independently_pinned_operator_public_key_sha256=self.operator_pin,
            localhost_portainer_port=self.server.server_address[1],
            endpoint_id=_EID,
            original_v9_stack_id=original_id,
            original_v9_stack_name=_OLD_NAME,
            explicit_offline_preproduction_only=True,
        )
        env={"POSTMASTER_V10_OPERATOR_CI_ONLY":"1"}
        with patch.dict(os.environ,env):
            return rehearse_original_signed_v10_disposable_Portainer_stack(**kwargs)

    def independent_journal_readback(self):
        # Recovery is genuinely separate from Portainer: only 0600
        # previously committed HMAC receipts, no API access or retries.
        intent=json.loads(
            (self.root/"one-use-portainer"/"intent.v1.json").read_bytes()
        )
        with patch.dict(os.environ,{
            "POSTMASTER_V10_OPERATOR_CI_ONLY":"1",
        }):
            return verify_original_v10_portainer_one_use_crash_journal(
                exclusive_journal_root=self.root,
                journal_hmac_key=self.hmac_key,
                expected_original_v9_stack_id=_OLD_ID,
                expected_endpoint_id=_EID,
                independently_pinned_v9_metadata_sha256=intent["v9_metadata_sha256"],
                independently_pinned_v9_compose_sha256=intent["v9_compose_sha256"],
                independently_pinned_signed_candidate_yaml_sha256=intent["candidate_sha256"],
                independently_pinned_operator_approval_sha256=intent["operator_approval_sha256"],
                independently_pinned_new_candidate_name=intent["candidate_stack_name"],
                explicit_offline_preproduction_only=True,
            )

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
        self.assertTrue(receipt["independent_external_operator_ed25519_approval_verified"])
        self.assertTrue(receipt["approval_binds_original_v9_stack_candidate_tls_and_one_use_job"])
        self.assertFalse(receipt["external_approval_real_human_identity_verified"])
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


    def test_REAL_UPGRADE_original_signed_v9_to_Portainer_completed_HMAC_journal_readback(self):
        args=self.make_installed_original("upgrade")
        receipt=self.rehearse(args)
        before=len(self.server.requests)
        audited=self.independent_journal_readback()
        self.assertEqual(len(self.server.requests),before)
        self.assertTrue(audited["hmac_chained_one_use_journal_physically_verified"])
        self.assertEqual(audited["last_journal_record_count"],4)
        self.assertFalse(audited["resume_create_or_delete_automatically_authorized"])
        self.assertFalse(audited["original_v9_live_state_reverified_now"])
        self.assertFalse(audited["live_cutover_authorized"])
        self.assertEqual(receipt["new_v10_stack_id_deleted"],58)
        self.assert_v9_original()

    def test_REAL_UPGRADE_ambiguous_Portainer_POST_source_HMAC_journal_classifies_no_replay(self):
        args=self.make_installed_original("upgrade")
        self.server.ambiguous_create=True
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        before=len(self.server.requests)
        audited=self.independent_journal_readback()
        self.assertEqual(len(self.server.requests),before)
        self.assertEqual(
            audited["previous_process_journal_stage"],
            "create_outcome_unknown_manual_only",
        )
        self.assertTrue(audited["manual_operator_review_required"])
        self.assertFalse(audited["candidate_id_known_from_durable_host_receipt"])
        self.assertFalse(audited["resume_create_or_delete_automatically_authorized"])
        self.assertTrue(audited["candidate_creation_might_have_occurred"])
        self.assertNotIn("DELETE",[x[0] for x in self.server.requests])
        self.assert_v9_original()


    def test_REAL_UPGRADE_no_explicit_owner_Ed25519_approval_refused_before_new_stack(self):
        args=self.make_installed_original("upgrade")
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args,sign_approval=False)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assertFalse((self.root/"one-use-portainer").exists())
        self.assert_v9_original()

    def test_REAL_UPGRADE_foreign_external_signer_cannot_approve_original_release(self):
        args=self.make_installed_original("upgrade")
        self.independent_operator_approval(signer=Ed25519PrivateKey.generate())
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args,sign_approval=False)
        self.assertFalse((self.root/"one-use-portainer").exists())
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assert_v9_original()

    def test_REAL_UPGRADE_operator_consent_for_different_TLS_CA_denied_before_creation(self):
        args=self.make_installed_original("upgrade")
        different_ca,_=_issue_server_cert(self.root,"-unapproved-CA")
        self.independent_operator_approval(cert=different_ca)
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args,sign_approval=False)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assertFalse((self.root/"one-use-portainer").exists())
        self.assert_v9_original()

    def test_REAL_UPGRADE_operator_consent_to_different_source_signed_candidate_denied(self):
        args=self.make_installed_original("upgrade")
        self.independent_operator_approval(
            modified_claim={"candidate_immutable_compose_sha256":"b"*64},
        )
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args,sign_approval=False)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assert_v9_original()

    def test_REAL_UPGRADE_operator_consent_signed_for_another_one_use_job_denied(self):
        args=self.make_installed_original("upgrade")
        elsewhere=self.root.parent/"postmaster-v10-portainer-ci-unrelated"
        self.independent_operator_approval(
            modified_claim={"one_use_job_name":elsewhere.name},
        )
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args,sign_approval=False)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assert_v9_original()

    def test_REAL_UPGRADE_release_publisher_signer_cannot_self_approve_Portainer(self):
        args=self.make_installed_original("upgrade")
        # A published OCI signature is NOT operator approval even when
        # the same legitimate Ed25519 key signs the synthetic consent.
        self.approver=self.owner.tar.signer
        self.public_file.write_bytes(self.owner.tar.public)
        self.public_file.chmod(0o600)
        self.operator_pin=hashlib.sha256(self.owner.tar.public).hexdigest()
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assertFalse((self.root/"one-use-portainer").exists())
        self.assert_v9_original()

    def test_REAL_UPGRADE_operator_public_key_pin_replacement_is_denied(self):
        args=self.make_installed_original("upgrade")
        self.operator_pin="0"*64
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.rehearse(args)
        self.assertNotIn("POST",[x[0] for x in self.server.requests])
        self.assert_v9_original()

    def test_REAL_UPGRADE_original_Portainer_v9_env_changed_after_operator_signed_preview_refused(self):
        args=self.make_installed_original("upgrade")
        self.independent_operator_approval()
        previous=self.server.legacy["Env"][0]["value"]
        try:
            self.server.legacy["Env"][0]["value"]="simulated-external-drift"
            with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
                self.rehearse(args,sign_approval=False)
            self.assertNotIn("POST",[x[0] for x in self.server.requests])
        finally:
            self.server.legacy["Env"][0]["value"]=previous
        self.assert_v9_original()


if __name__=="__main__":
    unittest.main()
