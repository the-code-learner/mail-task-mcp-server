"""REAL original nine-service upgrade/fresh stage + ephemeral signed OCI bind.

Runs only inside the reviewed networkless nonroot CPython3.12 Docker CI
image. Uses exact first-party original application, encrypted state,
full DATA+CODE one-use backup/rollback and Core SMTP FULL-WAL held import;
all package/release keys and volumes are synthetic. NO live operator data.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_v10_actual_original_complete_offline_install import (
    RealOriginalCompleteOfflineInstallWorkflowTests,
)
from test_v10_operator_signed_staging_preview import _compose
from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from v10_original_complete_offline_install_workflow import (
    complete_original_v10_offline_install,
)
from v10_operator_signed_staging_preview import (
    V10OperatorSignedStagingDenied,
    verify_original_v10_complete_install_bound_to_signed_preview,
)


class ActualOriginalOfflineInstallSignedSourceBridgeTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory nonroot real original DATA+CODE source CI only")
        self.base=RealOriginalCompleteOfflineInstallWorkflowTests(
            "test_one_call_full_original_nine_service_upgrade_wal_restore_and_private_config"
        )
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.private=self.base.workspace/"private-signed-oci"
        self.private.mkdir(mode=0o700)
        self.private.chmod(0o700)
        self.archive=self.private/"signed-synthetic-oci.tar"
        self.archive.write_bytes(b"synthetic-digest-bound-original-first-party-no-mail"*64)
        self.archive.chmod(0o600)
        self.archive_sha=hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.signer=Ed25519PrivateKey.generate()
        public=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository="registry.example.invalid/postmaster-v10",
            channel="stable",sequence_floor=5,
        )
        self.manifest=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0",channel="stable",source_commit="a"*40,sequence=6,
            image_repository="registry.example.invalid/postmaster-v10",
            oci_sha256="b"*64,archive_sha256=self.archive_sha,
        )
        self.preview_key=os.urandom(32)

    def inputs(self,mode):
        args={
            "mode":mode,"expected_source_commit":"a"*40,
            "owner_release_policy":self.policy,
            "signed_release_manifest":self.manifest,
            "detached_release_signature":self.signer.sign(self.manifest),
            "archive_path":self.archive,
            "expected_archive_sha256":self.archive_sha,
            "normalized_compose_json":json.dumps(_compose()).encode(),
            "host_evidence_key":self.preview_key,
        }
        if mode=="upgrade":
            project="v9-disposable-original"
            original={k:project+"_"+k for k in (
                "mcp_data","mcp_code","mcp_venv",
            )}
            records=[]
            for role,name in original.items():
                path=self.private/"test-docker-metadata"/name/"_data"
                path.mkdir(parents=True,exist_ok=True)
                records.append({
                    "Name":name,"Driver":"local","Scope":"local",
                    "Mountpoint":str(path),"Options":None,
                    "Labels":{
                        "com.docker.compose.project":project,
                        "com.docker.compose.volume":role,
                    },
                })
            args.update({
                "legacy_compose_project":project,
                "original_volume_names":original,
                "proposed_new_volume_names":{
                    "v10_data":"v10_disposable_source_independent",
                    "plugin_private":"v10_disposable_plugin_independent",
                },
                "original_volume_inspection":records,
            })
        return args

    def stage(self,mode):
        args={
            "workspace":self.base.workspace,
            "job_id":self.base.job if mode=="upgrade" else "signed-fresh",
            "mode":mode,
            "candidate_environment":self.base.candidate_env,
            "runtime_uid":os.geteuid(),
            "admission_host_key":self.base.key,
        }
        if mode=="upgrade":
            args.update({
                "original_backup":self.base.backup,
                "pinned_manifest_sha256":self.base.pin,
                "old_environment":self.base.old_env,
                "no_send_host_key":self.base.no_send_key,
                "adoption_host_key":self.base.adoption_key,
                "runtime_generation_sha256":self.base.generation,
                "reliability_relative":"analytics.db",
            })
        return args

    def test_real_original_nine_service_upgrade_and_smtp_held_bind_signed_source(self):
        installed=self.base.call()
        self.assertTrue(installed["original_full_v9_data_code_restore_verified"])
        archive_before=self.archive.read_bytes()
        original=self.base.original_data
        receipt=verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=self.inputs("upgrade"),
            offline_install_parameters=self.stage("upgrade"),
        )
        self.assertEqual(receipt["install_mode"],"upgrade")
        self.assertTrue(receipt["full_first_party_offline_transaction_reverified"])
        self.assertTrue(receipt["original_v9_data_code_rollback_verified"])
        self.assertTrue(receipt["original_nine_service_and_secret_admission_verified"])
        self.assertEqual(receipt["original_smtp_core_wal_jobs_held"],1)
        self.assertTrue(receipt["legacy_volume_source_identity_verified"])
        self.assertEqual(receipt["pinned_source_commit"],"a"*40)
        self.assertEqual(self.archive.read_bytes(),archive_before)
        self.assertEqual(self.base.original_data,original)
        self.base.assert_original_untouched()
        for key in ("production_ready","live_cutover_authorized",
                    "source_writers_realtime_fenced","new_signed_image_deployed",
                    "post_restart_smtp_replay_authorized",
                    "portainer_stack_replaced","full_v10_daemon_operational"):
            self.assertFalse(receipt[key])

        # Independent image byte change after first successful install
        # makes stage+release binding refuse rather than reuse a receipt.
        self.archive.write_bytes(b"tamper after original install")
        with self.assertRaises(V10OperatorSignedStagingDenied):
            verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=self.inputs("upgrade"),
                offline_install_parameters=self.stage("upgrade"),
            )
        self.base.assert_original_untouched()

    def test_real_first_install_no_old_volumes_and_no_phantom_mail(self):
        first=complete_original_v10_offline_install(
            self.base.workspace,"signed-fresh",mode="fresh",
            candidate_environment=self.base.candidate_env,
            runtime_uid=os.geteuid(),admission_host_key=self.base.key,
        )
        self.assertTrue(first["fresh_has_zero_phantom_v9_mail"])
        receipt=verify_original_v10_complete_install_bound_to_signed_preview(
            preview_parameters=self.inputs("fresh"),
            offline_install_parameters=self.stage("fresh"),
        )
        self.assertEqual(receipt["install_mode"],"fresh")
        self.assertEqual(receipt["original_smtp_core_wal_jobs_held"],0)
        self.assertTrue(receipt["fresh_has_zero_phantom_v9_mail"])
        self.assertFalse(receipt["original_v9_data_code_rollback_verified"])
        self.assertFalse(receipt["legacy_volume_source_identity_verified"])
        self.assertFalse(receipt["live_cutover_authorized"])
        self.base.assert_original_untouched()


if __name__=="__main__":
    unittest.main()
