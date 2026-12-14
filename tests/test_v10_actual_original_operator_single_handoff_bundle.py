"""TRUE original v9 DATA+CODE + actual Ed25519 OCI TAR to SINGLE operator plan.

No mock signer, OCI, original SQLite transaction, v9 source/rollback or
cryptographic SMTP WAL. Requires actual source-built networkless nonroot
OCI with the operator code injected READONLY by GitHub Actions.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from test_v10_actual_original_complete_offline_install import (
    RealOriginalCompleteOfflineInstallWorkflowTests,
)
from test_v10_signed_image_archive_binding import (
    RealSignedImageArchivePairTests,
)
from test_v10_operator_signed_staging_preview import _compose
from v10_single_offline_handoff_bundle import (
    assemble_v10_one_use_signed_offline_handoff_bundle as install,
    verify_v10_one_use_signed_offline_handoff_bundle as verify,
    V10OriginalSingleOfflineHandoffDenied,
)


class RealOriginalSingleSignedOperatorHandoffTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not Path("/opt/postmaster/bin/postmaster-plugin-runner").is_file()
            or {n for _,n in __import__("socket").if_nameindex()}!={"lo"}
        ):
            self.fail("source-built nonroot original Rust+Core OCI is mandatory")
        base=RealOriginalCompleteOfflineInstallWorkflowTests(
            "test_one_call_full_original_nine_service_upgrade_wal_restore_and_private_config"
        )
        self.addCleanup(base.doCleanups)
        base.setUp()
        self.base=base
        tar=RealSignedImageArchivePairTests(
            "test_real_signed_oci_manifest_and_whole_tar_both_bound"
        )
        self.addCleanup(tar.doCleanups)
        tar.setUp()
        # The independent tiny OCI TAR test factory is byte-accurate
        # but inherits CI's ordinary umask (often 0644). The ORIGINAL
        # host signed-stage verifier correctly demands an independently
        # owned 0600 archive. In production the owner creates it 0600;
        # the disposable fixture must preserve the same host contract.
        tar.archive.chmod(0o600)
        self.tar=tar
        d=tempfile.TemporaryDirectory(
            prefix="v10-one-signed-original-operator-bundle-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.compose=self.root/"one-signed-runtime.yml"
        self.receipt=self.root/"one-original-runtime.json"
        self.key=os.urandom(32)
        self.assertNotEqual(self.key,self.base.key)
        self.new={
            "v10_data":"v10_new_original_signed_state",
            "plugin_private":"v10_new_signed_plugin_state",
        }
        self.project="v9-disposable-original"
        self.sources={
            "mcp_data":self.project+"_mcp_data",
            "mcp_code":self.project+"_mcp_code",
            "mcp_venv":self.project+"_mcp_venv",
        }
        self.inspected=[]
        for role,name in self.sources.items():
            dest=self.root/"v9-volume-evidence"/name/"_data"
            dest.mkdir(mode=0o700,parents=True,exist_ok=False)
            self.inspected.append({
                "Name":name,"Driver":"local","Scope":"local",
                "Options":None,"Mountpoint":str(dest),
                "Labels":{
                    "com.docker.compose.project":self.project,
                    "com.docker.compose.volume":role,
                },
            })

    def preview(self,mode):
        args={
            "mode":mode,
            "expected_source_commit":"a"*40,
            "owner_release_policy":self.tar.policy,
            "signed_release_manifest":self.tar.manifest,
            "detached_release_signature":self.tar.signature,
            "archive_path":self.tar.archive,
            "expected_archive_sha256":self.tar.archive_sha,
            "normalized_compose_json":json.dumps(_compose()).encode(),
            "host_evidence_key":self.key,
        }
        if mode=="upgrade":
            args.update({
                "legacy_compose_project":self.project,
                "original_volume_names":self.sources,
                "proposed_new_volume_names":self.new,
                "original_volume_inspection":self.inspected,
            })
        return args

    def stage(self,mode):
        args={
            "workspace":self.base.workspace,
            "job_id":"one-handoff-upgrade" if mode=="upgrade"
                     else "one-handoff-fresh",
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

    def call_args(self,mode):
        return dict(
            preview_parameters=self.preview(mode),
            offline_install_parameters=self.stage(mode),
            planned_new_volume_names=self.new,
            output_compose=self.compose,
            output_receipt=self.receipt,
            explicit_offline_preproduction_only=True,
        )

    def test_real_v9_nine_service_complete_upgrade_and_signed_OCI_to_one_YAML(self):
        result=install(**self.call_args("upgrade"))
        self.assertEqual(result["mode"],"upgrade")
        self.assertTrue(result["original_nine_service_source_migrated"])
        self.assertTrue(result["original_v9_rollback_verified"])
        self.assertTrue(result["signed_actual_OCI_leaf_and_full_archive_verified"])
        self.assertEqual(result["original_pending_mail_in_core_full_WAL_held"],1)
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertFalse(result["operator_v9_restart_and_global_writer_fence_proved"])
        self.assertEqual(result,verify(**self.call_args("upgrade")))
        composed=json.loads(self.compose.read_bytes())
        self.assertEqual(set(composed["services"]),{"core","offline-migration"})
        image=self.tar.policy.image_repository+"@sha256:"+self.tar.oci_digest
        self.assertEqual(composed["services"]["core"]["image"],image)
        self.assertEqual(
            composed["services"]["offline-migration"]["entrypoint"][-1],
            "--offline-migration",
        )
        self.assertFalse(composed["x-postmaster-deployment"]["live_cutover_authorized"])
        self.assertEqual(self.receipt.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.compose.stat().st_mode & 0o777,0o600)
        self.base.assert_original_untouched()

    def test_real_first_install_no_original_v9_source_or_phantom_mail(self):
        row=install(**self.call_args("fresh"))
        self.assertEqual(row["mode"],"fresh")
        self.assertTrue(row["fresh_has_zero_original_v9_mail"])
        self.assertFalse(row["original_nine_service_source_migrated"])
        self.assertEqual(row["original_pending_mail_in_core_full_WAL_held"],0)
        self.assertFalse(row["original_v9_rollback_verified"])
        config=json.loads(self.compose.read_bytes())
        self.assertEqual(set(config["services"]),{"core"})
        self.assertEqual(set(config["volumes"]),{"new-v10-data","plugin-private"})
        self.assertEqual(row,verify(**self.call_args("fresh")))
        self.base.assert_original_untouched()

    def test_one_use_original_migration_does_not_repeat_and_receipt_stays(self):
        row=install(**self.call_args("upgrade"))
        before=self.receipt.read_bytes()
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            install(**self.call_args("upgrade"))
        self.assertEqual(self.receipt.read_bytes(),before)
        self.assertEqual(verify(**self.call_args("upgrade")),row)
        self.base.assert_original_untouched()

    def test_tampered_signed_OCI_refused_before_any_original_sqlite_stage(self):
        args=self.call_args("upgrade")
        args["preview_parameters"]["detached_release_signature"]=b"0"*64
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            install(**args)
        self.assertFalse(self.compose.exists())
        self.assertFalse(self.receipt.exists())
        self.assertFalse(
            (self.base.workspace/"one-handoff-upgrade").exists()
        )
        self.base.assert_original_untouched()

    def test_compose_tamper_or_missing_receipt_fails_closed_after_real_install(self):
        row=install(**self.call_args("upgrade"))
        self.compose.write_bytes(self.compose.read_bytes()+b"\n")
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            verify(**self.call_args("upgrade"))
        self.assertFalse(row["live_cutover_authorized"])
        self.base.assert_original_untouched()

    def test_rogue_host_HMAC_key_or_edited_receipt_denied_after_signed_source(self):
        install(**self.call_args("upgrade"))
        args=self.call_args("upgrade")
        args["preview_parameters"]["host_evidence_key"]=os.urandom(32)
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            verify(**args)
        self.base.assert_original_untouched()

    def test_fresh_mixed_with_original_source_denied_before_any_stage(self):
        args=self.call_args("fresh")
        args["offline_install_parameters"]["original_backup"]=self.base.backup
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            install(**args)
        self.assertFalse(self.receipt.exists())
        self.assertFalse(self.compose.exists())
        self.base.assert_original_untouched()


if __name__=="__main__":
    unittest.main()
