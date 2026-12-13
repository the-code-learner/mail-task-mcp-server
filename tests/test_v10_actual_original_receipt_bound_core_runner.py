"""ACTUAL first-party nine-service OCI signed/HMAC receipt -> live Core/Rust.

No mocked first-party source, original nine-service migration, Ed25519
signer, physical OCI layout TAR, Compose bytes, SMTP WAL, source-derived
Core/Runner, Linux PID, signed TLS or hosted MCP request.

The original v9 DATA+CODE backup/rollback is disposable. Docker networking,
Portainer, real user volumes, provider SMTP/IMAP, privileged deployment and
automatic recovery are NEVER available to these cases.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import unittest

import httpx

from test_v10_actual_original_single_host_core_runner_boot import (
    RealOriginalSingleHostCompositeCoreRunnerBootTests,
)
from test_v10_signed_image_archive_binding import (
    RealSignedImageArchivePairTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_single_offline_handoff_bundle import (
    V10OriginalSingleOfflineHandoffDenied,
    attest_v10_preexisting_completed_original_offline_install_by_host,
    verify_v10_one_use_signed_offline_handoff_bundle,
)
from v10_original_signed_install_live_host_admission import (
    OriginalV10SignedInstalledHostDenied,
    admit_original_v10_signed_installed_host_by_host,
)
from v10_original_receipt_bound_core_runner_host import (
    V10OriginalReceiptBoundCoreRunnerDenied,
    admit_preexisting_original_v10_receipt_bound_core_runner_by_host,
)

class RealOriginalReceiptBoundLiveCoreRustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalSingleHostCompositeCoreRunnerBootTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_OPERATOR_CI_ONLY")!="1"
            or {n for _,n in socket.if_nameindex()}!={"lo"}
        ):
            self.fail("real source-built UID65532 networkless original OCI mandatory")
        base=RealOriginalSingleHostCompositeCoreRunnerBootTests(
            "test_exact_host_only_original_first_boot_then_two_real_HTTPS_Rust_service_generations_and_safe_v9"
        )
        self.addCleanup(base.doCleanups)
        base.setUp()
        self.base=base
        tar=RealSignedImageArchivePairTests(
            "test_real_signed_oci_manifest_and_whole_tar_both_bound"
        )
        self.addCleanup(tar.doCleanups)
        tar.setUp()
        tar.archive.chmod(0o600)
        self.tar=tar
        self.original=base.fixture.original.stage
        self.stage=self.original.original
        self.preview=self.original.signed.inputs("upgrade")
        self.preview.update({
            "owner_release_policy":tar.policy,
            "signed_release_manifest":tar.manifest,
            "detached_release_signature":tar.signature,
            "archive_path":tar.archive,
            "expected_archive_sha256":tar.archive_sha,
            "host_evidence_key":os.urandom(32),
        })
        self.assertNotEqual(
            self.preview["host_evidence_key"],self.stage["admission_host_key"],
        )
        self.source_sha="a"*40
        self.planned=self.preview["proposed_new_volume_names"]
        tmp=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-original-receipt-bound-live-",
        )
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.root.chmod(0o700)
        self.compose=self.root/"one-receipt-bound-runtime.yml"
        self.receipt=self.root/"one-owner-hmac.json"
        self.args=dict(
            preview_parameters=self.preview,
            offline_install_parameters=self.stage,
            planned_new_volume_names=self.planned,
            output_compose=self.compose,
            output_receipt=self.receipt,
            explicit_offline_preproduction_only=True,
        )
        self.source_before=self.base.fixture.original.file_store.prove_migrated_original_source()

    def unchanged(self):
        self.assertEqual(
            self.source_before,
            self.base.fixture.original.file_store.prove_migrated_original_source(),
        )
        self.original.signed.base.assert_original_untouched()

    def attest(self):
        result=attest_v10_preexisting_completed_original_offline_install_by_host(
            **self.args,
        )
        self.assertEqual(result["mode"],"upgrade")
        self.assertTrue(result["original_v9_rollback_verified"])
        self.assertTrue(result["signed_actual_OCI_leaf_and_full_archive_verified"])
        self.assertTrue(result["one_use_offline_first_party_install"])
        self.assertEqual(result["original_pending_mail_in_core_full_WAL_held"],1)
        self.assertFalse(result["live_cutover_authorized"])
        self.assertFalse(result["production_ready"])
        return result

    def bind(self,*,preview=None,stage=None,signed_preview=None):
        preview=self.preview if preview is None else preview
        stage=self.stage if stage is None else stage
        signed=admit_original_v10_signed_installed_host_by_host(
            host=self.base.first,
            preview_parameters=self.preview if signed_preview is None else signed_preview,
            offline_install_parameters=self.stage,
            expected_source_commit=self.source_sha,
            explicit_development_opt_in=True,
        )
        return admit_preexisting_original_v10_receipt_bound_core_runner_by_host(
            host=signed,preview_parameters=preview,
            offline_install_parameters=stage,
            planned_new_volume_names=self.planned,
            output_compose=self.compose,output_receipt=self.receipt,
            expected_source_commit=self.source_sha,
            explicit_preproduction_only=True,
        )

    def test_existing_original_installer_is_attested_only_once_no_replay(self):
        first=self.attest()
        self.assertEqual(
            first,verify_v10_one_use_signed_offline_handoff_bundle(
                **self.args,
            ),
        )
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            attest_v10_preexisting_completed_original_offline_install_by_host(
                **self.args,
            )
        self.assertTrue(self.compose.is_file())
        self.assertTrue(self.receipt.is_file())
        self.assertEqual(self.compose.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.receipt.stat().st_mode & 0o777,0o600)
        self.unchanged()

    def test_real_signed_hmac_bound_live_core_rust_mcp_tls_and_clean_stop(self):
        self.attest()
        admitted=self.bind()
        preflight=admitted.preflight_by_host()
        self.assertTrue(
            preflight["original_nine_service_HMAC_receipt_reopened_before_TLS"]
        )
        self.assertFalse(preflight["publisher_registry_provenance_verified"])
        self.assertFalse(preflight["live_cutover_authorized"])
        f=self.base.fixture
        headers={**f.headers,"Host":HOST}

        async def original_live():
            running=asyncio.create_task(admitted.serve())
            port=await asyncio.wait_for(admitted.wait_until_ready(),timeout=30)
            self.assertGreater(port,0)
            tls=ssl.create_default_context(cafile=str(self.base.ca))
            async with httpx.AsyncClient(
                verify=tls,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                tools=await client.post("/mcp",headers=headers,json={
                    "jsonrpc":"2.0","id":4201,"method":"tools/list",
                })
                self.assertEqual(tools.status_code,200,tools.text[:260])
                names={t["name"] for t in tools.json()["result"]["tools"]}
                self.assertIn("v10_core_files",names)
                self.assertIn("v10_core_projects_tasks",names)
                self.assertIn("v10_core_knowledge",names)
                self.assertIsNotNone(self.base.first.supervisor.runner_pid)
                admitted.request_shutdown_by_host("operator")
            return await asyncio.wait_for(running,timeout=30)

        result=asyncio.run(original_live())
        self.assertTrue(
            result["same_original_signed_Core_Rust_lifetime_cleanly_stopped"]
        )
        self.assertTrue(result["same_owner_private_HMAC_receipt_reverified_after_stop"])
        self.assertEqual(result["signed_original_clean_generation"],1)
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertIsNone(self.base.first.supervisor.runner_pid)
        self.unchanged()

    def test_composed_bytes_tampered_after_hmac_refuse_without_https(self):
        self.attest()
        admitted=self.bind()
        # A GOOD initial preflight is NOT an authorization token that
        # bypasses physical HMAC and OCI verification at actual serve().
        self.assertTrue(admitted.preflight_by_host()[
            "original_nine_service_HMAC_receipt_reopened_before_TLS"
        ])
        self.compose.write_bytes(self.compose.read_bytes()+b"\n")
        with self.assertRaises(V10OriginalReceiptBoundCoreRunnerDenied):
            asyncio.run(admitted.serve())
        self.assertEqual(self.base.first.service.phase,"unstarted")
        self.assertIsNone(self.base.first.supervisor.runner_pid)
        self.unchanged()

    def test_hmac_or_detached_signed_manifest_change_refuses_before_service(self):
        self.attest()
        wrong={**self.preview,"host_evidence_key":os.urandom(32)}
        with self.assertRaises(V10OriginalReceiptBoundCoreRunnerDenied):
            # The signed Core host is deliberately also bound to the
            # wrong claimed key, so denial MUST happen at actual HMAC
            # receipt revalidation, not just at a differing dict.
            self.bind(preview=wrong,signed_preview=wrong)
        signed_change={
            **self.preview,
            "detached_release_signature":b"0"*64,
        }
        with self.assertRaises(OriginalV10SignedInstalledHostDenied):
            self.bind(preview=signed_change,signed_preview=signed_change)
        self.assertEqual(self.base.first.service.phase,"unstarted")
        self.assertIsNone(self.base.first.supervisor.runner_pid)
        self.unchanged()

    def test_unrelated_completed_original_job_or_missing_receipt_not_authority(self):
        self.attest()
        with self.assertRaises(V10OriginalReceiptBoundCoreRunnerDenied):
            self.bind(stage={**self.stage,"job_id":"unrelated-full-install"})
        self.receipt.unlink()
        with self.assertRaises(V10OriginalReceiptBoundCoreRunnerDenied):
            self.bind()
        self.assertEqual(self.base.first.service.phase,"unstarted")
        self.unchanged()


if __name__=="__main__":
    unittest.main()
