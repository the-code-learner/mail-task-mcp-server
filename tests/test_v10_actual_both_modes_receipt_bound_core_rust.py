"""REAL HMAC signed Ed25519 OCI handoff to both first-party Core/Rust modes.

Five real UID65532 networkless OCI cases. Source-free fresh uses native
original SQLite/Knowledge/Scheduler/Files and the genuinely compiled Rust
child, not a disguised upgrade. The upgrade reuses original fully migrated
nine-service DATA+CODE and its immutable rollback; neither is deployed.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import signal
from pathlib import Path
import socket
import ssl
import tempfile
import unittest

import httpx

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from test_v10_actual_first_fresh_native_signed_core import (
    RealFirstFreshSignedCoreAcceptanceTests,
)
from test_v10_actual_original_receipt_bound_core_runner import (
    RealOriginalReceiptBoundLiveCoreRustTests,
)
from test_v10_signed_image_archive_binding import (
    RealSignedImageArchivePairTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from v10_single_offline_handoff_bundle import (
    V10OriginalSingleOfflineHandoffDenied,
    attest_v10_preexisting_completed_original_offline_install_by_host,
)
from v10_original_signed_install_live_host_admission import (
    admit_original_v10_signed_installed_host_by_host,
)
from v10_both_modes_original_host_boot import V10BothModesOriginalHost
from v10_both_modes_receipt_bound_core_runner_host import (
    V10BothModesReceiptHostDenied,
    admit_original_v10_both_modes_receipt_bound_host_by_host,
    assemble_original_v10_both_modes_receipt_bound_host_by_host,
)


class RealBothModesSignedOperatorReceiptHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealFirstFreshSignedCoreAcceptanceTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_OPERATOR_CI_ONLY")!="1"
            or {n for _,n in socket.if_nameindex()}!={"lo"}
        ):
            self.fail("real source-built UID65532 networkless OCI mandatory")
        fresh=RealFirstFreshSignedCoreAcceptanceTests(
            "test_real_native_fresh_signed_mcp_TLS_and_exact_compiled_rust_child"
        )
        self.addCleanup(fresh.doCleanups)
        fresh.setUp()
        self.fresh=fresh
        tar=RealSignedImageArchivePairTests(
            "test_real_signed_oci_manifest_and_whole_tar_both_bound"
        )
        self.addCleanup(tar.doCleanups)
        tar.setUp()
        tar.archive.chmod(0o600)
        self.tar=tar
        fresh.preview.update({
            "owner_release_policy":tar.policy,
            "signed_release_manifest":tar.manifest,
            "detached_release_signature":tar.signature,
            "archive_path":tar.archive,
            "expected_archive_sha256":tar.archive_sha,
            "host_evidence_key":os.urandom(32),
        })
        tmp=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-hmac-both-fresh-original-modes-",
        )
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.root.chmod(0o700)
        self.compose=self.root/"one-original-fresh-receipt.yml"
        self.receipt=self.root/"one-original-fresh-receipt.json"
        self.plan={
            "v10_data":"v10_first_fresh_native_source_free",
            "plugin_private":"v10_first_fresh_private_plugins",
        }
        self.source_commit="a"*40
        self.original_snapshot=fresh.signed.base.original_data
        self.verified=dict(
            preview_parameters=fresh.preview,
            offline_install_parameters=fresh.install,
            planned_new_volume_names=self.plan,
            output_compose=self.compose,
            output_receipt=self.receipt,
        )
        certdir=tempfile.TemporaryDirectory(dir="/tmp",
            prefix="v10-fresh-signed-hmac-real-tls-")
        self.addCleanup(certdir.cleanup)
        self.ca,self.cert,self.key=_make_ephemeral_tls(Path(certdir.name))
        ipc=tempfile.TemporaryDirectory(dir="/tmp",
            prefix="v10-fresh-signed-hmac-real-rust-")
        self.addCleanup(ipc.cleanup)
        outside=tempfile.TemporaryDirectory(dir="/tmp",
            prefix="v10-outside-fresh-head-hmac-")
        self.addCleanup(outside.cleanup)
        self.outside=Path(outside.name)
        self.bin=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        self.sha=hashlib.sha256(self.bin.read_bytes()).hexdigest()
        self.identity=VerifiedArtifact(
            "com.postmaster.smoke","inst_smoke123",
            hashlib.sha256(b"\0asm\r\0\x01\0").hexdigest(),
        )
        args=fresh.fresh_core_parameters()
        for key in ("preview_parameters","offline_install_parameters",
                    "expected_source_commit"):
            del args[key]
        self.core_args=args
        self.runner_args=dict(
            runner_binary=self.bin,
            expected_original_runner_sha256=self.sha,
            runner_private_directory=Path(ipc.name),
            startup_signed_wit_identity=self.identity,
            tls_cert_file=self.cert,tls_key_file=self.key,
            external_anchor_root=self.outside,
            external_anchor_host_key=os.urandom(32),
            explicit_development_opt_in=True,
        )

    def attest(self):
        record=attest_v10_preexisting_completed_original_offline_install_by_host(
            **self.verified,explicit_offline_preproduction_only=True,
        )
        self.assertEqual(record["mode"],"fresh")
        self.assertFalse(record["original_nine_service_source_migrated"])
        self.assertFalse(record["original_v9_rollback_verified"])
        self.assertTrue(record["fresh_has_zero_original_v9_mail"])
        self.assertEqual(record["original_pending_mail_in_core_full_WAL_held"],0)
        self.assertTrue(record["signed_actual_OCI_leaf_and_full_archive_verified"])
        self.assertFalse(record["live_cutover_authorized"])
        return record

    def build(self,*,preview=None,mode="fresh",runner=None):
        host=assemble_original_v10_both_modes_receipt_bound_host_by_host(
            mode=mode,
            preview_parameters=self.fresh.preview if preview is None else preview,
            offline_install_parameters=self.fresh.install,
            planned_new_volume_names=self.plan,
            output_compose=self.compose,output_receipt=self.receipt,
            expected_source_commit=self.source_commit,
            fresh_core_parameters=self.core_args,
            fresh_runner_parameters=self.runner_args if runner is None else runner,
            explicit_preproduction_only=True,
        )
        self.addCleanup(
            lambda: (
                host._host.core.close()
                if not host._host.core._closed else None
            )
        )
        return host

    def unchanged(self):
        self.assertEqual(
            self.original_snapshot,self.fresh.signed.base.original_data,
        )
        self.fresh.signed.base.assert_original_untouched()

    def test_completed_source_free_fresh_receipt_cannot_replay_or_mix_original_v9(self):
        record=self.attest()
        self.assertEqual(record["source_commit"],self.source_commit)
        self.assertEqual(record["archive_sha256"],self.tar.archive_sha)
        self.assertTrue(self.compose.is_file() and self.receipt.is_file())
        self.assertEqual(self.compose.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.receipt.stat().st_mode & 0o777,0o600)
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            self.attest()
        self.unchanged()

    def test_REAL_fresh_one_signed_receipt_to_core_rust_HTTPS_MCP_clean_HEAD(self):
        self.attest()
        admitted=self.build()
        state=admitted.preflight_by_host()
        self.assertEqual(state["install_mode"],"fresh")
        self.assertTrue(state["fresh_has_zero_original_v9_SOURCE"])
        self.assertFalse(state["upgrade_original_v9_DATA_CODE_rollback_safe"])
        self.assertFalse(state["production_ready"])
        headers={**self.fresh.sdk.headers,"Host":HOST}

        async def live():
            task=asyncio.create_task(admitted.serve_with_process_signals_by_host())
            port=await asyncio.wait_for(admitted.wait_until_ready(),timeout=30)
            self.assertIsNotNone(admitted._host.runner_pid)
            self.assertTrue(admitted._host.runtime._runner.healthy_by_host())
            verify=ssl.create_default_context(cafile=str(self.ca))
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                listed=await client.post("/mcp",headers=headers,json={
                    "jsonrpc":"2.0","id":5201,"method":"tools/list",
                })
                self.assertEqual(listed.status_code,200,listed.text[:240])
                names={t["name"] for t in listed.json()["result"]["tools"]}
                self.assertIn("v10_core_files",names)
                self.assertIn("v10_core_knowledge",names)
                self.assertIn("v10_core_projects_tasks",names)
                self.assertIn("v10_core_mail_accounts",names)
                os.kill(os.getpid(),signal.SIGTERM)
            return await asyncio.wait_for(task,timeout=30)
        saved={sig:signal.getsignal(sig) for sig in (signal.SIGTERM,signal.SIGINT)}
        result=asyncio.run(live())
        self.assertEqual(saved,{sig:signal.getsignal(sig) for sig in saved})
        self.assertTrue(result["clean_process_signal_shutdown_by_host"])
        self.assertTrue(result["original_held_mail_count_unchanged"])
        self.assertTrue(result["independent_host_generation_HEAD_sha256_verified"])
        self.assertTrue(result[
            "same_OCI_HMAC_and_original_install_reverified_after_clean_stop"
        ])
        self.assertTrue(result["actual_signed_TLS_MCP_and_compiled_Rust_one_lifetime"])
        self.assertEqual(result["install_mode"],"fresh")
        self.assertEqual(result["clean_signed_generation"],1)
        self.assertFalse(result["original_v9_rollback_preserved"])
        self.assertFalse(result["production_ready"])
        self.assertIsNone(admitted._host.runner_pid)
        self.assertTrue(admitted._host.core._closed)
        self.unchanged()

    def test_fresh_wrong_owner_HMAC_refused_before_any_native_Core(self):
        self.attest()
        wrong={**self.fresh.preview,"host_evidence_key":os.urandom(32)}
        with self.assertRaises(V10BothModesReceiptHostDenied):
            self.build(preview=wrong)
        private_core=(
            self.fresh.signed.base.workspace/
            ("fresh-first-party-native-core-"+self.fresh.install["job_id"])
        )
        self.assertFalse(private_core.exists())
        self.unchanged()

    def test_fresh_compose_tamper_after_preflight_denies_live_rust(self):
        self.attest()
        gate=self.build()
        self.assertTrue(gate.preflight_by_host()[
            "same_owner_private_OCI_signed_receipt_verified_before_TLS"
        ])
        self.compose.write_bytes(self.compose.read_bytes()+b"\n")
        with self.assertRaises(V10BothModesReceiptHostDenied):
            asyncio.run(gate.serve_with_process_signals_by_host())
        self.assertFalse(gate._started)
        self.assertIsNone(gate._host.runner_pid)
        self.unchanged()

    def test_fresh_OS_signal_before_readiness_never_returns_clean_receipt(self):
        self.attest()
        gate=self.build()
        saved={sig:signal.getsignal(sig) for sig in (signal.SIGTERM,signal.SIGINT)}

        async def interrupted():
            task=asyncio.create_task(gate.serve_with_process_signals_by_host())
            # Yield once: the outer owner has installed its signal handlers
            # and scheduled, but not yet awaited, the native startup task.
            await asyncio.sleep(0)
            self.assertNotEqual(signal.getsignal(signal.SIGTERM),saved[signal.SIGTERM])
            os.kill(os.getpid(),signal.SIGTERM)
            with self.assertRaises(V10BothModesReceiptHostDenied):
                await asyncio.wait_for(task,timeout=120)

        asyncio.run(interrupted())
        self.assertEqual(saved,{sig:signal.getsignal(sig) for sig in saved})
        self.assertIsNone(gate._host.runner_pid)
        self.unchanged()

    def test_existing_original_upgrade_still_requires_SAME_signed_OCI_HMAC(self):
        upgrade=RealOriginalReceiptBoundLiveCoreRustTests(
            "test_real_signed_hmac_bound_live_core_rust_mcp_tls_and_clean_stop"
        )
        self.addCleanup(upgrade.doCleanups)
        upgrade.setUp()
        upgrade.attest()
        signed=admit_original_v10_signed_installed_host_by_host(
            host=upgrade.base.first,
            preview_parameters=upgrade.preview,
            offline_install_parameters=upgrade.stage,
            expected_source_commit=upgrade.source_sha,
            explicit_development_opt_in=True,
        )
        original=V10BothModesOriginalHost(mode="upgrade",runtime=signed)
        gate=admit_original_v10_both_modes_receipt_bound_host_by_host(
            host=original,mode="upgrade",
            preview_parameters=upgrade.preview,
            offline_install_parameters=upgrade.stage,
            planned_new_volume_names=upgrade.planned,
            output_compose=upgrade.compose,output_receipt=upgrade.receipt,
            expected_source_commit=upgrade.source_sha,
            explicit_preproduction_only=True,
        )
        self.assertTrue(gate.preflight_by_host()[
            "upgrade_original_v9_DATA_CODE_rollback_safe"
        ])
        self.assertFalse(gate.preflight_by_host()[
            "fresh_has_zero_original_v9_SOURCE"
        ])
        headers={**upgrade.base.fixture.headers,"Host":HOST}
        async def live():
            task=asyncio.create_task(gate.serve_with_process_signals_by_host())
            port=await asyncio.wait_for(gate.wait_until_ready(),timeout=30)
            ca=ssl.create_default_context(cafile=str(upgrade.base.ca))
            async with httpx.AsyncClient(
                verify=ca,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                result=await client.post("/mcp",headers=headers,json={
                    "jsonrpc":"2.0","id":5211,"method":"tools/list",
                })
                self.assertEqual(result.status_code,200,result.text[:240])
                self.assertIn("v10_core_files",result.text)
                self.assertIsNotNone(original.runner_pid)
                os.kill(os.getpid(),signal.SIGINT)
            return await asyncio.wait_for(task,timeout=30)
        saved={sig:signal.getsignal(sig) for sig in (signal.SIGTERM,signal.SIGINT)}
        result=asyncio.run(live())
        self.assertEqual(saved,{sig:signal.getsignal(sig) for sig in saved})
        self.assertTrue(result["clean_process_signal_shutdown_by_host"])
        self.assertTrue(result["original_held_mail_count_unchanged"])
        self.assertTrue(result["independent_host_generation_HEAD_sha256_verified"])
        self.assertEqual(result["install_mode"],"upgrade")
        self.assertEqual(result["clean_signed_generation"],1)
        self.assertTrue(result["original_v9_rollback_preserved"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertIsNone(original.runner_pid)
        upgrade.unchanged()


if __name__=="__main__":
    unittest.main()
