"""Real Docker-saved SOURCE-BUILT OCI -> one-use ORIGINAL DATA+CODE v10 handoff.

Unlike the tiny OCI fixture, this reads the ACTUAL source-built Docker-save
image already exported and audited by the parent Actions job. The entire
immutable TAR, primary OCI manifest, Core/Rust image config, original nine
v9 service stores and both install modes meet in the SAME operator call.

The parent owns a disposable private TAR and independently exports source
SHA, whole TAR SHA and auditor-discovered executable OCI leaf. This test
signs only an EPHEMERAL CI manifest in memory; no release publisher or
production signing key, Docker socket, SMTP, Portainer or user volumes.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from test_v10_actual_original_operator_single_handoff_bundle import (
    RealOriginalSingleSignedOperatorHandoffTests,
)
from v10_single_offline_handoff_bundle import (
    V10OriginalSingleOfflineHandoffDenied,
    assemble_v10_one_use_signed_offline_handoff_bundle,
    verify_v10_one_use_signed_offline_handoff_bundle,
)

_IMAGE_REPO = "registry.example.invalid/postmaster-v10"
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ARCHIVE = Path("/mnt/v10-real-source-oci/image.oci.tar")


class RealExportedSourceImageOriginalV9OperatorTests(unittest.TestCase):
    def setUp(self):
        # This is not a general-purpose test runner: it must fail outside
        # the source-built UID65532 Docker process, with real OCI TAR input.
        if (
            os.name != "posix" or os.geteuid() != 65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_REAL_IMAGE_ARCHIVE")
                != str(_ARCHIVE)
        ):
            self.fail("real source-built UID65532 CI image and TAR required")
        self.source = os.environ.get("POSTMASTER_V10_REAL_IMAGE_SOURCE", "")
        self.sha = os.environ.get("POSTMASTER_V10_REAL_IMAGE_SHA256", "")
        self.leaf = os.environ.get("POSTMASTER_V10_REAL_IMAGE_LEAF", "")
        if (
            _HEX40.fullmatch(self.source) is None
            or _HEX64.fullmatch(self.sha) is None
            or _HEX64.fullmatch(self.leaf) is None
        ):
            self.fail("independently measured image/source digests required")
        parent = _ARCHIVE.parent
        if (
            parent.is_symlink() or not parent.is_dir()
            or parent.resolve(strict=True) != parent
            or parent.lstat().st_uid != 65532
            or stat.S_IMODE(parent.lstat().st_mode) != 0o700
            or _ARCHIVE.is_symlink() or not _ARCHIVE.is_file()
            or _ARCHIVE.lstat().st_uid != 65532
            or stat.S_IMODE(_ARCHIVE.lstat().st_mode) != 0o600
            or _ARCHIVE.lstat().st_nlink != 1
        ):
            self.fail("owner-private non-aliased read-only OCI bind required")
        # Reuse the real original nine-service upgrade/rollback fixture.
        # Its tiny OCI fixture is REPLACED, not accepted as image evidence.
        fixture = RealOriginalSingleSignedOperatorHandoffTests(
            "test_real_v9_nine_service_complete_upgrade_and_signed_OCI_to_one_YAML"
        )
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.signer = Ed25519PrivateKey.generate()
        pub = self.signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        fixture.tar.archive = _ARCHIVE
        fixture.tar.archive_sha = self.sha
        fixture.tar.oci_digest = self.leaf
        fixture.tar.policy = OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=pub,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_IMAGE_REPO,
            channel="beta",
            sequence_floor=0,
        )
        fixture.tar.manifest = self._manifest(self.leaf)
        fixture.tar.signature = self.signer.sign(fixture.tar.manifest)

    def _manifest(self, leaf: str) -> bytes:
        return make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.1", channel="beta",
            source_commit=self.source, sequence=1,
            image_repository=_IMAGE_REPO,
            oci_sha256=leaf, archive_sha256=self.sha,
        )

    def _args(self, mode: str) -> dict:
        args = self.fixture.call_args(mode)
        # Unlike the fixture's "a"*40, these bytes identify the actual
        # independently checked-out commit built into the exported image.
        args["preview_parameters"]["expected_source_commit"] = self.source
        self.assertEqual(args["preview_parameters"]["archive_path"], _ARCHIVE)
        return args

    def _check(self, mode: str) -> None:
        args = self._args(mode)
        row = assemble_v10_one_use_signed_offline_handoff_bundle(**args)
        self.assertEqual(row, verify_v10_one_use_signed_offline_handoff_bundle(**args))
        self.assertEqual(row["source_commit"], self.source)
        self.assertEqual(row["archive_sha256"], self.sha)
        self.assertEqual(row["immutable_signed_OCI_image_ref"],
                         _IMAGE_REPO + "@sha256:" + self.leaf)
        self.assertEqual(row["mode"], mode)
        self.assertTrue(row["signed_actual_OCI_leaf_and_full_archive_verified"])
        self.assertFalse(row["publisher_registry_provenance_verified"])
        self.assertFalse(row["actual_Core_Rust_lifetime_started"])
        self.assertFalse(row["operator_v9_restart_and_global_writer_fence_proved"])
        self.assertFalse(row["production_ready"])
        self.assertFalse(row["live_cutover_authorized"])
        compose = json.loads(self.fixture.compose.read_bytes())
        roles = {"core", "offline-migration"} if mode == "upgrade" else {"core"}
        self.assertEqual(set(compose["services"]), roles)
        for service in compose["services"].values():
            self.assertEqual(service["image"], _IMAGE_REPO + "@sha256:" + self.leaf)
            self.assertEqual(service["network_mode"], "none")
            self.assertEqual(service["user"], "65532:65532")
            self.assertEqual(service["restart"], "no")
            self.assertTrue(service["read_only"])
            self.assertEqual(service["command"], [])
        self.assertEqual(
            compose["x-postmaster-deployment"]["source_commit"], self.source
        )
        self.assertFalse(
            compose["x-postmaster-deployment"]["live_cutover_authorized"]
        )
        self.fixture.base.assert_original_untouched()

    def test_real_built_oci_original_nine_service_upgrade_and_rollback(self):
        self._check("upgrade")
        self.assertEqual(
            json.loads(self.fixture.receipt.read_bytes())[
                "original_pending_mail_in_core_full_WAL_held"
            ], 1
        )

    def test_real_built_oci_true_first_install_without_original_v9(self):
        self._check("fresh")
        self.assertEqual(
            json.loads(self.fixture.receipt.read_bytes())[
                "original_pending_mail_in_core_full_WAL_held"
            ], 0
        )

    def test_real_built_oci_validly_signed_wrong_leaf_refused_before_stage(self):
        args = self._args("upgrade")
        wrong_leaf = "0"*64 if self.leaf != "0"*64 else "f"*64
        forged = self._manifest(wrong_leaf)
        args["preview_parameters"]["signed_release_manifest"] = forged
        args["preview_parameters"]["detached_release_signature"] = (
            self.signer.sign(forged)
        )
        with self.assertRaises(V10OriginalSingleOfflineHandoffDenied):
            assemble_v10_one_use_signed_offline_handoff_bundle(**args)
        self.assertFalse(self.fixture.compose.exists())
        self.assertFalse(self.fixture.receipt.exists())
        self.assertFalse(
            (self.fixture.base.workspace / "one-handoff-upgrade").exists()
        )
        self.fixture.base.assert_original_untouched()


    def test_real_built_source_image_enters_owner_private_cli_to_upgrade(self):
        # The SAME physical exported OCI TAR, original pinned Git source,
        # nine-service DATA+CODE backup and live generated signing fixture
        # must also work through a separate executable operator PROCESS.
        # This is not a second installer, mock archive or a shell Docker
        # command; the CLI itself never has the Docker socket.
        from test_v10_actual_operator_intent_cli import (
            RealOwnerPrivateOriginalInstallCLITests,
        )

        cli = RealOwnerPrivateOriginalInstallCLITests(
            "test_complete_real_original_nine_service_upgrade_via_external_cli"
        )
        cli.fixture = self.fixture
        cli.root = self.fixture.root / "real-exported-oci-private-cli"
        cli.root.mkdir(mode=0o700)
        cli.intent = cli.root / "source-built-image-operator-intent.json"
        cli.trust_root = self.fixture.root / "original-real-image-trust-root"
        cli.trust_root.mkdir(mode=0o700)
        cli.trusted_key = cli.trust_root / "independent-ed25519-owner-pubkey"
        intent = cli.construct("upgrade")
        intent["source"]["commit"] = self.source
        cli.write_intent(intent)
        cli.assert_ok("assemble", "upgrade")
        cli.assert_ok("verify", "upgrade")
        record = json.loads(self.fixture.receipt.read_bytes())
        self.assertEqual(record["archive_sha256"], self.sha)
        self.assertEqual(record["source_commit"], self.source)
        self.assertEqual(
            record["immutable_signed_OCI_image_ref"],
            _IMAGE_REPO + "@sha256:" + self.leaf,
        )
        self.assertEqual(record["original_pending_mail_in_core_full_WAL_held"], 1)
        self.assertTrue(record["original_v9_rollback_verified"])
        self.assertFalse(record["actual_Core_Rust_lifetime_started"])
        self.assertFalse(record["production_ready"])
        self.assertFalse(record["live_cutover_authorized"])
        self.fixture.base.assert_original_untouched()


    def test_real_signed_oci_rootfs_bytes_equal_original_executing_Core_and_Rust(self):
        # The already audited and signed full original Docker-save OCI TAR
        # must contain EXACTLY the native Wasmtime binary and all selected
        # Python admission modules loaded by this real source-built guest.
        # Neither the immutable tag nor a separately built "same-version"
        # probe counts as executable provenance.
        from v10_original_oci_rootfs_runtime_binding import (
            prove_actual_signed_image_matches_running_core_and_rust,
        )
        result = prove_actual_signed_image_matches_running_core_and_rust(
            archive=_ARCHIVE,
            expected_archive_sha256=self.sha,
            expected_source_sha=self.source,
            expected_runnable_oci_manifest_sha256=self.leaf,
            explicit_preproduction_only=True,
        )
        self.assertEqual(result["source_commit"], self.source)
        self.assertEqual(result["signed_archive_sha256"], self.sha)
        self.assertEqual(result["verified_runnable_oci_leaf_sha256"], self.leaf)
        for key in (
            "original_real_rust_wasmtime_binary_matches_signed_image",
            "linux_fence_binary_matches_signed_image",
            "runtime_entrypoint_and_source_commit_match_signed_image",
            "original_signed_core_and_both_install_modes_source_match_signed_image",
            "rootfs_link_whiteout_and_overlay_aliases_refused",
        ):
            self.assertIs(result[key],True,key)
        self.assertEqual(result["runtime_identical_file_count"],8)
        self.assertFalse(result["publisher_registry_provenance_verified"])
        self.assertFalse(result["real_v9_global_writer_fence_proved"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])


    def test_REAL_source_built_OCI_HMAC_receipt_ACTUALLY_starts_original_Core_Rust_MCP(self):
        # The SAME physically exported Git-source OCI TAR/leaf is now
        # required, not just for original offline installation, but for
        # the real FIRST-PARTY signed owner host's actual HTTPS/MCP
        # service with a kernel-pinned compiled Rust/Wasmtime child.
        # The original one-use v9 DATA+CODE stage is independently
        # completed and immutable before the HMAC attestation, and it
        # is re-opened AFTER the actual clean Core+Rust host stop.
        from test_v10_actual_original_receipt_bound_core_runner import (
            RealOriginalReceiptBoundLiveCoreRustTests,
        )
        RealOriginalReceiptBoundLiveCoreRustTests.setUpClass()
        original = RealOriginalReceiptBoundLiveCoreRustTests(
            "test_real_signed_hmac_bound_live_core_rust_mcp_tls_and_clean_stop"
        )
        self.addCleanup(original.doCleanups)
        original.setUp()
        # Real archive from outside this OCI. Its independent pinned
        # source SHA, full TAR SHA, runnable OCI manifest digest and
        # ephemeral Ed25519 test root have already been source-audited
        # by the SAME Docker export step. Never reuse the tiny fixture.
        original.preview.update({
            "expected_source_commit": self.source,
            "owner_release_policy": self.fixture.tar.policy,
            "signed_release_manifest": self.fixture.tar.manifest,
            "detached_release_signature": self.fixture.tar.signature,
            "archive_path": _ARCHIVE,
            "expected_archive_sha256": self.sha,
        })
        original.source_sha = self.source
        original.test_real_signed_hmac_bound_live_core_rust_mcp_tls_and_clean_stop()
        receipt = json.loads(original.receipt.read_bytes())
        self.assertEqual(receipt["source_commit"], self.source)
        self.assertEqual(receipt["archive_sha256"], self.sha)
        self.assertEqual(
            receipt["immutable_signed_OCI_image_ref"],
            _IMAGE_REPO + "@sha256:" + self.leaf,
        )
        self.assertTrue(receipt["original_v9_rollback_verified"])
        self.assertEqual(receipt["original_pending_mail_in_core_full_WAL_held"],1)
        self.assertFalse(receipt["actual_Core_Rust_lifetime_started"])
        self.assertFalse(receipt["live_cutover_authorized"])
        original.unchanged()


    def test_REAL_externally_exported_signed_OCI_fresh_HMAC_ACTIVATES_native_Core_Rust(self):
        # The SAME physical independently measured SOURCE-BUILT OCI TAR,
        # runnable OCI SHA and original Git SHA must attest both the
        # source-free first install and the actual running first-party
        # native fresh Core / compiled Rust TLS service; two unrelated
        # green disposable fixture receipts are insufficient.
        from test_v10_actual_both_modes_receipt_bound_core_rust import (
            RealBothModesSignedOperatorReceiptHostTests,
        )
        RealBothModesSignedOperatorReceiptHostTests.setUpClass()
        fresh = RealBothModesSignedOperatorReceiptHostTests(
            "test_REAL_fresh_one_signed_receipt_to_core_rust_HTTPS_MCP_clean_HEAD"
        )
        self.addCleanup(fresh.doCleanups)
        fresh.setUp()
        fresh.fresh.preview.update({
            "expected_source_commit": self.source,
            "owner_release_policy": self.fixture.tar.policy,
            "signed_release_manifest": self.fixture.tar.manifest,
            "detached_release_signature": self.fixture.tar.signature,
            "archive_path": _ARCHIVE,
            "expected_archive_sha256": self.sha,
        })
        fresh.source_commit = self.source
        fresh.test_REAL_fresh_one_signed_receipt_to_core_rust_HTTPS_MCP_clean_HEAD()
        record=json.loads(fresh.receipt.read_bytes())
        self.assertEqual(record["mode"],"fresh")
        self.assertEqual(record["source_commit"],self.source)
        self.assertEqual(record["archive_sha256"],self.sha)
        self.assertEqual(
            record["immutable_signed_OCI_image_ref"],
            _IMAGE_REPO+"@sha256:"+self.leaf,
        )
        self.assertEqual(record["original_pending_mail_in_core_full_WAL_held"],0)
        self.assertFalse(record["original_nine_service_source_migrated"])
        self.assertFalse(record["original_v9_rollback_verified"])
        self.assertFalse(record["production_ready"])
        self.assertFalse(record["live_cutover_authorized"])
        fresh.unchanged()


    def _exercise_packaged_owner_core_role(self,mode):
        import signal
        import ssl
        import subprocess
        import sys
        import httpx
        from test_v10_actual_owner_file_core_activation import RealOwnerFileCoreActivationTests
        from test_v10_core_mcp_asgi_real_sdk import HOST
        owner=RealOwnerFileCoreActivationTests(
            "test_REAL_fresh_cli_independent_exec_TLS_signal_and_clean_HEAD")
        owner.setUpClass()
        self.addCleanup(owner.doCleanups)
        real_image={
            "expected_source_commit":self.source,
            "owner_release_policy":self.fixture.tar.policy,
            "signed_release_manifest":self.fixture.tar.manifest,
            "detached_release_signature":self.fixture.tar.signature,
            "archive_path":_ARCHIVE,
            "expected_archive_sha256":self.sha,
        }
        if mode=="fresh":
            f,files,root,direct,approval=owner._fresh_cli_material(real_image=real_image)
            ca=f.ca
            headers=f.fresh.sdk.headers
            unchanged=f.unchanged
        else:
            original,sdk,ca,files,direct,approval=owner._upgrade_cli_material(real_image=real_image)
            root=files.workspace
            headers=sdk.headers
            unchanged=original.base.assert_original_untouched
        env={**os.environ,"PYTHONPATH":"/opt/postmaster/operator:/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci"}
        entry=[sys.executable,"/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py","--core",mode]
        flags=direct[4:]
        def call(action,extra=(),*,ok=True):
            result=subprocess.run(entry+[action]+flags+list(extra),stdin=subprocess.DEVNULL,
                                  capture_output=True,timeout=300,close_fds=True,env=env)
            if not ok:
                self.assertEqual(result.returncode,71)
                self.assertEqual(result.stdout,b"")
                return None
            self.assertEqual(result.returncode,0)
            return json.loads(result.stdout)
        # A previous valid host-only signature is not authorization for
        # the baked Core role. No profile SQL or consumption on refusal.
        old=files.claim
        claim=call("preview")
        self.assertTrue(claim["packaged_owner_runtime_image_bytes_verified"])
        self.assertEqual(claim["packaged_owner_runtime_OCI_leaf_sha256"],self.leaf)
        self.assertEqual(claim["source_commit"],self.source)
        self.assertNotEqual(old,claim)
        call("serve",approval,ok=False)
        self.assertEqual(list(files.ledger.iterdir()),[])
        self.assertEqual(list(files.profile_state.iterdir()),[])
        files.claim=claim
        files.sign()
        proc,port=owner._fresh_cli_ready(entry+["serve"]+flags+approval,env=env,
                                         readiness_timeout=300)
        with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)),trust_env=False,
                          base_url=f"https://127.0.0.1:{port}",timeout=30) as client:
            response=client.post("/mcp",headers={**headers,"Host":HOST},json={
                "jsonrpc":"2.0","id":5371,"method":"tools/list",
            })
            self.assertEqual(response.status_code,200)
            self.assertIn("v10_core_knowledge",response.text)
        proc.send_signal(signal.SIGTERM)
        stdout,_=proc.communicate(timeout=300)
        self.assertEqual(proc.returncode,0)
        clean=json.loads(stdout)
        self.assertEqual(clean["event"],"clean_stop")
        self.assertTrue(clean["packaged_owner_runtime_image_bytes_verified"])
        self.assertTrue(clean["first_party_profile_clean_state_verified"])
        self.assertEqual(clean["install_mode"],mode)
        self.assertEqual(clean["clean_signed_generation"],1)
        self.assertFalse(clean["production_ready"])
        self.assertFalse(clean["live_cutover_authorized"])
        self.assertTrue(clean["original_held_mail_count_unchanged"])
        verify=call("verify-stopped",approval+[
            "--expected-clean-head-sha256",clean["trusted_independent_host_generation_head_sha256"],
            "--expected-clean-profile-receipt-sha256",clean["first_party_profile_clean_receipt_sha256"],
        ])
        self.assertEqual(verify["event"],"verified_stopped")
        self.assertTrue(verify["read_only_recovery_admission"])
        unchanged()

    def test_REAL_packaged_OCI_entrypoint_owner_signed_fresh_Core_role(self):
        self._exercise_packaged_owner_core_role("fresh")

    def test_REAL_packaged_OCI_entrypoint_owner_signed_upgrade_Core_role(self):
        self._exercise_packaged_owner_core_role("upgrade")


if __name__ == "__main__":
    unittest.main()
