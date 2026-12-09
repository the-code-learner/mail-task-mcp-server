"""CI-only signed ELF linkage proof on actually compiled Rust/C source OCI.

No execution of Rust code beyond separate existing refusal-smoke checks.
All artifacts private, disposable, source-commit exact; no v9 data access,
Docker, Portainer, mail, migrations, production release or registry.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import subprocess
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from v10_actual_core_runner_dev_oci import (
    _ATTEST_DOMAIN,_json,package_actual_core_runner_dev_oci,
)
from v10_original_native_elf_linkage_gate import (
    _DOMAIN,V10NativeLinkageDenied,
    create_original_native_linkage_receipt,audit_original_native_linkage_receipt,
)

_RUNNER=os.environ.get("POSTMASTER_V10_DEV_REAL_RUNNER_ELF","")
_LAUNCHER=os.environ.get("POSTMASTER_V10_DEV_NATIVE_LAUNCHER_ELF","")


@unittest.skipUnless(
    _RUNNER and _LAUNCHER and os.name=="posix" and os.geteuid()!=0,
    "only independent real compiled Rust/C original Git source CI integration",
)
class RealOriginalRustNativeELFLinkageIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory(prefix="v10-real-native-linkage-")
        cls.addClassCleanup(temp.cleanup)
        cls.root=Path(temp.name).resolve()
        cls.repo=Path(__file__).resolve().parents[1]
        cls.runner=Path(_RUNNER).resolve(strict=True)
        cls.launcher=Path(_LAUNCHER).resolve(strict=True)
        cls.commit=subprocess.check_output(
            ["git","-C",str(cls.repo),"rev-parse","HEAD"],text=True,timeout=10).strip()
        cls.layout=cls.root/"original-actual-source"
        cls.original=package_actual_core_runner_dev_oci(
            repo=cls.repo,source_commit=cls.commit,
            runner_elf=cls.runner,launcher_elf=cls.launcher,
            output=cls.layout,explicit_development_opt_in=True)
        cls.key=Ed25519PrivateKey.generate()
        cls.public=cls.key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        cls.baseline_attestation=_json({
            "kind":"postmaster.v10.preproduction.actual-first-party-sources.v1",
            "epoch":1,"source_commit":cls.commit,
            "oci_manifest_sha256":cls.original["oci_manifest_sha256"],
            "runner_sha256":hashlib.sha256(cls.runner.read_bytes()).hexdigest(),
            "launcher_sha256":hashlib.sha256(cls.launcher.read_bytes()).hexdigest(),
            "original_v9_manifest_sha256":None,
            "synthetic_only":True,"production_ready":False,
            "live_cutover_authorized":False,
        })
        cls.baseline_signature=cls.key.sign(_ATTEST_DOMAIN+cls.baseline_attestation)
        cls.receipt=create_original_native_linkage_receipt(
            **cls.inputs())
        cls.signature=cls.key.sign(_DOMAIN+cls.receipt)

    @classmethod
    def inputs(cls):
        return {
            "repo":cls.repo,"source_commit":cls.commit,
            "first_party_layout":cls.layout,
            "first_party_manifest":cls.original["oci_manifest_sha256"],
            "runner_elf":cls.runner,"launcher_elf":cls.launcher,
            "baseline_attestation":cls.baseline_attestation,
            "baseline_signature":cls.baseline_signature,
            "independent_trusted_key":cls.public,
            "independent_trusted_key_sha256":hashlib.sha256(cls.public).hexdigest(),
            "original_v9_manifest":None,
            "min_epoch":1,
            "explicit_development_opt_in":True,
        }

    @classmethod
    def verify(cls,**overrides):
        params=cls.inputs()
        params.update(overrides)
        signed=params.pop("signed_receipt",cls.receipt)
        signature=params.pop("signature",cls.signature)
        return audit_original_native_linkage_receipt(
            signed_receipt=signed,signature=signature,
            **params)

    def test_actual_rust_wasmtime_and_kernel_launcher_original_sonames(self):
        result=self.verify()
        self.assertIn("libc.so.6",result["runner_needed_sonames"])
        self.assertIn("libc.so.6",result["launcher_needed_sonames"])
        self.assertTrue(result["signed_native_elf_abi_receipt_verified"])
        self.assertTrue(result["native_dynamic_dependency_names_source_verified"])
        for key in ("production_libraries_byte_closure_verified",
                    "container_base_image_verified",
                    "oci_image_can_execute","production_ready",
                    "live_cutover_authorized"):
            self.assertFalse(result[key],key)

    def test_actual_original_native_receipt_reproducible_across_readonly_scans(self):
        second=create_original_native_linkage_receipt(**self.inputs())
        self.assertEqual(self.receipt,second)

    def test_original_real_linkage_signature_cannot_be_substituted(self):
        with self.assertRaises(V10NativeLinkageDenied):
            self.verify(signature=b"\x00"*64)
        with self.assertRaises(V10NativeLinkageDenied):
            self.verify(signed_receipt=self.receipt+b"unsigned")

    def test_source_pinning_and_public_key_sha_fails_closed(self):
        with self.assertRaises(V10NativeLinkageDenied):
            self.verify(source_commit="1"*40)
        with self.assertRaises(V10NativeLinkageDenied):
            self.verify(independent_trusted_key_sha256="0"*64)

    def test_replay_epoch_and_original_backup_identity_denied(self):
        with self.assertRaises(V10NativeLinkageDenied):
            self.verify(min_epoch=2)
        with self.assertRaises(V10NativeLinkageDenied):
            self.verify(original_v9_manifest="0"*64)

    def test_original_C_or_Rust_binary_replacement_no_longer_signed(self):
        # The exact signed ABI is bound to the exact original Rust/C payload.
        fake=self.root/"wrong-original-runner"
        fake.write_bytes(self.runner.read_bytes()+b"changed-since-original-signing")
        fake.chmod(0o500)
        with self.assertRaises(V10NativeLinkageDenied):
            self.verify(runner_elf=fake)


if __name__=="__main__":
    unittest.main()
