"""CI-only actual checked-in Core Python + compiled Wasmtime Runner OCI integration.

No test invokes Docker, any existing v9 state, SMTP or a plugin.
The native Rust Runner and native Linux C launcher must already have been
compiled independently from the precise checkout Git SHA by CI. Without
those binaries, tests SKIP, never claim actual Rust integration evidence.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from v10_actual_core_runner_dev_oci import (
    _ATTEST_DOMAIN,_json,
    package_actual_core_runner_dev_oci,audit_actual_core_runner_dev_oci,
    V10ActualOCIDenied,
)

_RUNNER=os.environ.get("POSTMASTER_V10_DEV_REAL_RUNNER_ELF","")
_LAUNCHER=os.environ.get("POSTMASTER_V10_DEV_NATIVE_LAUNCHER_ELF","")


@unittest.skipUnless(
    _RUNNER and _LAUNCHER and os.name=="posix"
    and os.geteuid()!=0,
    "only independent real compiled Rust Wasmtime + C launcher CI allowed",
)
class RealGitSourceAndRealRunnerActualOCITests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-real-git-wasmtime-oci-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.repo=Path(__file__).resolve().parents[1]
        self.runner=Path(_RUNNER).resolve(strict=True)
        self.launcher=Path(_LAUNCHER).resolve(strict=True)
        self.commit=subprocess.check_output(
            ["git","-C",str(self.repo),"rev-parse","HEAD"],
            timeout=10,
        ).decode().strip()
        self.layout=self.root/"first-layout"
        self.artifact=package_actual_core_runner_dev_oci(
            repo=self.repo,source_commit=self.commit,
            runner_elf=self.runner,launcher_elf=self.launcher,
            output=self.layout,explicit_development_opt_in=True,
        )
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.backup=None
        self.sign()

    @staticmethod
    def sha(blob):
        return hashlib.sha256(blob).hexdigest()

    def sign(self):
        self.attestation=_json({
            "kind":"postmaster.v10.preproduction.actual-first-party-sources.v1",
            "epoch":1,
            "source_commit":self.commit,
            "oci_manifest_sha256":self.artifact["oci_manifest_sha256"],
            "runner_sha256":self.sha(self.runner.read_bytes()),
            "launcher_sha256":self.sha(self.launcher.read_bytes()),
            "original_v9_manifest_sha256":self.backup,
            "synthetic_only":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        })
        self.signature=self.key.sign(_ATTEST_DOMAIN+self.attestation)

    def verify(self,**kwargs):
        params={
            "repo":self.repo,"layout":self.layout,
            "independent_source_commit":self.commit,
            "independent_oci_manifest_sha256":self.artifact["oci_manifest_sha256"],
            "exact_runner_elf":self.runner,"exact_launcher_elf":self.launcher,
            "signed_attestation":self.attestation,
            "ed25519_signature":self.signature,
            "independent_trusted_public_key":self.public,
            "independent_signer_public_key_sha256":self.sha(self.public),
            "independent_original_v9_manifest_sha256":self.backup,
            "explicit_development_opt_in":True,
        }
        params.update(kwargs)
        return audit_actual_core_runner_dev_oci(**params)

    def test_exact_repository_real_core_source_wasmtime_and_kernel_executable_oci(self):
        result=self.verify()
        self.assertGreater(result["original_core_python_files"],80)
        self.assertEqual(result["original_core_python_files"],
                         self.artifact["core_source_count"])
        self.assertTrue(result["actual_first_party_source_content_verified"])
        self.assertTrue(result["reviewed_rust_cargo_source_lock_in_oci"])
        self.assertTrue(result["reviewed_python_wheel_source_lock_in_oci"])
        self.assertEqual(result["original_rust_locked_package_count"],128)
        self.assertEqual(result["original_python_locked_wheel_count"],66)
        self.assertFalse(result["registry_wheels_packaged_and_verified"])
        self.assertEqual(
            result["original_rust_cargo_lock_sha256"],
            self.sha((self.repo/"plugin-runner/Cargo.lock").read_bytes()),
        )
        self.assertEqual(
            result["original_python_wheel_lock_sha256"],
            self.sha((self.repo/"ci/v10-python-linux-cp312.lock").read_bytes()),
        )
        self.assertTrue(result["dev_signer_ed25519_verified"])
        self.assertFalse(result["independent_original_v9_backup_identity_verified"])
        self.assertEqual(
            result["original_actual_runner_sha256"],self.sha(self.runner.read_bytes()))
        self.assertEqual(
            result["original_actual_launcher_sha256"],self.sha(self.launcher.read_bytes()))
        for key in ("third_party_dependencies_locked","image_reproducibility_proven",
                    "oci_image_can_execute","production_ready",
                    "live_cutover_authorized"):
            self.assertFalse(result[key],key)

    def test_real_native_build_contents_deterministic_between_two_oci_layers(self):
        second=package_actual_core_runner_dev_oci(
            repo=self.repo,source_commit=self.commit,
            runner_elf=self.runner,launcher_elf=self.launcher,
            output=self.root/"second-layout",
            explicit_development_opt_in=True,
        )
        for field in ("oci_manifest_sha256","oci_layer_sha256",
                      "core_source_tree_sha256","first_party_spdx_sha256",
                      "runner_sha256","launcher_sha256"):
            self.assertEqual(self.artifact[field],second[field],field)

    def test_real_wasmtime_runner_refuses_implicit_user_execution(self):
        env={"PATH":"/usr/bin","LANG":"C"}
        child=subprocess.run(
            [str(self.runner)],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,timeout=5,env=env,check=False,
        )
        self.assertNotEqual(child.returncode,0)
        self.assertLess(len(child.stdout)+len(child.stderr),4096)
        self.assertTrue(self.verify()["actual_first_party_source_content_verified"])

    def test_real_native_socketless_launcher_refuses_missing_host_nonce_and_descriptors(self):
        child=subprocess.run(
            [str(self.launcher)],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,timeout=3,
            env={"PATH":"/usr/bin","LANG":"C"},check=False,
        )
        self.assertEqual(child.returncode,110)
        self.assertTrue(self.verify()["actual_first_party_source_content_verified"])

    def test_wrong_oci_manifest_or_host_signer_cannot_pass_even_after_compiled_rust(self):
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(independent_oci_manifest_sha256="0"*64)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(independent_signer_public_key_sha256="1"*64)
        self.assertTrue(self.verify()["actual_first_party_source_content_verified"])


if __name__=="__main__":
    unittest.main()
