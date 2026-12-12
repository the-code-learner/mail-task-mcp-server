"""CI original git+signed Rust/C binaries with real glibc byte-closure tests.

An ephemeral Ubuntu-runner glibc copy is *not* a pinned OS release or
production-grade rootfs. All checks remain synthetic, offline, inert and
outside customer v9 environments.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from v10_actual_core_runner_dev_oci import (
    _ATTEST_DOMAIN,_json,package_actual_core_runner_dev_oci,
)
from v10_original_native_elf_linkage_gate import (
    _DOMAIN as _ABI_DOMAIN,create_original_native_linkage_receipt,
)
from v10_native_runtime_elf_closure import (
    _DOMAIN,_LOADER_REL,_SONAME_DIR,V10NativeClosureDenied,
    create_ci_original_native_rootfs_receipt,
    audit_ci_original_native_rootfs_receipt,
)

_RUNNER=os.environ.get("POSTMASTER_V10_DEV_REAL_RUNNER_ELF","")
_LAUNCHER=os.environ.get("POSTMASTER_V10_DEV_NATIVE_LAUNCHER_ELF","")
_LIBDIR=Path("/usr/lib/x86_64-linux-gnu")


@unittest.skipUnless(
    _RUNNER and _LAUNCHER and os.name=="posix"
    and os.uname().machine=="x86_64" and os.geteuid()!=0,
    "only independent real compiled Rust/C original Git source CI integration",
)
class RealOriginalRustAndSystemLibraryClosureIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory(prefix="v10-ci-actual-glibc-abi-")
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
        cls.signer=Ed25519PrivateKey.generate()
        cls.public=cls.signer.public_key().public_bytes(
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
        cls.baseline_signature=cls.signer.sign(_ATTEST_DOMAIN+cls.baseline_attestation)
        cls.abi_receipt=create_original_native_linkage_receipt(**cls.abi_inputs())
        cls.abi_signature=cls.signer.sign(_ABI_DOMAIN+cls.abi_receipt)
        cls.rootfs=cls.root/"ephemeral-rootfs"
        (cls.rootfs/"lib/x86_64-linux-gnu").mkdir(parents=True)
        (cls.rootfs/"lib64").mkdir()
        for name in ("libc.so.6","libgcc_s.so.1","ld-linux-x86-64.so.2"):
            source=(_LIBDIR/name).resolve(strict=True)
            out=cls.rootfs/(_SONAME_DIR+"/"+name)
            shutil.copyfile(source,out)
            out.chmod(0o500)
        loader=cls.rootfs/_LOADER_REL
        shutil.copyfile((_LIBDIR/"ld-linux-x86-64.so.2").resolve(strict=True),loader)
        loader.chmod(0o500)
        cls.pins={
            x.relative_to(cls.rootfs).as_posix():hashlib.sha256(x.read_bytes()).hexdigest()
            for x in cls.rootfs.rglob("*") if x.is_file()
        }
        cls.receipt=create_ci_original_native_rootfs_receipt(**cls.inputs())
        cls.signature=cls.signer.sign(_DOMAIN+cls.receipt)

    @classmethod
    def abi_inputs(cls):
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
    def inputs(cls):
        return {
            "rootfs":cls.rootfs,
            "signed_original_abi_receipt":cls.abi_receipt,
            "original_abi_signature":cls.abi_signature,
            "original_abi_inputs":cls.abi_inputs(),
            "independently_pinned_library_sha256":cls.pins,
            "explicit_development_opt_in":True,
        }

    @classmethod
    def verify(cls,**overrides):
        params=cls.inputs()
        signed=overrides.pop("signed_rootfs_receipt",cls.receipt)
        signature=overrides.pop("rootfs_signature",cls.signature)
        public=overrides.pop("independent_trusted_public_key",cls.public)
        params.update(overrides)
        return audit_ci_original_native_rootfs_receipt(
            signed_rootfs_receipt=signed,
            rootfs_signature=signature,
            independent_trusted_public_key=public,**params)

    def test_exact_original_git_rust_and_C_and_glibc_pinned_library_closure(self):
        result=self.verify()
        self.assertTrue(result["full_transitive_native_soname_closure_verified"])
        self.assertTrue(result["gnu_version_names_resolved_against_actual_providers"])
        self.assertEqual(result["native_library_count"],3)
        self.assertTrue(result["ci_libraries_byte_pinned_and_signed"])
        for flag in (
            "full_elf_relocations_verified","os_package_source_digest_pinned",
            "python_runtime_in_rootfs_verified","container_base_image_verified",
            "oci_image_can_execute","production_ready","live_cutover_authorized",
        ):
            self.assertFalse(result[flag],flag)

    def test_original_real_linkage_and_glibc_receipt_bytes_are_deterministic(self):
        self.assertEqual(self.receipt,create_ci_original_native_rootfs_receipt(
            **self.inputs()))

    def test_ci_os_rootfs_signature_cannot_be_substituted(self):
        with self.assertRaises(V10NativeClosureDenied):
            self.verify(rootfs_signature=b"\x00"*64)
        with self.assertRaises(V10NativeClosureDenied):
            self.verify(signed_rootfs_receipt=self.receipt+b"unsigned")

    def test_source_pinned_original_abi_receipt_signature_cannot_be_replayed(self):
        with self.assertRaises(V10NativeClosureDenied):
            self.verify(original_abi_signature=b"\x01"*64)

    def test_system_library_sha_pin_cannot_be_changed_after_host_signing(self):
        pins=dict(self.pins)
        pins[_SONAME_DIR+"/libc.so.6"]="0"*64
        with self.assertRaises(V10NativeClosureDenied):
            self.verify(independently_pinned_library_sha256=pins)

    def test_changed_original_git_commit_or_epoch_refused(self):
        original=self.abi_inputs()
        original["min_epoch"]=2
        with self.assertRaises(V10NativeClosureDenied):
            self.verify(original_abi_inputs=original)
        original=self.abi_inputs()
        original["source_commit"]="a"*40
        with self.assertRaises(V10NativeClosureDenied):
            self.verify(original_abi_inputs=original)

    def test_explicit_development_only_opt_in_is_mandatory(self):
        with self.assertRaises(V10NativeClosureDenied):
            self.verify(explicit_development_opt_in=False)


if __name__=="__main__":
    unittest.main()
