"""CI-only actual 66 original hashed wheels + compiled Rust/C OCI second layer.

Never runs the OCI container, pip in a live installation, a plugin, network
connections or v9. Environment variables are passed only by the disposable
GitHub Actions developer job after cargo --locked and original pip download.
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
    _ATTEST_DOMAIN,_json,_decode,_read_blob,_write,
    package_actual_core_runner_dev_oci,
)
from v10_original_wheelhouse_oci_layer import (
    _DOMAIN,_KIND,_baseline,_composite,_unpack_wheels,_canonical_layer,
    _WHEEL_PREFIX,_WHEEL_INVENTORY,_inventory,_digest,
    V10WheelLayerDenied,stage_original_locked_wheels_oci,
    audit_original_locked_wheels_oci,
)

_RUNNER=os.environ.get("POSTMASTER_V10_DEV_REAL_RUNNER_ELF","")
_LAUNCHER=os.environ.get("POSTMASTER_V10_DEV_NATIVE_LAUNCHER_ELF","")
_WHEELHOUSE=os.environ.get("POSTMASTER_V10_DEV_REAL_HASHED_WHEELHOUSE","")


@unittest.skipUnless(
    _RUNNER and _LAUNCHER and _WHEELHOUSE and os.name=="posix"
    and os.geteuid()!=0,
    "only actual original Git Core, compiled Rust Wasmtime and all wheels CI",
)
class RealOriginalPythonWheelsAsInertOCILayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix="v10-real-wheel-oci-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name).resolve()
        cls.repo=Path(__file__).resolve().parents[1]
        cls.runner=Path(_RUNNER).resolve(strict=True)
        cls.launcher=Path(_LAUNCHER).resolve(strict=True)
        cls.wheelhouse=Path(_WHEELHOUSE).resolve(strict=True)
        cls.commit=subprocess.check_output(
            ["git","-C",str(cls.repo),"rev-parse","HEAD"],
            text=True,timeout=10).strip()
        cls.base_layout=cls.root/"original-signed-source-layout"
        cls.base_artifact=package_actual_core_runner_dev_oci(
            repo=cls.repo,source_commit=cls.commit,
            runner_elf=cls.runner,launcher_elf=cls.launcher,
            output=cls.base_layout,explicit_development_opt_in=True)
        cls.key=Ed25519PrivateKey.generate()
        cls.public=cls.key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        cls.trusted_sha=_digest(cls.public)
        cls.original_v9=None
        cls.baseline_attestation=_json({
            "kind":"postmaster.v10.preproduction.actual-first-party-sources.v1",
            "epoch":1,"source_commit":cls.commit,
            "oci_manifest_sha256":cls.base_artifact["oci_manifest_sha256"],
            "runner_sha256":_digest(cls.runner.read_bytes()),
            "launcher_sha256":_digest(cls.launcher.read_bytes()),
            "original_v9_manifest_sha256":cls.original_v9,
            "synthetic_only":True,"production_ready":False,
            "live_cutover_authorized":False,
        })
        cls.baseline_signature=cls.key.sign(_ATTEST_DOMAIN+cls.baseline_attestation)
        cls.bundle_layout=cls.root/"original-actual-wheel-bundle"
        cls.receipt=stage_original_locked_wheels_oci(
            **cls.base_kwargs(),output=cls.bundle_layout,wheelhouse=cls.wheelhouse,
            explicit_development_opt_in=True)
        cls.composite_attestation=cls.make_attestation(cls.receipt)
        cls.composite_signature=cls.key.sign(_DOMAIN+cls.composite_attestation)

    @classmethod
    def base_kwargs(cls):
        return {
            "repo":cls.repo,"first_party_layout":cls.base_layout,
            "source_commit":cls.commit,
            "baseline_manifest":cls.base_artifact["oci_manifest_sha256"],
            "runner_elf":cls.runner,"launcher_elf":cls.launcher,
            "baseline_attestation":cls.baseline_attestation,
            "baseline_signature":cls.baseline_signature,
            "trusted_key":cls.public,"trusted_key_sha":cls.trusted_sha,
            "original_v9_manifest":cls.original_v9,
        }

    @classmethod
    def make_attestation(cls,receipt):
        return _json({
            "kind":_KIND,"epoch":1,"source_commit":cls.commit,
            "baseline_first_party_manifest_sha256":
                cls.base_artifact["oci_manifest_sha256"],
            "oci_manifest_sha256":receipt["oci_manifest_sha256"],
            "wheel_layer_sha256":receipt["wheel_layer_sha256"],
            "original_python_lock_sha256":receipt["original_python_lock_sha256"],
            "original_v9_manifest_sha256":cls.original_v9,
            "synthetic_only":True,"production_ready":False,
            "live_cutover_authorized":False,
        })

    @classmethod
    def verify(cls,**overrides):
        params={
            **cls.base_kwargs(),"layout":cls.bundle_layout,
            "expected_composite_manifest":cls.receipt["oci_manifest_sha256"],
            "signed_composite":cls.composite_attestation,
            "composite_signature":cls.composite_signature,
            "explicit_development_opt_in":True,
        }
        params.update(overrides)
        return audit_original_locked_wheels_oci(**params)

    def test_real_original_66_wheel_zip_metadata_pep508_and_two_oci_layers(self):
        proof=self.verify()
        self.assertEqual(proof["original_wheel_count"],66)
        self.assertTrue(proof["actual_original_wheel_bytes_in_oci"])
        self.assertTrue(proof["second_oci_ed25519_signature_verified"])
        self.assertTrue(proof["original_offline_PEP508_closure_verified"])
        self.assertEqual(proof["original_python_lock_sha256"],self.receipt["original_python_lock_sha256"])
        self.assertFalse(proof["production_ready"])
        self.assertFalse(proof["live_cutover_authorized"])
        self.assertFalse(proof["oci_image_can_execute"])

    def test_two_runs_composed_original_wheels_deterministic(self):
        second=stage_original_locked_wheels_oci(
            **self.base_kwargs(),output=self.root/"deterministic-second",
            wheelhouse=self.wheelhouse,explicit_development_opt_in=True)
        self.assertEqual(second["oci_manifest_sha256"],self.receipt["oci_manifest_sha256"])
        self.assertEqual(second["wheel_layer_sha256"],self.receipt["wheel_layer_sha256"])

    def test_invalid_second_signer_or_manifest_cannot_pass(self):
        with self.assertRaises(V10WheelLayerDenied):
            self.verify(composite_signature=b"\x00"*64)
        with self.assertRaises(V10WheelLayerDenied):
            self.verify(expected_composite_manifest="0"*64)
        with self.assertRaises(V10WheelLayerDenied):
            self.verify(trusted_key_sha="0"*64)

    def test_epoch_replay_rejected_after_independent_host_raise(self):
        with self.assertRaises(V10WheelLayerDenied):
            self.verify(min_epoch=2)

    def test_new_valid_signature_cannot_authorize_changed_pinned_wheel_bytes(self):
        base,first_desc,first_raw,_=_baseline(
            **self.base_kwargs(),min_epoch=1)
        manifest=_decode(_read_blob(
            self.bundle_layout,self.receipt["oci_manifest_sha256"],65536))
        raw=_read_blob(self.bundle_layout,
                       self.receipt["wheel_layer_sha256"],640*1024*1024)
        wheels=_unpack_wheels(raw)
        victim=next(k for k in sorted(wheels) if k.startswith(_WHEEL_PREFIX))
        wheels[victim]+=b"malicious wheel content, correctly re-signed but unpinned"
        # Attacker can re-sign and recompute every OCI descriptor, but CANNOT
        # change original externally pinned Git requirements and SHA lock.
        lock=(self.repo/"ci/v10-python-linux-cp312.lock").read_bytes()
        files={k:v for k,v in wheels.items() if k!=_WHEEL_INVENTORY}
        wheels[_WHEEL_INVENTORY]=_inventory(
            files,lock,self.commit,self.base_artifact["oci_manifest_sha256"])
        tampered_layer=_canonical_layer(wheels)
        cfg,man,index=_composite(base,first_desc,first_raw,tampered_layer,self.commit)
        new=self.root/"validly-resigned-mutated-wheels"
        new.mkdir(mode=0o700)
        _write(new/"oci-layout",_json({"imageLayoutVersion":"1.0.0"}))
        _write(new/"index.json",index)
        for obj in (first_raw,tampered_layer,cfg,man):
            _write(new/"blobs"/"sha256"/_digest(obj),obj)
        receipt=dict(self.receipt)
        receipt["oci_manifest_sha256"]=_digest(man)
        receipt["wheel_layer_sha256"]=_digest(tampered_layer)
        new_att=self.make_attestation(receipt)
        new_sig=self.key.sign(_DOMAIN+new_att)
        with self.assertRaises(V10WheelLayerDenied):
            self.verify(
                layout=new,expected_composite_manifest=_digest(man),
                signed_composite=new_att,composite_signature=new_sig,
            )


if __name__=="__main__":
    unittest.main()
