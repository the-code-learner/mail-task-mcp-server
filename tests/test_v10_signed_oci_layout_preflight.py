"""Independent Ed25519 original Core/Runner/launcher pins + real OCI layout tests.

These generate only tiny synthetic ephemeral OCI layouts; the config has
an intentionally inert non-deployable exit(78) entrypoint, no user data,
no model keys, no SMTP, Portainer, Docker daemon or registry. Tests do
NOT claim full OCI production artifact chain or real image signature.
"""
from __future__ import annotations

import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from v10_signed_oci_layout_preflight import (
    V10SignedOCILayoutDenied,VerifiedV10DevOCILayout,
    _DOMAIN,_canonical,
    audit_signed_v10_dev_oci_layout,
)


class SignedOfflineV10OCILayoutTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-dev-offline-oci-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.layout=self.root/"layout"
        self.layout.mkdir(mode=0o700)
        self.blobs=self.layout/"blobs"/"sha256"
        self.blobs.mkdir(parents=True,mode=0o700)
        self.private=Ed25519PrivateKey.generate()
        self.public=self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.host_pin=hashlib.sha256(self.public).hexdigest()
        self.git_commit="a"*40
        self.original_backup="b"*64
        self.epoch=42
        self.executable_files={}
        for name in ("core","launcher","runner"):
            path=self.root/(name+"-synthetic-only")
            path.write_bytes((
                "#!/bin/sh\n"
                "# original fake production binary deliberately NEVER run\n"
                "exit 78\n"+name+"\n"
            ).encode())
            path.chmod(0o500)
            self.executable_files[name]=path
        self.layer_entries={"opt/postmaster-v10-candidate/README.txt":
                            b"only inert dev-only source with no credentials"}
        self.config={}
        self.index={}
        self.manifest={}
        self.signed={}
        self.signature=b""
        self.oci_digest=""
        self.build()

    def file(self,path,data,mode=0o600):
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def blob(self,data):
        digest=hashlib.sha256(data).hexdigest()
        self.file(self.blobs/digest,data)
        return digest

    def rebuild_tar(self):
        buf=BytesIO()
        with tarfile.open(fileobj=buf,mode="w") as archive:
            for path,body in sorted(self.layer_entries.items()):
                meta=tarfile.TarInfo(path)
                meta.mode=0o644
                meta.uid=10001
                meta.gid=10001
                meta.mtime=0
                meta.size=len(body)
                archive.addfile(meta,BytesIO(body))
        return buf.getvalue()

    def build(self, *,original_backup=None):
        original_backup=(self.original_backup
                         if original_backup is None else original_backup)
        tar=self.rebuild_tar()
        layer_sha=self.blob(tar)
        self.config={
            "architecture":"amd64","os":"linux",
            "rootfs":{"type":"layers","diff_ids":["sha256:"+layer_sha]},
            "config":{
                "User":"10001:10001",
                "WorkingDir":"/opt/postmaster-v10-candidate",
                "Entrypoint":["/usr/bin/python3","-I","-c",
                              "import sys;sys.exit(78)"],
                "Env":["PYTHONDONTWRITEBYTECODE=1","PYTHONUNBUFFERED=1"],
                "Labels":{
                    "org.opencontainers.image.source":
                        "https://github.com/the-code-learner/mail-task-mcp-server",
                    "postmaster.v10.synthetic_only":"true",
                    "postmaster.v10.live_cutover_authorized":"false",
                },
            },
        }
        cfg=_canonical(self.config)
        config_sha=self.blob(cfg)
        self.manifest={
            "schemaVersion":2,
            "mediaType":"application/vnd.oci.image.manifest.v1+json",
            "config":{
                "mediaType":"application/vnd.oci.image.config.v1+json",
                "digest":"sha256:"+config_sha,
                "size":len(cfg),
            },
            "layers":[{
                "mediaType":"application/vnd.oci.image.layer.v1.tar",
                "digest":"sha256:"+layer_sha,
                "size":len(tar),
            }],
        }
        manifest_bytes=_canonical(self.manifest)
        self.oci_digest=self.blob(manifest_bytes)
        self.index={
            "schemaVersion":2,
            "manifests":[{
                "mediaType":"application/vnd.oci.image.manifest.v1+json",
                "digest":"sha256:"+self.oci_digest,
                "size":len(manifest_bytes),
                "annotations":{
                    "org.opencontainers.image.ref.name":
                        "v10-synthetic-no-deploy",
                },
            }],
        }
        self.file(self.layout/"oci-layout",
                  _canonical({"imageLayoutVersion":"1.0.0"}))
        self.file(self.layout/"index.json",_canonical(self.index))
        self.signed={
            "format_version":1,
            "artifact_kind":"postmaster.v10.development.oci-layout",
            "epoch":self.epoch,
            "source_commit":self.git_commit,
            "image_manifest_sha256":self.oci_digest,
            "core_sha256":hashlib.sha256(
                self.executable_files["core"].read_bytes()
            ).hexdigest(),
            "launcher_sha256":hashlib.sha256(
                self.executable_files["launcher"].read_bytes()
            ).hexdigest(),
            "runner_sha256":hashlib.sha256(
                self.executable_files["runner"].read_bytes()
            ).hexdigest(),
            "original_backup_sha256":original_backup,
            "rollback_source_sha256":original_backup,
            "ci_evidence_sha256":"e"*64,
            "synthetic_only":True,
            "production_approved":False,
            "live_cutover_authorized":False,
        }
        self.sign()

    def sign(self):
        self.attestation=_canonical(self.signed)
        self.signature=self.private.sign(_DOMAIN+self.attestation)

    def verify(self,**kwargs):
        params={
            "layout":self.layout,
            "signed_attestation":self.attestation,
            "ed25519_signature":self.signature,
            "independent_trusted_public_key":self.public,
            "independent_trusted_key_sha256":self.host_pin,
            "independent_original_source_commit":self.git_commit,
            "independent_oci_manifest_sha256":self.oci_digest,
            "original_v3_manifest_sha256":self.original_backup,
            "exact_executables":self.executable_files,
            "min_accepted_epoch":1,
            "explicit_development_opt_in":True,
        }
        params.update(kwargs)
        return audit_signed_v10_dev_oci_layout(**params)

    def test_exact_fully_authenticated_oci_image_and_three_original_runtime_binaries(self):
        before=(self.layout/"index.json").read_bytes()
        result=self.verify()
        self.assertIsInstance(result,VerifiedV10DevOCILayout)
        self.assertEqual(result.oci_manifest_sha256,self.oci_digest)
        self.assertEqual(result.original_source_commit,self.git_commit)
        self.assertEqual(result.signer_public_key_sha256,self.host_pin)
        self.assertEqual(result.epoch,42)
        self.assertEqual(result.original_fixture_file_count,1)
        self.assertTrue(result.signed_legacy_backup_identity_verified)
        self.assertTrue(result.external_signer_witness_verified)
        self.assertTrue(result.synthetic_only)
        self.assertFalse(result.production_ready)
        self.assertFalse(result.live_cutover_authorized)
        self.assertFalse(result.smtp_or_plugin_execution_verified)
        self.assertEqual((self.layout/"index.json").read_bytes(),before)
        self.assertEqual(result,self.verify())
        self.assertNotIn("ORIGINAL",repr(result))

    def test_explicit_opt_in_mandatory_no_default_release_acceptance(self):
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(explicit_development_opt_in=False)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(explicit_development_opt_in=1)

    def test_signed_manifest_tamper_detected_before_image_admission(self):
        bad=self.attestation.replace(b'"epoch":42',b'"epoch":43')
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(signed_attestation=bad)

    def test_signed_envelope_duplicate_property_denied_even_with_valid_signature(self):
        data=self.attestation.replace(b'"epoch":42,',b'"epoch":42,"epoch":42,')
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(signed_attestation=data,
                        ed25519_signature=self.private.sign(_DOMAIN+data))

    def test_arbitrary_signing_key_self_claim_without_independent_host_trust_denied(self):
        other=Ed25519PrivateKey.generate()
        signature=other.sign(_DOMAIN+self.attestation)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(ed25519_signature=signature)

    def test_trust_key_must_match_independent_pin(self):
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(independent_trusted_key_sha256="0"*64)

    def test_source_commit_cannot_be_chosen_by_candidate_self_claim(self):
        self.signed["source_commit"]="f"*40
        self.sign()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_oci_manifest_digest_cannot_be_replaced_by_candidate_provided_hash(self):
        self.signed["image_manifest_sha256"]="f"*64
        self.sign()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_rollback_v3_source_sha_cannot_be_omitted_even_by_authorized_signer(self):
        self.signed["rollback_source_sha256"]="f"*64
        self.sign()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_signed_release_epoch_must_not_rollback_below_independent_floor(self):
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(min_accepted_epoch=43)
        self.assertEqual(self.verify(min_accepted_epoch=42).epoch,42)

    def test_actual_runner_binary_changed_after_signing_denied(self):
        target=self.executable_files["runner"]
        # A pinned 0500 binary is nonwritable; simulate an attacker\n        # replacing the inode in a writable temp parent, not writing\n        # into the original read-only executable.\n        target.unlink()\n        target.write_bytes(b"#!/bin/sh\nexit 79\n")
        target.chmod(0o500)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_actual_native_launcher_binary_changed_after_signing_denied(self):
        target=self.executable_files["launcher"]
        target.unlink()\n        target.write_bytes(b"#!/bin/sh\nexit 80\n")
        target.chmod(0o500)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_original_core_executable_group_writable_denied_even_matching_digest(self):
        target=self.executable_files["core"]
        target.chmod(0o770)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_original_binary_hardlink_rejected(self):
        link=self.root/"original-core-copy"
        os.link(self.executable_files["core"],link)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_original_runtime_binary_symlink_denied_even_matching_sha(self):
        link=self.root/"symlink-original-core"
        link.symlink_to(self.executable_files["core"])
        original=self.executable_files["core"]
        self.executable_files["core"]=link
        try:
            with self.assertRaises(V10SignedOCILayoutDenied):
                self.verify()
        finally:
            self.executable_files["core"]=original

    def test_missing_original_layer_blob_denied(self):
        digest=self.manifest["layers"][0]["digest"][7:]
        (self.blobs/digest).unlink()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_mutated_original_layer_blob_denied_without_resigning(self):
        digest=self.manifest["layers"][0]["digest"][7:]
        path=self.blobs/digest
        with path.open("ab") as file:
            file.write(b"\x00")
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_original_oci_index_cannot_swap_signed_manifest(self):
        self.index["manifests"][0]["digest"]="sha256:"+"f"*64
        self.file(self.layout/"index.json",_canonical(self.index))
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_canonical_json_required_for_outer_index(self):
        self.file(self.layout/"index.json",
                  json.dumps(self.index,indent=2).encode())
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_json_duplicate_keys_in_oci_index_denied(self):
        raw=_canonical(self.index).replace(
            b'"schemaVersion":2',b'"schemaVersion":2,"schemaVersion":2',
        )
        self.file(self.layout/"index.json",raw)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_unknown_oci_config_privileged_user_denied_even_with_fresh_authorized_signature(self):
        self.config["config"]["User"]="0:0"
        self.refresh_config()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def refresh_config(self):
        cfg=_canonical(self.config)
        cfg_sha=self.blob(cfg)
        self.manifest["config"]["digest"]="sha256:"+cfg_sha
        self.manifest["config"]["size"]=len(cfg)
        raw=_canonical(self.manifest)
        new=self.blob(raw)
        self.index["manifests"][0]["digest"]="sha256:"+new
        self.index["manifests"][0]["size"]=len(raw)
        self.file(self.layout/"index.json",_canonical(self.index))
        self.oci_digest=new
        self.signed["image_manifest_sha256"]=new
        self.sign()

    def test_oci_config_cannot_enable_shell_entrypoint_or_production_launch(self):
        self.config["config"]["Entrypoint"]=["/bin/sh","-lc","curl example.test"]
        self.refresh_config()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_oci_config_cannot_embed_secret_mail_env(self):
        self.config["config"]["Env"]+=["MAIL_PASSWORD=not-a-real-secret"]
        self.refresh_config()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_oci_config_cannot_claim_live_cutover(self):
        self.config["config"]["Labels"]["postmaster.v10.live_cutover_authorized"]="true"
        self.refresh_config()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_validly_signed_layer_cannot_embed_legacy_private_key_filename(self):
        self.layer_entries={
            "opt/postmaster-v10-candidate/original-account.key":
                b"ORIGINAL-v9-PRIVATE-KEY",
        }
        self.build()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_validly_signed_layer_cannot_embed_symlink_to_v9_data(self):
        bad=BytesIO()
        with tarfile.open(fileobj=bad,mode="w") as output:
            info=tarfile.TarInfo("opt/postmaster-v10-candidate/v9-secret.txt")
            info.type=tarfile.SYMTYPE
            info.linkname="../../data/real-v9-secret"
            output.addfile(info)
        layer=bad.getvalue()
        self.refresh_layer(layer)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def refresh_layer(self,layer):
        digest=self.blob(layer)
        self.manifest["layers"][0]["digest"]="sha256:"+digest
        self.manifest["layers"][0]["size"]=len(layer)
        self.config["rootfs"]["diff_ids"]=["sha256:"+digest]
        self.refresh_config()

    def test_validly_signed_layer_cannot_include_data_volume_original_file(self):
        self.layer_entries={"data/mail-accounts.key":b"PRIVATE-KEY-DONT-LEAK"}
        self.build()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_signed_but_extra_oci_layer_requires_review_not_auto_accept(self):
        entry=self.manifest["layers"][0]
        self.manifest["layers"].append(dict(entry))
        raw=_canonical(self.manifest)
        digest=self.blob(raw)
        self.index["manifests"][0]["digest"]="sha256:"+digest
        self.index["manifests"][0]["size"]=len(raw)
        self.file(self.layout/"index.json",_canonical(self.index))
        self.signed["image_manifest_sha256"]=digest
        self.oci_digest=digest
        self.sign()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_signed_oci_root_symlink_or_group_writable_denied(self):
        original=self.layout
        alias=self.root/"oci-link"
        alias.symlink_to(original,target_is_directory=True)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify(layout=alias)
        original.chmod(0o777)
        try:
            with self.assertRaises(V10SignedOCILayoutDenied):
                self.verify()
        finally:
            original.chmod(0o700)

    def test_signed_oci_layer_digest_path_symlink_denied(self):
        digest=self.manifest["layers"][0]["digest"][7:]
        target=self.blobs/digest
        src=self.root/"original-layer"
        src.write_bytes(target.read_bytes())
        src.chmod(0o600)
        target.unlink()
        target.symlink_to(src)
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_fresh_no_v9_original_backup_signed_fields_are_both_null(self):
        self.original_backup=None
        self.build()
        result=self.verify()
        self.assertFalse(result.signed_legacy_backup_identity_verified)
        self.assertFalse(result.production_ready)

    def test_fresh_snapshot_claim_with_fake_rollback_denied(self):
        self.original_backup=None
        self.build()
        self.signed["rollback_source_sha256"]="f"*64
        self.sign()
        with self.assertRaises(V10SignedOCILayoutDenied):
            self.verify()

    def test_actual_native_c_launcher_source_can_be_compiled_and_pinned_into_release_receipt(self):
        if not shutil.which("cc"):
            self.skipTest("C compiler absent; do not claim compiled native provenance")
        source=Path(__file__).resolve().parents[1]/"ci"/"v10-core-no-network-launcher.c"
        target=self.root/"launcher-original-compiled"
        run=subprocess.run([
            "cc","-O2","-std=c11","-Wall","-Wextra","-Werror",
            "-fstack-protector-strong","-fPIE","-pie",
            "-D_FORTIFY_SOURCE=2","-o",str(target),str(source),
        ],capture_output=True,check=False,text=True,timeout=35)
        self.assertEqual(run.returncode,0,run.stderr[:500])
        target.chmod(0o500)
        self.executable_files["launcher"]=target
        self.build()
        report=self.verify()
        self.assertEqual(report.signed_launcher_executable_sha256,
                         hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertFalse(report.production_ready)

    def test_signed_layout_evidence_never_logs_original_secret_bytes_in_denial(self):
        secret=b"PASSWORD-TOP-SECRET-DO-NOT-LOG"
        self.layer_entries={
            "opt/postmaster-v10-candidate/credentials.secret":secret,
        }
        self.build()
        try:
            self.verify()
        except V10SignedOCILayoutDenied as exc:
            self.assertNotIn(secret.decode(),str(exc))
            self.assertNotIn(str(self.root),str(exc))
            self.assertNotIn(secret.decode(),repr(exc))
        else:
            self.fail("unclassified user secret embedded in signed image accepted")


if __name__=="__main__":
    unittest.main()
