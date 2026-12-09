"""Actual Git object source-bound OCI payload tests, all offline.

Each test uses a real disposable Git repository and actual compiled native
Linux ELF fixture binaries. No real user repo write, v9, Portainer, Docker
publish, registry, secrets or production promotion. A separate CI step uses
the REAL Rust Wasmtime Runner built from the Postmaster repository.
"""
from __future__ import annotations

import hashlib
from io import BytesIO
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from v10_actual_core_runner_dev_oci import (
    V10ActualOCIDenied,_ATTEST_DOMAIN,_json,
    package_actual_core_runner_dev_oci,audit_actual_core_runner_dev_oci,
)


@unittest.skipUnless(
    shutil.which("git") and shutil.which("cc") and os.name=="posix"
    and os.geteuid()!=0,
    "actual Linux ELF/Git provenance requires nonroot local development host",
)
class ActualCoreRunnerSourceOCIContentTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-real-source-oci-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.repo=self.root/"original-commit"
        self.repo.mkdir()
        self.write("src/postmaster/__init__.py",b"# original Postmaster v10 package\n")
        self.write("src/postmaster/core_v10_file_app_factory.py",
                   b"# real source-compatible Core app candidate\n")
        self.write("src/postmaster/core_v10_live_readiness.py",
                   b"# actual first party synthetic readiness only\n")
        self.write("src/postmaster/plugin_lifecycle_core_v10.py",
                   b"# source-bound original guest lifecycle\n")
        # Use the ACTUAL audited Wasmtime v4 and Python cp312 full
        # dependency locks even in an independent disposable Git source
        # fixture. No fake 3-package manifest can impersonate original
        # build supply-chain provenance.
        actual=Path(__file__).resolve().parents[1]
        for original in (
            "plugin-runner/Cargo.toml","plugin-runner/Cargo.lock",
            "requirements.txt","ci/v10-python-linux-cp312.lock",
        ):
            self.write(original,(actual/original).read_bytes())
        self.write("ci/v10-core-no-network-launcher.c",
                   b"int main(void){return 78;}\n")
        self.git("init","-q")
        self.git("add",".")
        self.git("-c","user.name=Postmaster Test",
                 "-c","user.email=dev@example.test",
                 "commit","-qm","isolated synthetic source root")
        self.commit=self.git("rev-parse","HEAD").decode().strip()
        self.runner=self.root/"compiled-runner-elf"
        self.launcher=self.root/"compiled-C-launcher-elf"
        self.compile(self.runner,source="int main(void){return 76;}\n")
        self.compile(self.launcher,source="int main(void){return 78;}\n")
        self.layout=self.root/"layout"
        self.package()
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.key_sha=hashlib.sha256(self.public).hexdigest()
        self.original_backup="b"*64
        self.epoch=42
        self.sign()

    def write(self,name,data):
        path=self.repo/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
        return path

    def git(self,*args):
        p=subprocess.run(["git","-C",str(self.repo),*args],check=True,
                         capture_output=True,timeout=10)
        return p.stdout

    def compile(self,path,*,source):
        candidate=path.with_suffix(".c")
        candidate.write_text(source)
        run=subprocess.run([
            "cc","-O2","-std=c11","-Wall","-Wextra","-Werror",
            "-fPIE","-pie","-o",str(path),str(candidate),
        ],capture_output=True,check=False,text=True,timeout=15)
        self.assertEqual(run.returncode,0,run.stderr[:300])
        path.chmod(0o500)

    @staticmethod
    def sha(blob):
        return hashlib.sha256(blob).hexdigest()

    def package(self,**kwargs):
        self.result=package_actual_core_runner_dev_oci(
            repo=self.repo,source_commit=self.commit,
            runner_elf=self.runner,launcher_elf=self.launcher,
            output=self.layout,explicit_development_opt_in=True,
            **kwargs,
        )
        return self.result

    def sign(self):
        self.attestation=_json({
            "kind":"postmaster.v10.preproduction.actual-first-party-sources.v1",
            "epoch":self.epoch,
            "source_commit":self.commit,
            "oci_manifest_sha256":self.result["oci_manifest_sha256"],
            "runner_sha256":self.sha(self.runner.read_bytes()),
            "launcher_sha256":self.sha(self.launcher.read_bytes()),
            "original_v9_manifest_sha256":self.original_backup,
            "synthetic_only":True,
            "production_ready":False,
            "live_cutover_authorized":False,
        })
        self.signature=self.key.sign(_ATTEST_DOMAIN+self.attestation)

    def verify(self,**kwargs):
        params={
            "repo":self.repo,
            "layout":self.layout,
            "independent_source_commit":self.commit,
            "independent_oci_manifest_sha256":self.result["oci_manifest_sha256"],
            "exact_runner_elf":self.runner,
            "exact_launcher_elf":self.launcher,
            "signed_attestation":self.attestation,
            "ed25519_signature":self.signature,
            "independent_trusted_public_key":self.public,
            "independent_signer_public_key_sha256":self.key_sha,
            "independent_original_v9_manifest_sha256":self.original_backup,
            "min_epoch":1,
            "explicit_development_opt_in":True,
        }
        params.update(kwargs)
        return audit_actual_core_runner_dev_oci(**params)

    def setUp_helper(self):
        pass

    def test_exact_git_source_and_actual_compiled_runner_and_native_launcher_oci_integrity(self):
        receipt=self.verify()
        self.assertEqual(receipt["original_source_commit"],self.commit)
        self.assertEqual(receipt["original_core_python_files"],4)
        self.assertEqual(receipt["spdx_first_party_file_count"],11)
        self.assertTrue(receipt["actual_first_party_source_content_verified"])
        self.assertTrue(receipt["dev_signer_ed25519_verified"])
        self.assertTrue(receipt["independent_original_v9_backup_identity_verified"])
        self.assertFalse(receipt["third_party_dependencies_locked"])
        self.assertFalse(receipt["image_reproducibility_proven"])
        self.assertFalse(receipt["oci_image_can_execute"])
        self.assertFalse(receipt["production_ready"])
        self.assertFalse(receipt["live_cutover_authorized"])
        self.assertEqual(receipt,self.verify())
        self.assertEqual(receipt["original_actual_runner_sha256"],
                         self.sha(self.runner.read_bytes()))
        self.assertEqual(receipt["original_actual_launcher_sha256"],
                         self.sha(self.launcher.read_bytes()))

    def test_second_independent_build_reproduces_exact_sha_of_image_and_tar(self):
        first=self.result
        original_layout=self.layout
        self.layout=self.root/"second-layout"
        self.package()
        self.assertEqual(self.result["oci_manifest_sha256"],
                         first["oci_manifest_sha256"])
        self.assertEqual(self.result["oci_layer_sha256"],
                         first["oci_layer_sha256"])
        self.assertEqual(self.result["first_party_spdx_sha256"],
                         first["first_party_spdx_sha256"])
        self.assertTrue(original_layout.exists())

    def test_real_git_empty_python_init_is_preserved_as_zero_byte_sha_pinned_source(self):
        # The actual original v10 source tree contains empty Python
        # namespace markers: these are valid Git blob sha256(epsilon),
        # not missing or corrupt original source files.
        self.write("src/postmaster/__init__.py",b"")
        self.git("add","src/postmaster/__init__.py")
        self.git("-c","user.name=Postmaster Test",
                 "-c","user.email=dev@example.test",
                 "commit","-qm","valid empty Git-tracked Python package marker")
        self.commit=self.git("rev-parse","HEAD").decode().strip()
        self.layout=self.root/"empty-init-layout"
        self.package()
        self.sign()
        result=self.verify()
        self.assertEqual(result["original_core_python_files"],4)
        members=self._tar_members()
        self.assertEqual(
            members["opt/postmaster-v10-candidate/src/postmaster/__init__.py"],
            b"",
        )

    def test_git_mutated_worktree_not_accidentally_packed(self):
        self.write("src/postmaster/core_v10_live_readiness.py",
                   b"REMOTE-UNTRUSTED-WORKTREE-CHANGE")
        self.assertTrue(self.verify()["actual_first_party_source_content_verified"])
        raw=self._layer()
        self.assertNotIn(b"REMOTE-UNTRUSTED-WORKTREE-CHANGE",raw)

    def test_git_untracked_private_secret_never_copied(self):
        self.write("src/postmaster/live-v9-private.key",b"SECRET-NOT-IN-GIT")
        self.write("src/postmaster/.env",b"SMTP_PASSWORD=NO\n")
        raw=self._layer()
        self.assertNotIn(b"SECRET-NOT-IN-GIT",raw)
        self.assertNotIn(b"SMTP_PASSWORD=NO",raw)

    def test_source_commit_mismatch_rejected_instead_of_trusting_build_context(self):
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(independent_source_commit="f"*40)

    def test_source_head_change_post_packaging_revokes_original_proof(self):
        self.write("src/postmaster/core_v10_live_readiness.py",
                   b"# source drift\n")
        self.git("add",".")
        self.git("-c","user.name=Postmaster Test",
                 "-c","user.email=dev@example.test",
                 "commit","-qm","new source commit")
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_signing_key_self_substitution_denied(self):
        other=Ed25519PrivateKey.generate()
        signature=other.sign(_ATTEST_DOMAIN+self.attestation)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(ed25519_signature=signature)

    def test_host_key_SHA_different_denied(self):
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(independent_signer_public_key_sha256="e"*64)

    def test_attestation_content_mutated_after_sign_denied(self):
        altered=self.attestation.replace(b'"epoch":42',b'"epoch":43')
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(signed_attestation=altered)

    def test_canonical_json_duplicate_key_denied_even_with_valid_sign(self):
        duplicated=self.attestation.replace(
            b'"epoch":42,',b'"epoch":42,"epoch":42,')
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(signed_attestation=duplicated,
                        ed25519_signature=self.key.sign(
                            _ATTEST_DOMAIN+duplicated))

    def test_original_backup_pin_must_match_out_of_band(self):
        self.original_backup="f"*64
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_development_fresh_without_v9_backup_has_no_migration_certification(self):
        self.original_backup=None
        self.sign()
        report=self.verify()
        self.assertFalse(
            report["independent_original_v9_backup_identity_verified"])
        self.assertFalse(report["production_ready"])

    def test_fresh_migration_cannot_claim_old_original_rollback_pin(self):
        self.original_backup=None
        self.sign()
        bogus=self.attestation.replace(
            b'"original_v9_manifest_sha256":null',
            b'"original_v9_manifest_sha256":"' + b"f"*64 + b'"',
        )
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(signed_attestation=bogus,
                        ed25519_signature=self.key.sign(_ATTEST_DOMAIN+bogus))

    def test_epoch_replay_rejected_against_host_minimum(self):
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(min_epoch=43)
        self.assertEqual(self.verify(min_epoch=42)["original_source_commit"],
                         self.commit)

    def test_original_compiled_runner_inode_replacement_after_signing_denied(self):
        self.runner.unlink()
        self.compile(self.runner,source="int main(void){return 75;}\n")
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_native_Linux_launcher_inode_replacement_after_signing_denied(self):
        self.launcher.unlink()
        self.compile(self.launcher,source="int main(void){return 75;}\n")
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_runner_binary_symlink_denied_even_if_bytes_match(self):
        alias=self.root/"runner-symlink"
        alias.symlink_to(self.runner)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(exact_runner_elf=alias)

    def test_runner_binary_hardlink_denied_even_if_content_sha_matches(self):
        os.link(self.runner,self.root/"hardlink-runner")
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_non_ELF_executable_script_cannot_be_substituted(self):
        fake=self.root/"fake-runner"
        fake.write_bytes(b"#!/bin/sh\nexit 78\n"*25)
        fake.chmod(0o500)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(exact_runner_elf=fake)

    def test_runner_group_writable_denied_pre_image_even_if_signed(self):
        self.runner.chmod(0o770)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_missing_oci_blob_fails_closed(self):
        digest=self._manifest()["layers"][0]["digest"][7:]
        (self.layout/"blobs"/"sha256"/digest).unlink()
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_mutated_layer_blob_denied_even_when_filename_digest_unmodified(self):
        blob=self.layout/"blobs"/"sha256"/(
            self._manifest()["layers"][0]["digest"][7:]
        )
        blob.write_bytes(blob.read_bytes()+b"BAD")
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_signed_digest_cannot_be_replaced_by_oci_index_claim(self):
        index=self._index()
        index["manifests"][0]["digest"]="sha256:"+"f"*64
        (self.layout/"index.json").write_bytes(_json(index))
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_root_image_user_cannot_become_root_even_if_signed(self):
        config=self._config()
        config["config"]["User"]="0:0"
        self.rebuild(config=config)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_oci_entrypoint_cannot_start_real_core_service_even_if_signed(self):
        config=self._config()
        config["config"]["Entrypoint"]=[
            "/usr/bin/python3","-m","postmaster.runtime_core"]
        self.rebuild(config=config)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_oci_env_cannot_embed_mail_password_or_token(self):
        config=self._config()
        config["config"]["Env"]+=["MAIL_PASSWORD=FAKE"]
        self.rebuild(config=config)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_image_manifest_extra_layer_invalid_even_with_matching_hash(self):
        manifest=self._manifest()
        manifest["layers"].append(dict(manifest["layers"][0]))
        self.rebuild(manifest=manifest)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_image_layer_validly_resigned_but_uncommitted_secret_blob_denied(self):
        # Even a legitimate test signer cannot add bytes not present in
        # the pinned exact Git modules / actual original two ELF binaries.
        files=self._tar_members()
        secret="opt/postmaster-v10-candidate/src/postmaster/untracked.py"
        files[secret]=b"NO-ORIGINAL-v9-PRIVATE-CREDENTIALS"
        self.rebuild(files=files)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_signed_actual_layer_cannot_replace_core_source_module(self):
        files=self._tar_members()
        path="opt/postmaster-v10-candidate/src/postmaster/core_v10_live_readiness.py"
        files[path]=b"# modified from authenticated Git source\n"
        self.rebuild(files=files)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_signed_actual_layer_cannot_omit_real_runner(self):
        files=self._tar_members()
        del files["opt/postmaster-v10-candidate/bin/postmaster-plugin-runner"]
        self.rebuild(files=files)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_actual_reviewed_original_python_and_rust_lock_sources_in_oci(self):
        report=self.verify()
        self.assertTrue(report["reviewed_rust_cargo_source_lock_in_oci"])
        self.assertTrue(report["reviewed_python_wheel_source_lock_in_oci"])
        self.assertEqual(report["original_rust_locked_package_count"],128)
        self.assertEqual(report["original_python_locked_wheel_count"],66)
        self.assertFalse(report["registry_wheels_packaged_and_verified"])
        files=self._tar_members()
        for filename,attr in (
            ("Cargo.lock","original_rust_cargo_lock_sha256"),
            ("v10-python-linux-cp312.lock","original_python_wheel_lock_sha256"),
        ):
            original=files["opt/postmaster-v10-candidate/build/"+filename]
            self.assertEqual(hashlib.sha256(original).hexdigest(),report[attr])

    def test_validly_resigned_oci_cannot_substitute_fake_python_runtime_wheel_hash_lock(self):
        files=self._tar_members()
        source="opt/postmaster-v10-candidate/build/v10-python-linux-cp312.lock"
        files[source]=files[source].replace(
            b"model2vec==0.8.2",b"model2vec==0.9.9"
        )
        self.rebuild(files=files)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_validly_resigned_oci_cannot_substitute_fake_rust_cargo_lock(self):
        files=self._tar_members()
        source="opt/postmaster-v10-candidate/build/Cargo.lock"
        files[source]=files[source].replace(b"version = 4",b"version = 3",1)
        self.rebuild(files=files)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_original_git_commit_with_removed_python_lock_refuses_image_packaging(self):
        (self.repo/"ci"/"v10-python-linux-cp312.lock").unlink()
        self.git("add","-u")
        self.git("-c","user.name=Postmaster Test",
                 "-c","user.email=dev@example.test",
                 "commit","-qm","remove mandatory original Python wheel lock")
        self.commit=self.git("rev-parse","HEAD").decode().strip()
        self.layout=self.root/"missing-wheel-lock-oci"
        with self.assertRaises(V10ActualOCIDenied):
            self.package()

    def test_original_git_commit_with_broken_rust_lock_refuses_image_packaging(self):
        original=(self.repo/"plugin-runner"/"Cargo.lock").read_bytes()
        self.write("plugin-runner/Cargo.lock",
                   original.replace(b"version = 4",b"version = 3",1))
        self.git("add",".")
        self.git("-c","user.name=Postmaster Test",
                 "-c","user.email=dev@example.test",
                 "commit","-qm","unreviewed Rust graph")
        self.commit=self.git("rev-parse","HEAD").decode().strip()
        self.layout=self.root/"broken-cargo-lock-oci"
        with self.assertRaises(V10ActualOCIDenied):
            self.package()

    def test_signed_actual_layer_cannot_forge_spdx_sbom_file_list(self):
        files=self._tar_members()
        path="opt/postmaster-v10-candidate/FIRST-PARTY-SPDX.json"
        files[path]=files[path].replace(b'"SPDX-2.3"',b'"SPDX-2.2"')
        self.rebuild(files=files)
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_oci_tar_symlink_to_v9_data_denied_even_with_real_signer(self):
        raw=BytesIO()
        with tarfile.open(fileobj=raw,mode="w") as archive:
            info=tarfile.TarInfo(
                "opt/postmaster-v10-candidate/src/postmaster/original-v9-mail")
            info.type=tarfile.SYMTYPE
            info.linkname="../../data/real-password"
            archive.addfile(info)
        self.rebuild(layer=raw.getvalue())
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_noncanonical_image_index_denied(self):
        raw=(self.layout/"index.json").read_bytes()
        (self.layout/"index.json").write_bytes(raw+b" ")
        with self.assertRaises(V10ActualOCIDenied):
            self.verify()

    def test_production_receipts_never_claim_reproducible_dependencies(self):
        report=self.verify()
        for key in ("third_party_dependencies_locked",
                    "image_reproducibility_proven",
                    "oci_image_can_execute","production_ready",
                    "live_cutover_authorized"):
            self.assertIs(report[key],False,key)

    def test_missing_development_authorization_denied(self):
        with self.assertRaises(V10ActualOCIDenied):
            self.verify(explicit_development_opt_in=False)
        with self.assertRaises(V10ActualOCIDenied):
            package_actual_core_runner_dev_oci(
                repo=self.repo,source_commit=self.commit,
                runner_elf=self.runner,launcher_elf=self.launcher,
                output=self.root/"unapproved",explicit_development_opt_in=False,
            )

    def test_packaging_refuses_existing_oci_output_not_deleting_user_files(self):
        sentinel=self.layout/"user-do-not-delete.txt"
        sentinel.write_text("PRESERVE")
        with self.assertRaises(V10ActualOCIDenied):
            self.package()
        self.assertEqual(sentinel.read_text(),"PRESERVE")

    def test_signed_content_file_count_immutable_and_no_credentials_in_spdx(self):
        report=self.verify()
        files=self._tar_members()
        sbom=files["opt/postmaster-v10-candidate/FIRST-PARTY-SPDX.json"]
        self.assertEqual(report["spdx_first_party_file_count"],11)
        for word in (b"secret-value",b"MAIL_PASSWORD=FAKE",
                     b"ORIGINAL-v9-PRIVATE-CREDENTIALS"):
            self.assertNotIn(word,sbom)
        self.assertEqual(len([n for n in files if n.endswith(".py")]),4)

    def _index(self):
        return __import__("json").loads((self.layout/"index.json").read_text())

    def _manifest(self):
        digest=self.result["oci_manifest_sha256"]
        return __import__("json").loads(
            (self.layout/"blobs"/"sha256"/digest).read_text()
        )

    def _config(self):
        obj=self._manifest()
        digest=obj["config"]["digest"][7:]
        return __import__("json").loads(
            (self.layout/"blobs"/"sha256"/digest).read_text()
        )

    def _layer(self):
        digest=self._manifest()["layers"][0]["digest"][7:]
        return (self.layout/"blobs"/"sha256"/digest).read_bytes()

    def _tar_members(self):
        out={}
        with tarfile.open(fileobj=BytesIO(self._layer()),mode="r:") as archive:
            for info in archive:
                if info.isfile():
                    out[info.name]=archive.extractfile(info).read()
        return out

    def rebuild(self,*,config=None,manifest=None,files=None,layer=None):
        def blob(raw):
            digest=self.sha(raw)
            path=self.layout/"blobs"/"sha256"/digest
            if not path.exists():
                path.write_bytes(raw)
            return digest
        if files is not None:
            from v10_actual_core_runner_dev_oci import _tar
            layer=_tar(files)
        if layer is not None:
            layer_sha=blob(layer)
            config=self._config() if config is None else config
            config["rootfs"]["diff_ids"]=["sha256:"+layer_sha]
        if config is not None:
            cfg=_json(config)
            cfg_sha=blob(cfg)
            manifest=self._manifest() if manifest is None else manifest
            manifest["config"]["digest"]="sha256:"+cfg_sha
            manifest["config"]["size"]=len(cfg)
        else:
            manifest=self._manifest() if manifest is None else manifest
        if layer is not None:
            manifest["layers"][0]["digest"]="sha256:"+self.sha(layer)
            manifest["layers"][0]["size"]=len(layer)
        raw=_json(manifest)
        digest=blob(raw)
        index=self._index()
        index["manifests"][0]["digest"]="sha256:"+digest
        index["manifests"][0]["size"]=len(raw)
        (self.layout/"index.json").write_bytes(_json(index))
        self.result["oci_manifest_sha256"]=digest
        self.sign()

    @property
    def result(self):
        return self._result

    @result.setter
    def result(self,value):
        self._result=value


if __name__=="__main__":
    unittest.main()
