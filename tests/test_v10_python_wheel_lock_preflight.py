"""Adversarial actual-wheel ZIP metadata + Git source pins (offline).

Synthetic wheels are small real ZIP archives with actual METADATA and
SHA-256, never downloaded from live providers. Git checkout provenance is
separate. CI MUST additionally download real binary-only wheelhouse from
the independently pinned original 17 runtime requirements and install
it under --require-hashes --no-index in an empty Python 3.12 venv.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from zipfile import ZipFile,ZIP_DEFLATED

from v10_python_wheel_lock_preflight import (
    V10PythonWheelDenied,VerifiedV10PythonWheelClosure,
    audit_python_lock_contents,generate_wheel_lock,
    audit_original_committed_python_lock,audit_actual_offline_wheelhouse,
)

VERSIONS={
    "mcp":"2.0.0","uvicorn":"0.30.0","starlette":"0.45.0",
    "httpx":"0.28.0","dnspython":"2.6.0","croniter":"2.0.0",
    "tzdata":"2025.1","pypdf":"5.0.0","cryptography":"45.0.0",
    "model2vec":"0.8.2","numpy":"1.26.0","safetensors":"0.4.0",
    "huggingface-hub":"0.24.0","tokenizers":"0.20.0",
    "mistune":"3.0.0","bleach":"6.2.0","geoip2":"4.8.0",
    "urllib3":"2.2.0",
}


@unittest.skipUnless(
    os.name=="posix" and os.geteuid()!=0,
    "nonroot real Linux CPython wheel test required",
)
class PythonOriginalWheelLockTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-hash-wheels-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.wheels=self.root/"wheelhouse"
        self.wheels.mkdir(mode=0o700)
        self.requirements=(
            Path(__file__).resolve().parents[1]/"requirements.txt"
        ).read_bytes()
        for name,version in VERSIONS.items():
            deps=["urllib3>=2.0"] if name=="mcp" else []
            self.write_wheel(name,version,deps)
        self.lock=self.generate()

    def write_wheel(self,name,version,deps=(),*,tags="py3-none-any",metadata_name=None,provides=()):
        filename=f"{name.replace('-','_')}-{version}-{tags}.whl"
        path=self.wheels/filename
        metadata=(
            "Metadata-Version: 2.3\n"
            +"Name: "+(metadata_name or name)+"\n"
            +"Version: "+version+"\n"
            +"Summary: synthetic original v10 CI-only wheel\n"
            +"".join("Requires-Dist: "+dep+"\n" for dep in deps)
            +"".join("Provides-Extra: "+extra+"\n" for extra in provides)
            +"\n"
        ).encode()
        with ZipFile(path,"w",compression=ZIP_DEFLATED) as z:
            folder=f"{name.replace('-','_')}-{version}.dist-info"
            z.writestr(folder+"/METADATA",metadata)
            z.writestr(folder+"/WHEEL",
                       "Wheel-Version: 1.0\nGenerator: v10-ci\n"
                       "Root-Is-Purelib: true\nTag: "+tags+"\n")
        return path

    def generate(self):
        return generate_wheel_lock(
            wheelhouse=self.wheels,
            original_requirements_bytes=self.requirements,
            explicit_development_opt_in=True,
        )

    def audit(self,**kwargs):
        params={
            "wheelhouse":self.wheels,
            "original_requirements_bytes":self.requirements,
            "original_lock_bytes":self.lock,
            "explicit_development_opt_in":True,
        }
        params.update(kwargs)
        return audit_actual_offline_wheelhouse(**params)

    def test_strict_original_seventeen_direct_python_specifiers_and_transitive_metadata(self):
        result=self.audit()
        self.assertEqual(result["direct_runtime_packages"],17)
        self.assertEqual(result["locked_package_count"],18)
        self.assertTrue(result["actual_wheel_bytes_sha256_verified"])
        self.assertTrue(result["offline_hash_only_pip_install_required"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(self.generate(),self.lock)

    def test_exact_hash_lock_lines_sorted_and_one_version_each(self):
        result=audit_python_lock_contents(
            original_requirements_bytes=self.requirements,
            lock_bytes=self.lock,
        )
        self.assertEqual(result["locked_count"],18)
        self.assertEqual(result["direct_count"],17)
        self.assertIn(b"--require-hashes",self.lock)
        self.assertIn(b"--only-binary=:all:",self.lock)
        self.assertIn(b"model2vec==0.8.2 --hash=sha256:",self.lock)

    def test_altered_real_wheel_bytes_denied_with_original_lock(self):
        target=next(self.wheels.glob("model2vec*.whl"))
        with target.open("ab") as stream:
            stream.write(b"\x00")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_missing_transitive_python_wheel_denied(self):
        next(self.wheels.glob("urllib3*.whl")).unlink()
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_extra_nonreviewed_wheel_denied(self):
        self.write_wheel("unreviewed-plugin","1.0.0")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_original_private_key_file_in_wheelhouse_denied(self):
        (self.wheels/"original-v9-account.key").write_bytes(b"SECRET")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_duplicate_platform_compatible_wheel_denied(self):
        self.write_wheel("mcp","2.0.0",["urllib3>=2"],tags="py2.py3-none-any")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_real_bleach_style_nested_vendored_dist_info_is_not_a_second_top_level_wheel(self):
        # Actual Bleach distribution bundles a vendored library with
        # its own nested *.dist-info/METADATA. Only the original root
        # Bleach wheel's own top-level metadata is authoritative.
        target=next(self.wheels.glob("bleach*.whl"))
        with ZipFile(target,"a",compression=ZIP_DEFLATED) as archive:
            archive.writestr(
                "bleach/_vendor/html5lib-1.1.dist-info/METADATA",
                b"Metadata-Version: 2.3\nName: html5lib\nVersion: 1.1\n",
            )
        # The wheel bytes changed, so derive a new lock first;
        # original hash still detects modifications afterward.
        updated=self.generate()
        result=audit_actual_offline_wheelhouse(
            wheelhouse=self.wheels,
            original_requirements_bytes=self.requirements,
            original_lock_bytes=updated,
            explicit_development_opt_in=True,
        )
        self.assertEqual(result["locked_package_count"],18)
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_two_distinct_top_level_wheel_metadatas_are_denied(self):
        target=next(self.wheels.glob("bleach*.whl"))
        with ZipFile(target,"a",compression=ZIP_DEFLATED) as archive:
            archive.writestr(
                "other-1.0.dist-info/METADATA",
                b"Metadata-Version: 2.3\nName: other\nVersion: 1.0\n",
            )
        with self.assertRaises(V10PythonWheelDenied):
            self.generate()

    def test_real_mcp_pyjwt_crypto_optional_extra_follows_activated_transitive_wheels(self):
        # Actual MCP dependency can require pyjwt[crypto]. Its extra
        # activates Requires-Dist cryptography; validate the real
        # Provides-Extra declaration and all resulting wheel names/SHA.
        next(self.wheels.glob("mcp*.whl")).unlink()
        self.write_wheel("mcp","2.0.0",["urllib3>=2","pyjwt[crypto]>=2.0"])
        self.write_wheel(
            "pyjwt","2.10.0",
            ["cryptography>=45; extra == 'crypto'"],
            provides=["crypto"],
        )
        locked=self.generate()
        result=audit_actual_offline_wheelhouse(
            wheelhouse=self.wheels,
            original_requirements_bytes=self.requirements,
            original_lock_bytes=locked,
            explicit_development_opt_in=True,
        )
        self.assertEqual(result["locked_package_count"],19)
        self.assertIn(b"pyjwt==2.10.0 --hash=sha256:",locked)

    def test_requested_pyjwt_extra_without_provides_extra_denied(self):
        next(self.wheels.glob("mcp*.whl")).unlink()
        self.write_wheel("mcp","2.0.0",["urllib3>=2","pyjwt[crypto]>=2.0"])
        self.write_wheel("pyjwt","2.10.0")
        with self.assertRaises(V10PythonWheelDenied):
            self.generate()

    def test_requested_extra_with_missing_transitive_wheel_denied(self):
        next(self.wheels.glob("mcp*.whl")).unlink()
        self.write_wheel("mcp","2.0.0",["urllib3>=2","pyjwt[crypto]>=2.0"])
        self.write_wheel(
            "pyjwt","2.10.0",
            ["unreviewed-extra>=1; extra == 'crypto'"],
            provides=["crypto"],
        )
        with self.assertRaises(V10PythonWheelDenied):
            self.generate()

    def test_mismatched_metadata_name_denied(self):
        next(self.wheels.glob("mcp*.whl")).unlink()
        self.write_wheel("mcp","2.0.0",metadata_name="real-v9-mail")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_nonselected_python_abi_wheel_denied(self):
        next(self.wheels.glob("model2vec*.whl")).unlink()
        self.write_wheel("model2vec","0.8.2",tags="cp311-cp311-manylinux_2_17_x86_64")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_missing_required_transitive_distribution_denied(self):
        next(self.wheels.glob("mcp*.whl")).unlink()
        self.write_wheel("mcp","2.0.0",["missing-original-guest>=1"])
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_original_model2vec_exact_version_still_required(self):
        next(self.wheels.glob("model2vec*.whl")).unlink()
        self.write_wheel("model2vec","0.9.0")
        with self.assertRaises(V10PythonWheelDenied):
            self.generate()

    def test_one_missing_hash_in_original_lock_denied(self):
        bad=self.lock.replace(b" --hash=sha256:",b" #sha256:",1)
        with self.assertRaises(V10PythonWheelDenied):
            audit_python_lock_contents(
                original_requirements_bytes=self.requirements,lock_bytes=bad,
            )

    def test_duplicate_locked_package_denied(self):
        bad=self.lock+self.lock.splitlines()[-1]+b"\n"
        with self.assertRaises(V10PythonWheelDenied):
            audit_python_lock_contents(
                original_requirements_bytes=self.requirements,lock_bytes=bad,
            )

    def test_arbitrary_remote_pip_vcs_or_editable_dependency_denied(self):
        for bad in (
            b"git+https://example.test/x",
            b"--extra-index-url https://example.test/simple",
            b"-e .",
            b"mcp @ https://example.test/mcp.whl",
        ):
            with self.subTest(bad=bad[:12]):
                with self.assertRaises(V10PythonWheelDenied):
                    self.audit(original_requirements_bytes=self.requirements+b"\n"+bad)

    def test_new_unreviewed_original_direct_package_denied(self):
        with self.assertRaises(V10PythonWheelDenied):
            self.audit(original_requirements_bytes=
                       self.requirements+b"\nmalicious==1.0.0\n")

    def test_missing_original_mcp_required_dep_denied(self):
        bad=self.requirements.replace(b"mcp>=2,<3\n",b"")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit(original_requirements_bytes=bad)

    def test_lock_noncanonical_version_denied(self):
        bad=self.lock.replace(b"geoip2==4.8.0",b"geoip2==04.8.0")
        with self.assertRaises(V10PythonWheelDenied):
            audit_python_lock_contents(
                original_requirements_bytes=self.requirements,lock_bytes=bad,
            )

    def test_explicit_development_opt_in_required(self):
        with self.assertRaises(V10PythonWheelDenied):
            self.audit(explicit_development_opt_in=False)
        with self.assertRaises(V10PythonWheelDenied):
            generate_wheel_lock(
                wheelhouse=self.wheels,
                original_requirements_bytes=self.requirements,
                explicit_development_opt_in=False,
            )

    def test_symlink_wheel_denied_even_same_bytes(self):
        target=next(self.wheels.glob("mcp*.whl"))
        hidden=self.root/"original-wheel"
        target.rename(hidden)
        target.symlink_to(hidden)
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_hardlink_wheel_denied_even_same_hash(self):
        os.link(next(self.wheels.glob("mcp*.whl")),self.root/"hardlink-copy")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_group_writable_wheelhouse_denied(self):
        self.wheels.chmod(0o770)
        try:
            with self.assertRaises(V10PythonWheelDenied):
                self.audit()
        finally:
            self.wheels.chmod(0o700)

    def test_new_sha_for_same_named_wheel_cannot_replace_committed_lock(self):
        next(self.wheels.glob("mcp*.whl")).unlink()
        self.write_wheel("mcp","2.0.0",["urllib3>=2","numpy>=1.26"])
        self.assertNotEqual(self.generate(),self.lock)
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_generated_python_lock_never_self_authorizes_production(self):
        result=self.audit()
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertEqual(result["python_abi"],"CPython 3.12 Linux x86_64")


@unittest.skipUnless(
    os.name=="posix" and os.geteuid()!=0,
    "nonroot Git source-only Python dependency witness required",
)
class PythonOriginalGitWheelLockTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-python-lock-git-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.repo=self.root/"git"
        self.repo.mkdir()
        (self.repo/"ci").mkdir()
        self.requirements=(
            Path(__file__).resolve().parents[1]/"requirements.txt"
        ).read_bytes()
        from v10_python_wheel_lock_preflight import _HEADER
        entries=[
            f"{name}=={version} --hash=sha256:{'a'*64}"
            for name,version in sorted(VERSIONS.items())
        ]
        self.lock=(_HEADER+"\n".join(entries)+"\n").encode()
        (self.repo/"requirements.txt").write_bytes(self.requirements)
        (self.repo/"ci"/"v10-python-linux-cp312.lock").write_bytes(self.lock)
        self.git("init","-q")
        self.git("add",".")
        self.git("-c","user.name=Postmaster CI",
                 "-c","user.email=ci@example.test",
                 "commit","-qm","test-only Python Git wheel lock source")
        self.commit=self.git("rev-parse","HEAD").decode().strip()

    def git(self,*args):
        return subprocess.check_output(
            ["git","-C",str(self.repo),*args],timeout=10,
        )

    def audit(self,**kwargs):
        params={
            "repo":self.repo,
            "independent_source_commit":self.commit,
            "independent_requirements_sha256":hashlib.sha256(self.requirements).hexdigest(),
            "independent_lock_sha256":hashlib.sha256(self.lock).hexdigest(),
            "explicit_development_opt_in":True,
        }
        params.update(kwargs)
        return audit_original_committed_python_lock(**params)

    def test_exact_original_git_commit_sha_and_both_host_pins(self):
        result=self.audit()
        self.assertIsInstance(result,VerifiedV10PythonWheelClosure)
        self.assertEqual(result.git_source_commit,self.commit)
        self.assertEqual(result.direct_runtime_packages,17)
        self.assertEqual(result.locked_package_count,18)
        self.assertFalse(result.exact_wheel_payload_hashes_verified)
        self.assertFalse(result.clean_venv_install_verified)
        self.assertFalse(result.production_ready)

    def test_original_host_lock_hash_mismatch_denied(self):
        with self.assertRaises(V10PythonWheelDenied):
            self.audit(independent_lock_sha256="b"*64)

    def test_original_requirements_sha_mismatch_denied(self):
        with self.assertRaises(V10PythonWheelDenied):
            self.audit(independent_requirements_sha256="b"*64)

    def test_original_source_commit_mismatch_denied(self):
        with self.assertRaises(V10PythonWheelDenied):
            self.audit(independent_source_commit="f"*40)

    def test_modified_pinned_checkout_python_lock_denied(self):
        (self.repo/"ci"/"v10-python-linux-cp312.lock").write_bytes(self.lock+b"# extra\n")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_original_runtime_requirements_changed_in_checkout_denied(self):
        (self.repo/"requirements.txt").write_bytes(self.requirements+b"\n# modified\n")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_hardlinked_original_git_lock_is_refused(self):
        os.link(self.repo/"ci"/"v10-python-linux-cp312.lock",self.root/"extra-link")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_symlinked_original_git_requirements_refused(self):
        path=self.repo/"requirements.txt"
        original=self.root/"real-original"
        path.rename(original)
        path.symlink_to(original)
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_new_git_commit_after_source_pin_denied(self):
        (self.repo/"requirements.txt").write_bytes(self.requirements+b"\n# changed\n")
        self.git("add",".")
        self.git("-c","user.name=Postmaster CI",
                 "-c","user.email=ci@example.test",
                 "commit","-qm","new source")
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_missing_original_git_lock_denied(self):
        (self.repo/"ci"/"v10-python-linux-cp312.lock").unlink()
        with self.assertRaises(V10PythonWheelDenied):
            self.audit()

    def test_no_implicit_original_git_witness_without_dev_opt_in(self):
        with self.assertRaises(V10PythonWheelDenied):
            self.audit(explicit_development_opt_in=False)


if __name__=="__main__":
    unittest.main()
