"""Original Git Cargo source and strict Wasmtime v4 lock semantics.

Synthetic lock graphs are used for adversarial unit tests. A separate CI
job must run genuine cargo build/test --locked for real Rust evidence.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from v10_frozen_rust_dependency_preflight import (
    V10FrozenCargoDenied,VerifiedV10RustDependencyClosure,
    audit_rust_runner_lock_contents,audit_original_committed_cargo_lock,
)

_CORE_DEPENDENCIES=("libc","serde_json","sha2","tokio","wasmtime","wat")
_CHECKSUM="c"*64
_CRATES="registry+https://github.com/rust-lang/crates.io-index"


def synthetic_lock(*,packages=72,wasmtime_version="48.0.11"):
    records=[
        'version = 4\n',
        '[[package]]',
        'name = "postmaster-plugin-runner"',
        'version = "0.1.0"',
        'dependencies = ["libc", "serde_json", "sha2", "tokio", "wasmtime", "wat"]',
        '',
    ]
    for name in (*_CORE_DEPENDENCIES,*(f"fixture-{n:03d}" for n in range(packages-6))):
        records.extend((
            '[[package]]',
            'name = "'+name+'"',
            'version = "'+(wasmtime_version if name=="wasmtime" else "1.0.0")+'"',
            'source = "'+_CRATES+'"',
            'checksum = "'+_CHECKSUM+'"',
            '',
        ))
    return ("\n".join(records)+"\n").encode()


class FrozenV10RustCargoGraphUnitTests(unittest.TestCase):
    def setUp(self):
        self.manifest=(
            Path(__file__).resolve().parents[1]
            /"plugin-runner"/"Cargo.toml"
        ).read_bytes()
        self.lock=synthetic_lock()

    def audit(self,**kwargs):
        return audit_rust_runner_lock_contents(
            cargo_manifest_bytes=kwargs.get("cargo_manifest_bytes",self.manifest),
            cargo_lock_bytes=kwargs.get("cargo_lock_bytes",self.lock),
        )

    def test_strict_original_v4_wasmtime_transitive_checksum_graph(self):
        result=self.audit()
        self.assertEqual(result["cargo_package_count"],73)
        self.assertEqual(result["registry_locked_packages"],72)
        self.assertEqual(result["pinned_wasmtime_version"],"48.0.11")
        self.assertEqual(result["cargo_lock_sha256"],hashlib.sha256(self.lock).hexdigest())
        self.assertEqual(result,self.audit())
        self.assertNotIn(_CHECKSUM,repr(result))

    def test_unreviewed_future_wasmtime_version_denied(self):
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=synthetic_lock(wasmtime_version="49.0.0"))

    def test_cargo_v3_missing_modern_checksums_version_denied(self):
        altered=self.lock.replace(b"version = 4\n",b"version = 3\n",1)
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=altered)

    def test_completely_missing_original_lock_denied(self):
        for raw in (b"",b" ",b"[[package]]\n",b"\xff\xfa"):
            with self.subTest(length=len(raw)):
                with self.assertRaises(V10FrozenCargoDenied):
                    self.audit(cargo_lock_bytes=raw)

    def test_registry_checksum_removed_denied(self):
        raw=self.lock.replace(
            b'checksum = "'+_CHECKSUM.encode()+b'"\n',b"",1,
        )
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=raw)

    def test_untrusted_git_registry_package_not_allowed(self):
        raw=self.lock.replace(
            ('source = "'+_CRATES+'"').encode(),
            b'source = "git+https://example.test/untrusted"',
            1,
        )
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=raw)

    def test_untrusted_registry_variant_not_allowed(self):
        raw=self.lock.replace(
            ('source = "'+_CRATES+'"').encode(),
            b'source = "registry+https://example.test/mirror"',
            1,
        )
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=raw)

    def test_invalid_nonhex_64_byte_registry_checksum_denied(self):
        raw=self.lock.replace(_CHECKSUM.encode(),b"g"*64,1)
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=raw)

    def test_duplicate_registry_name_version_denied(self):
        blob=b"""
[[package]]
name = "sha2"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
"""
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=self.lock+blob)

    def test_extra_first_party_root_package_denied(self):
        blob=b"""
[[package]]
name = "postmaster-plugin-runner"
version = "0.1.1"
dependencies = ["libc"]
"""
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=self.lock+blob)

    def test_original_root_direct_dep_removed_denied(self):
        raw=self.lock.replace(b'"tokio", ',b"",1)
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=raw)

    def test_custom_path_dependency_override_denied(self):
        altered=self.manifest.replace(b'sha2 = "0.10"',
                                      b'sha2 = { path = "../malicious" }')
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_manifest_bytes=altered)

    def test_default_wasmtime_features_cannot_be_enabled(self):
        raw=self.manifest.replace(b'default-features = false',
                                  b'default-features = true')
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_manifest_bytes=raw)

    def test_unreviewed_wasmtime_component_features_denied(self):
        raw=self.manifest.replace(b'"component-model",',
                                  b'"component-model","winch",')
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_manifest_bytes=raw)

    def test_old_rust_edition_manifest_denied(self):
        raw=self.manifest.replace(b'edition = "2024"',b'edition = "2021"')
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_manifest_bytes=raw)

    def test_bounded_package_count_cannot_claim_partial_lock_is_complete(self):
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=synthetic_lock(packages=6))

    def test_empty_root_registry_dependencies_denied(self):
        raw=self.lock.replace(b'name = "postmaster-plugin-runner"',
                              b'name = "other-project"',1)
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=raw)

    def test_duplicate_key_same_package_denied(self):
        raw=self.lock.replace(b'name = "sha2"\n',
                              b'name = "sha2"\nname = "sha2"\n',1)
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=raw)

    def test_lock_file_size_budget_denies_hostile_large_source(self):
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=b"x"*(4*1024*1024))

    def test_no_unknown_cargo_lock_toml_top_level_fields(self):
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(cargo_lock_bytes=self.lock+b'\n[patch]\nfoo=1\n')


@unittest.skipUnless(os.name=="posix" and os.geteuid()!=0,
                     "nonroot disposable independent Git witness required")
class FrozenV10RustCargoGitSourceTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-pinned-cargo-")
        self.addCleanup(temp.cleanup)
        self.repo=Path(temp.name).resolve()
        src=self.repo/"plugin-runner"
        src.mkdir()
        self.manifest=(
            Path(__file__).resolve().parents[1]
            /"plugin-runner"/"Cargo.toml"
        ).read_bytes()
        self.lock=synthetic_lock()
        (src/"Cargo.toml").write_bytes(self.manifest)
        (src/"Cargo.lock").write_bytes(self.lock)
        self.git("init","-q")
        self.git("add",".")
        self.git("-c","user.name=Postmaster Test",
                 "-c","user.email=lock@example.test",
                 "commit","-qm","original synthetic locked source")
        self.commit=self.git("rev-parse","HEAD").decode().strip()

    def git(self,*args):
        return subprocess.check_output(
            ["git","-C",str(self.repo),*args],timeout=10,
        )

    @staticmethod
    def sha(blob):
        return hashlib.sha256(blob).hexdigest()

    def audit(self,**kwargs):
        params={
            "repo":self.repo,
            "independent_source_commit":self.commit,
            "independent_lock_sha256":self.sha(self.lock),
            "independent_manifest_sha256":self.sha(self.manifest),
            "explicit_development_opt_in":True,
        }
        params.update(kwargs)
        return audit_original_committed_cargo_lock(**params)

    def test_source_pinned_host_git_original_complete_v4_lock(self):
        result=self.audit()
        self.assertIsInstance(result,VerifiedV10RustDependencyClosure)
        self.assertEqual(result.source_commit_sha,self.commit)
        self.assertEqual(result.cargo_package_count,73)
        self.assertTrue(result.source_pinned_cargo_lock_verified)
        self.assertTrue(result.all_registry_versions_and_checksums_pinned)
        self.assertFalse(result.cargo_locked_build_and_test_verified)
        self.assertFalse(result.independent_rust_compiler_toolchain_verified)
        self.assertFalse(result.python_dependency_lock_verified)
        self.assertFalse(result.independent_oci_base_digest_verified)
        self.assertFalse(result.production_ready)
        self.assertFalse(result.live_cutover_authorized)

    def test_host_self_pinned_wrong_sha_cannot_be_admitted(self):
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(independent_lock_sha256="0"*64)

    def test_source_commit_changed_after_cargo_lock_pin_denied(self):
        self.commit="f"*40
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit()

    def test_forged_modified_worktree_cargo_lock_denied(self):
        (self.repo/"plugin-runner"/"Cargo.lock").write_bytes(
            self.lock.replace(b"48.0.11",b"49.0.11")
        )
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit()

    def test_cargo_lock_symlink_denied_even_with_original_bytes(self):
        orig=self.repo/"plugin-runner"/"Cargo.lock"
        saved=self.repo/"original-lock-hidden"
        orig.rename(saved)
        orig.symlink_to(saved)
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit()

    def test_cargo_lock_hardlink_denied_even_with_correct_hash(self):
        os.link(self.repo/"plugin-runner"/"Cargo.lock",
                self.repo/"hidden-original-link")
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit()

    def test_missing_tracked_cargo_lock_explicit_denial(self):
        (self.repo/"plugin-runner"/"Cargo.lock").unlink()
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit()

    def test_original_git_commit_sha_after_recommit_must_reanchor(self):
        (self.repo/"plugin-runner"/"Cargo.lock").write_bytes(self.lock+b"\n")
        self.git("add",".")
        self.git("-c","user.name=Postmaster Test",
                 "-c","user.email=lock@example.test",
                 "commit","-qm","new source commit")
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit()

    def test_untrusted_actor_cannot_set_development_auth_option(self):
        with self.assertRaises(V10FrozenCargoDenied):
            self.audit(explicit_development_opt_in=False)


if __name__=="__main__":
    unittest.main()
