"""Real native ELF library bytes, GNU version names, transitive closure tests.

All probes are read-only; only isolated locally compiled C fixtures and copies
of GitHub CI runner libraries are scanned. No ldd, Docker, container execution,
real customer files, network/SMTP, real v9 deployment, or migration.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest

from v10_native_runtime_elf_closure import (
    V10NativeClosureDenied,
    _LOADER_REL,_SONAME_DIR,
    scan_original_elf_abi_versions,
    scan_pinned_native_runtime_rootfs,
)

_NATIVE_LIBDIR=Path("/usr/lib/x86_64-linux-gnu")
_LIBC=_NATIVE_LIBDIR/"libc.so.6"
_LOADER=_NATIVE_LIBDIR/"ld-linux-x86-64.so.2"


@unittest.skipUnless(
    os.name=="posix" and os.uname().machine=="x86_64" and
    shutil.which("cc") and _LIBC.exists() and _LOADER.exists() and
    os.geteuid()!=0,
    "only independent unprivileged x86-64 ELF libc/ld.so fixture runner",
)
class RealNativeRootfsClosureStaticSecurityTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-ci-elf-lib-closure-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        src=self.root/"fixture.c"
        src.write_text(
            "#include <stdio.h>\nint main(void) { return puts(\"offline-only\"); }\n")
        self.binary=self.root/"fixture"
        subprocess.run(["cc","-O2","-fPIE","-pie",
                        "-Wl,-z,relro","-Wl,-z,noexecstack",
                        "-o",str(self.binary),str(src)],
                       stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
                       check=True,timeout=30)
        self.binary.chmod(0o500)
        self.fixture=scan_original_elf_abi_versions(binary=self.binary)
        self.assertIn("libc.so.6",self.fixture["needed_sonames"])
        self.runtime=self.root/"rootfs"
        (self.runtime/"lib/x86_64-linux-gnu").mkdir(parents=True)
        (self.runtime/"lib64").mkdir()
        for rel,source in (
            (_SONAME_DIR+"/libc.so.6",_LIBC),
            (_SONAME_DIR+"/ld-linux-x86-64.so.2",_LOADER),
            (_LOADER_REL,_LOADER),
        ):
            target=self.runtime/rel
            shutil.copyfile(source.resolve(strict=True),target)
            target.chmod(0o500)
        self.pins=self._current_pins()

    def _current_pins(self):
        return {
            p.relative_to(self.runtime).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in self.runtime.rglob("*") if p.is_file()
        }

    def scan(self,**changes):
        args={
            "rootfs":self.runtime,
            "runner_elf":self.binary,
            "launcher_elf":self.binary,
            "expected_runner_sha256":self.fixture["elf_sha256"],
            "expected_launcher_sha256":self.fixture["elf_sha256"],
            "expected_runner_needed":self.fixture["needed_sonames"],
            "expected_launcher_needed":self.fixture["needed_sonames"],
            "independently_pinned_library_sha256":self.pins,
        }
        args.update(changes)
        return scan_pinned_native_runtime_rootfs(**args)

    def test_exact_native_rootfs_contains_all_actual_transitive_dependencies(self):
        result=self.scan()
        self.assertTrue(result["all_declared_direct_and_transitive_sonames_present"])
        self.assertTrue(result["all_ci_staged_native_file_bytes_sha256_verified"])
        self.assertTrue(result["gnu_version_names_resolved_against_actual_providers"])
        self.assertIn("ld-linux-x86-64.so.2",result["native_libraries"])
        self.assertIn("libc.so.6",result["native_libraries"])
        for flag in (
            "os_package_source_digest_pinned","full_elf_relocations_verified",
            "python_runtime_in_rootfs_verified","container_base_image_verified",
            "oci_image_can_execute","production_ready","live_cutover_authorized",
        ):
            self.assertFalse(result[flag],flag)

    def test_fixture_includes_actual_glibc_version_requirements(self):
        result=self.fixture
        self.assertIn("libc.so.6",result["required_versions"])
        self.assertTrue(any(x.startswith("GLIBC_")
                            for x in result["required_versions"]["libc.so.6"]))
        loader=scan_original_elf_abi_versions(
            binary=self.runtime/_LOADER_REL,expected_soname="ld-linux-x86-64.so.2")
        self.assertIn("GLIBC_PRIVATE",loader["exported_version_names"])

    def test_repeated_full_library_inventory_is_deterministic(self):
        self.assertEqual(self.scan(),self.scan())

    def test_mutated_libc_sha_denied_even_if_elf_remains_parseable(self):
        libc=self.runtime/(_SONAME_DIR+"/libc.so.6")
        libc.chmod(0o700)
        with libc.open("ab") as out:
            out.write(b"altered-after-approved-original-pin")
        libc.chmod(0o500)
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_changed_independent_sha_pin_denied(self):
        pins=dict(self.pins)
        pins[_LOADER_REL]="f"*64
        with self.assertRaises(V10NativeClosureDenied):
            self.scan(independently_pinned_library_sha256=pins)

    def test_missing_transitive_ld_so_library_denied(self):
        (self.runtime/(_SONAME_DIR+"/ld-linux-x86-64.so.2")).unlink()
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_missing_exact_pt_interp_loader_denied(self):
        (self.runtime/_LOADER_REL).unlink()
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_wrong_pt_interp_loader_bytes_denied(self):
        (self.runtime/_LOADER_REL).unlink()
        shutil.copyfile(_LIBC.resolve(strict=True),self.runtime/_LOADER_REL)
        (self.runtime/_LOADER_REL).chmod(0o500)
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_dangling_symlink_to_loader_denied(self):
        elf=self.runtime/_LOADER_REL
        elf.unlink()
        elf.symlink_to("../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_symlinked_libc_denied_even_when_contents_match(self):
        libc=self.runtime/(_SONAME_DIR+"/libc.so.6")
        libc.unlink()
        libc.symlink_to(str(_LIBC))
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_extra_library_or_unapproved_files_denied(self):
        extra=self.runtime/(_SONAME_DIR+"/libz.so.1")
        shutil.copyfile(_LIBC,extra)
        extra.chmod(0o500)
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_extra_rootfs_directory_denied(self):
        (self.runtime/"var").mkdir()
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_untrusted_rootfs_dir_permissions_denied(self):
        self.runtime.chmod(0o777)
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_mutable_native_library_denied_even_with_matching_sha(self):
        file=self.runtime/(_SONAME_DIR+"/libc.so.6")
        file.chmod(0o520)
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_hardlinked_library_denied(self):
        source=self.runtime/(_SONAME_DIR+"/libc.so.6")
        os.link(source,self.root/"hardlink")
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_non_original_executable_sha_denied(self):
        with self.assertRaises(V10NativeClosureDenied):
            self.scan(expected_runner_sha256="0"*64)

    def test_changed_original_dynamic_soname_list_denied(self):
        with self.assertRaises(V10NativeClosureDenied):
            self.scan(expected_runner_needed=["libgcc_s.so.1","libc.so.6"])

    def test_incomplete_original_independent_digest_map_denied(self):
        reduced=dict(self.pins)
        del reduced[_LOADER_REL]
        with self.assertRaises(V10NativeClosureDenied):
            self.scan(independently_pinned_library_sha256=reduced)

    def test_unapproved_named_dependency_provider_denied(self):
        original=self.binary.read_bytes()
        new=original.replace(b"libc.so.6",b"libz.so.1",1)
        self.assertNotEqual(new,original)
        fake=self.root/"altered-fixture"
        fake.write_bytes(new)
        fake.chmod(0o500)
        with self.assertRaises(V10NativeClosureDenied):
            self.scan(runner_elf=fake)

    def test_wrong_shared_library_soname_denied_even_if_sha_updated(self):
        libc=self.runtime/(_SONAME_DIR+"/libc.so.6")
        libc.unlink()
        shutil.copyfile(_LOADER.resolve(strict=True),libc)
        libc.chmod(0o500)
        new=self._current_pins()
        with self.assertRaises(V10NativeClosureDenied):
            self.scan(independently_pinned_library_sha256=new)

    def test_version_provider_name_mismatch_denied_if_present(self):
        # A file retaining the expected digest cannot be re-signed by simply
        # switching the filename or by patching a provider's version strings.
        loader=self.runtime/(_SONAME_DIR+"/ld-linux-x86-64.so.2")
        raw=loader.read_bytes()
        self.assertIn(b"GLIBC_PRIVATE",raw)
        loader.chmod(0o700)
        loader.write_bytes(raw.replace(b"GLIBC_PRIVATE",b"GLIBC_CHANGED",1))
        loader.chmod(0o500)
        with self.assertRaises(V10NativeClosureDenied):
            self.scan()

    def test_malformed_gnu_version_offset_refused_by_static_parser(self):
        # Patch dynamic string table is not done through a shell loader.
        binary=self.root/"modified-elf"
        raw=bytearray(self.binary.read_bytes())
        phoff=struct.unpack_from("<Q",raw,32)[0]
        phsize=struct.unpack_from("<H",raw,54)[0]
        phnum=struct.unpack_from("<H",raw,56)[0]
        for i in range(phnum):
            pos=phoff+i*phsize
            if struct.unpack_from("<I",raw,pos)[0]==2:
                p_offset=struct.unpack_from("<Q",raw,pos+8)[0]
                p_filesz=struct.unpack_from("<Q",raw,pos+32)[0]
                for j in range(p_filesz//16):
                    dpos=p_offset+j*16
                    tag=struct.unpack_from("<q",raw,dpos)[0]
                    if tag==0x6ffffffe:
                        struct.pack_into("<Q",raw,dpos+8,2**63)
                        break
                else:
                    self.fail("expected version requirement address in real ELF")
                break
        binary.write_bytes(raw)
        binary.chmod(0o500)
        with self.assertRaises(V10NativeClosureDenied):
            scan_original_elf_abi_versions(binary=binary)


if __name__=="__main__":
    unittest.main()
