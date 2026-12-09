"""Security regression of native ELF library ABI evidence; disposable host only.

Creates synthetic, genuine GNU ELF executables with C compiler, never
executes binaries or ldd. No Docker, v9, SMTP/IMAP, registry, plugin runtime,
network, customer files or real machine deployment.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest

from v10_original_native_elf_linkage_gate import (
    V10NativeLinkageDenied, scan_original_native_elf,
)


@unittest.skipUnless(
    os.name=="posix" and shutil.which("cc") and os.geteuid()!=0,
    "only independent unprivileged Linux native ELF fixture compiler",
)
class OfflineActualELF64NativeLinkageTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-real-native-elf-static-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        src=self.root/"fixture.c"
        src.write_text("int main(void) { return 7; }\n")
        self.source=src
        self.binary=self.build("normal")

    def build(self,name,extra=()):
        exe=self.root/name
        subprocess.run(
            ["cc","-O2","-fPIE","-pie",
             "-Wl,-z,relro","-Wl,-z,noexecstack",*extra,
             "-o",str(exe),str(self.source)],
            check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=30)
        exe.chmod(0o500)
        return exe

    def change_bytes(self,mutator):
        original=self.binary.read_bytes()
        modified=mutator(original)
        self.assertNotEqual(modified,original)
        path=self.root/"altered"
        path.write_bytes(modified)
        path.chmod(0o500)
        return path

    def test_real_native_pie_and_libc_abi_read_without_execution(self):
        report=scan_original_native_elf(binary=self.binary)
        self.assertEqual(report["architecture"],"linux/amd64")
        self.assertEqual(report["pt_interp"],"/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(report["elf_type"],"ET_DYN")
        self.assertIn("libc.so.6",report["needed_sonames"])
        self.assertTrue(report["gnu_relro"])
        self.assertTrue(report["non_executable_stack"])
        self.assertTrue(report["no_dynamic_rpath_or_runpath"])
        self.assertFalse(report["library_bytes_verified"])
        self.assertFalse(report["glibc_symbol_versions_verified"])

    def test_byte_hash_matches_original_file(self):
        import hashlib
        report=scan_original_native_elf(binary=self.binary)
        self.assertEqual(report["elf_sha256"],
                         hashlib.sha256(self.binary.read_bytes()).hexdigest())

    def test_script_and_truncated_elf_denied(self):
        for i,body in enumerate((b"#!/bin/sh\nexit 0\n",b"\x7fELF",b"",b"\x7fELF"+b"\x00"*160)):
            with self.subTest(body=body[:10]):
                # Each 0500 immutable fixture must be written only once.
                file=self.root/("bad-"+str(i))
                file.write_bytes(body)
                file.chmod(0o500)
                with self.assertRaises(V10NativeLinkageDenied):
                    scan_original_native_elf(binary=file)

    def test_elf_interpreter_attacker_substitution_denied(self):
        before=b"/lib64/ld-linux-x86-64.so.2"
        after=b"/lib64/ld-sneak-x86-64.so.2"
        self.assertEqual(len(before),len(after))
        modified=self.change_bytes(lambda x:x.replace(before,after,1))
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=modified)

    def test_unreviewed_native_external_soname_fails_closed(self):
        before=b"libc.so.6"
        after=b"libx.so.6"
        bad=self.change_bytes(lambda x:x.replace(before,after,1))
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)

    def test_rpath_and_runpath_refused_even_on_correctly_built_elf(self):
        bad=self.build("with-attacker-path",("-Wl,-rpath,/tmp/attacker",))
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)

    def test_executable_stack_denied(self):
        bad=self.build("with-executable-stack",("-Wl,-z,execstack",))
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)

    def test_missing_relro_denied(self):
        bad=self.build("without-relro",("-Wl,-z,norelro",))
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)

    def test_unsafe_elf_path_not_absolute_denied(self):
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=Path("relative-no-trust"))

    def test_symlinked_elf_and_hardlinked_elf_denied(self):
        link=self.root/"link"
        link.symlink_to(self.binary)
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=link)
        link.unlink()
        hard=self.root/"hard"
        os.link(self.binary,hard)
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=self.binary)

    def test_group_world_write_and_setuid_native_artifact_denied(self):
        for mode in (0o520,0o502,0o4500,0o2500):
            with self.subTest(mode=oct(mode)):
                self.binary.chmod(mode)
                with self.assertRaises(V10NativeLinkageDenied):
                    scan_original_native_elf(binary=self.binary)

    def test_nonexecutable_elf_denied(self):
        self.binary.chmod(0o400)
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=self.binary)

    def test_elf_phoff_out_of_bounds_denied(self):
        def patch(raw):
            mutable=bytearray(raw)
            # ELF64 e_phoff is at byte 32; make it past EOF.
            struct.pack_into("<Q",mutable,32,len(raw)+4096)
            return bytes(mutable)
        bad=self.change_bytes(patch)
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)

    def test_elf_phnum_extreme_denied(self):
        def patch(raw):
            mutable=bytearray(raw)
            struct.pack_into("<H",mutable,56,65534)
            return bytes(mutable)
        bad=self.change_bytes(patch)
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)

    def test_machine_other_than_x86_64_denied(self):
        def patch(raw):
            mutable=bytearray(raw)
            struct.pack_into("<H",mutable,18,183)  # AArch64
            return bytes(mutable)
        bad=self.change_bytes(patch)
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)

    def test_non_elf_injected_program_header_denied(self):
        def patch(raw):
            mutable=bytearray(raw)
            # Remove the actual PT_INTERP program header; irrelevant PT_PHDR
            # mutation must not be mistaken for a working denial test.
            start=struct.unpack_from("<Q",mutable,32)[0]
            width=struct.unpack_from("<H",mutable,54)[0]
            count=struct.unpack_from("<H",mutable,56)[0]
            for i in range(count):
                pos=start+i*width
                if struct.unpack_from("<I",mutable,pos)[0]==3:
                    struct.pack_into("<I",mutable,pos,0xffffffff)
                    return bytes(mutable)
            raise AssertionError("compiler did not emit PT_INTERP")
        bad=self.change_bytes(patch)
        with self.assertRaises(V10NativeLinkageDenied):
            scan_original_native_elf(binary=bad)


if __name__=="__main__":
    unittest.main()
