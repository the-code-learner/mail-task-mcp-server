"""Offline canonical OCI second wheel layer boundary and adversarial unit tests.

The full-original 66-wheel and real Rust Runner integration lives in a separate
CI-only suite; these local tests never pretend fake ZIP bytes satisfy the
original dependency lock. No network, Docker, real v9 or secrets.
"""
from __future__ import annotations

from io import BytesIO
import hashlib
from pathlib import Path
import os
import stat
import tarfile
import tempfile
import unittest

from v10_original_wheelhouse_oci_layer import (
    V10WheelLayerDenied,_WHEEL_PREFIX,_WHEEL_INVENTORY,
    _canonical_layer,_unpack_wheels,_wheel_entries,_wheel_name,
    _inventory,_digest,
)


class FrozenOriginalWheelOCILayerUnitTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-wheel-layer-unit-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.wheelhouse=self.root/"wheels"
        self.wheelhouse.mkdir(mode=0o700)
        self.filename="demo_example-1.0.0-py3-none-any.whl"
        self.data=b"independently fake bytes; never considered original wheels"
        self.files={_WHEEL_PREFIX+self.filename:self.data}
        self.lock={"demo-example":("1.0.0",_digest(self.data))}
        self.inventory=b'{"not_executable":true}'
        self.all={**self.files,_WHEEL_INVENTORY:self.inventory}

    def tar_with(self,modifier):
        data=_canonical_layer(self.all)
        members=[]
        with tarfile.open(fileobj=BytesIO(data),mode="r:") as archive:
            for m in archive:
                members.append((m,archive.extractfile(m).read()))
        modifier(members)
        out=BytesIO()
        with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tar:
            for m,raw in members:
                tar.addfile(m,BytesIO(raw))
        return out.getvalue()

    def test_exact_canonical_fixed_timestamp_uid_mode_order(self):
        tar=_canonical_layer(self.all)
        self.assertEqual(_unpack_wheels(tar),self.all)
        self.assertEqual(tar,_canonical_layer(dict(reversed(list(self.all.items())))))
        with tarfile.open(fileobj=BytesIO(tar),mode="r:") as a:
            for m in a.getmembers():
                self.assertEqual(m.uid,10001)
                self.assertEqual(m.gid,10001)
                self.assertEqual(m.mode,0o444)
                self.assertEqual(m.mtime,0)
                self.assertTrue(m.isfile())

    def test_realistic_long_platform_wheel_filename_uses_deterministic_pax(self):
        # Real CPython-manylinux wheel names may exceed USTAR's 100-byte
        # component limit. Never shorten the original SHA-pinned filename.
        filename="package_"+("a"*114)+"-1.0.0-py3-none-any.whl"
        self.assertGreater(len(filename),100)
        payload={
            _WHEEL_PREFIX+filename:b"long original-name wheel bytes",
            _WHEEL_INVENTORY:self.inventory,
        }
        tar=_canonical_layer(payload)
        self.assertEqual(_unpack_wheels(tar),payload)
        self.assertEqual(_canonical_layer(_unpack_wheels(tar)),tar)
        with tarfile.open(fileobj=BytesIO(tar),mode="r:") as archive:
            members=archive.getmembers()
            self.assertEqual(len(members),2)
            self.assertEqual(members[1].name,_WHEEL_PREFIX+filename)

    def test_untrusted_zip_slip_filename_refused(self):
        for bad in ("../demo.whl","./foo.whl","X/y.whl","/tmp/demo.whl",
                    "foo.whl/../bar.whl","x.whl\x00","-bad.whl",
                    "fake.py","", ".hidden.whl"):
            with self.subTest(bad=bad), self.assertRaises(V10WheelLayerDenied):
                _canonical_layer({_WHEEL_PREFIX+bad:b"anything"})

    def test_tar_altered_uid_and_executable_bit_fail(self):
        for change in (lambda m:setattr(m,"uid",0),
                       lambda m:setattr(m,"mode",0o777),
                       lambda m:setattr(m,"mtime",1)):
            with self.subTest(change=change):
                raw=self.tar_with(lambda items:change(items[0][0]))
                with self.assertRaises(V10WheelLayerDenied):
                    _unpack_wheels(raw)

    def test_reordered_members_fail(self):
        raw=self.tar_with(lambda items:items.reverse())
        with self.assertRaises(V10WheelLayerDenied):
            _unpack_wheels(raw)

    def test_duplicate_wheel_member_fail(self):
        raw=self.tar_with(lambda items:items.append(items[-1]))
        with self.assertRaises(V10WheelLayerDenied):
            _unpack_wheels(raw)

    def test_tar_symlink_member_fail(self):
        def mutate(items):
            entry=items[-1][0]
            entry.type=tarfile.SYMTYPE
            entry.linkname="/etc/passwd"
            entry.size=0
            items[-1]=(entry,b"")
        with self.assertRaises(V10WheelLayerDenied):
            _unpack_wheels(self.tar_with(mutate))

    def test_extra_unknown_tar_file_refused(self):
        with self.assertRaises(V10WheelLayerDenied):
            _canonical_layer({**self.all,"etc/shadow":b"secret"})
        with self.assertRaises(V10WheelLayerDenied):
            _canonical_layer({**self.all,_WHEEL_PREFIX+"evil.env":b"secret"})

    def test_missing_inventory_still_does_not_count_as_verified(self):
        raw=_canonical_layer(self.files)
        # A standalone wheel blob without the canonical inventory is not an
        # admissible OCI second layer even before any host signature checks.
        with self.assertRaises(V10WheelLayerDenied):
            _unpack_wheels(raw)

    def test_wheel_name_validation(self):
        self.assertEqual(_wheel_name(self.filename),("demo-example","1.0.0"))
        for bad in ("name-1.0.0.tar.gz","../../secret.whl","bad.whl",
                    "name-1.0.0.py", "name-1.0.0-missing-tags.whl"):
            with self.subTest(bad=bad), self.assertRaises(V10WheelLayerDenied):
                _wheel_name(bad)

    def test_original_wheel_bytes_sha_independently_checked(self):
        f=self.wheelhouse/self.filename
        f.write_bytes(self.data)
        self.assertEqual(_wheel_entries(self.wheelhouse,self.lock),self.files)
        with f.open("ab") as out:
            out.write(b"alter")
        with self.assertRaises(V10WheelLayerDenied):
            _wheel_entries(self.wheelhouse,self.lock)

    def test_unexpected_or_missing_wheel_and_versions_refused(self):
        f=self.wheelhouse/self.filename
        with self.assertRaises(V10WheelLayerDenied):
            _wheel_entries(self.wheelhouse,self.lock)
        f.write_bytes(self.data)
        for alternate in ("1.0.1","1.1.0","2.0.0"):
            with self.subTest(version=alternate),self.assertRaises(V10WheelLayerDenied):
                _wheel_entries(self.wheelhouse,{"demo-example":(alternate,_digest(self.data))})
        another=self.wheelhouse/"other-1.0.0-py3-none-any.whl"
        another.write_bytes(b"unknown")
        with self.assertRaises(V10WheelLayerDenied):
            _wheel_entries(self.wheelhouse,self.lock)

    @unittest.skipUnless(hasattr(os,"symlink"),"symlink unavailable")
    def test_symlink_wheel_and_linked_directory_refused(self):
        f=self.wheelhouse/self.filename
        f.write_bytes(self.data)
        linked=self.wheelhouse/"extra-1.0.0-py3-none-any.whl"
        linked.symlink_to(f)
        with self.assertRaises(V10WheelLayerDenied):
            _wheel_entries(self.wheelhouse,self.lock)
        linked.unlink()
        dirlink=self.root/"linked"
        dirlink.symlink_to(self.wheelhouse, target_is_directory=True)
        with self.assertRaises(V10WheelLayerDenied):
            _wheel_entries(dirlink,self.lock)

    def test_group_writable_wheel_refused(self):
        f=self.wheelhouse/self.filename
        f.write_bytes(self.data)
        f.chmod(0o664)
        with self.assertRaises(V10WheelLayerDenied):
            _wheel_entries(self.wheelhouse,self.lock)

    def test_manifest_binds_baseline_and_original_lock_and_no_cutover(self):
        raw=_inventory(self.files,b"git-source-lock","a"*40,"b"*64)
        self.assertIn(b'"not_executable":true',raw)
        self.assertIn(b'"production_ready":false',raw)
        self.assertIn(b'"live_cutover_authorized":false',raw)
        self.assertIn(_digest(b"git-source-lock").encode(),raw)
        self.assertIn(b'"baseline_first_party_manifest_sha256":"'+b"b"*64+b'"',raw)

    def test_random_noncanonical_tar_extra_trailing_bytes_denied(self):
        with self.assertRaises(V10WheelLayerDenied):
            _unpack_wheels(_canonical_layer(self.all)+b"unauthenticated suffix")


if __name__=="__main__":
    unittest.main()
