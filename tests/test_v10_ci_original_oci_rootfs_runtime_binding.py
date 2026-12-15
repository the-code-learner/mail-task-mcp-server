"""Twelve in-memory Docker-save/rootfs overlay tests, no network/Docker.

These cases test the independently read, ordered LAYER representation that
links authenticated full OCI TAR bytes to the actual live Core/Rust runtime.
Real exported OCI and actual compiled binaries run in a separate mandatory
source-built UID65532 integration case; never infer production approval.
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from v10_original_oci_rootfs_runtime_binding import (
    _REL,_OWNER_REL,_current_rootfs_digests,_normal_member,
    V10OriginalOCIImageRuntimeBindingDenied,
)

_ENTRY = _REL["entrypoint"]
_RUNNER = _REL["rust_runner"]


class OCIImageExactRuntimeRootfsOverlayTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(
            prefix="v10-oci-runtime-byte-inode-overlay-",
        )
        self.addCleanup(tmp.cleanup)
        self.archive=Path(tmp.name)/"offline-original-image.tar"
        self.original={path:(name+"-reviewed-source").encode()
                       for name,path in _REL.items()}

    def _layer(self, *, files=None,other=None)->bytes:
        files=self.original if files is None else files
        content=io.BytesIO()
        with tarfile.open(fileobj=content,mode="w") as tar:
            for path,payload in files.items():
                member=tarfile.TarInfo(path)
                member.uid=65532
                member.gid=65532
                member.mode=0o500 if path.endswith(
                    ("postmaster-plugin-runner","postmaster-v10-linux-fence")
                ) else 0o644
                if isinstance(payload,bytes):
                    member.size=len(payload)
                    tar.addfile(member,io.BytesIO(payload))
                else:
                    member.type=payload["type"]
                    member.linkname=payload.get("linkname","")
                    tar.addfile(member)
            for path,member_type in (other or {}).items():
                entry=tarfile.TarInfo(path)
                entry.type=member_type
                entry.uid=65532
                entry.gid=65532
                tar.addfile(entry)
        return content.getvalue()

    def _make(self,layers:list[bytes]) -> None:
        manifest={"Layers":[f"layer-{i}/layer.tar" for i in range(len(layers))]}
        with tarfile.open(self.archive,"w") as tar:
            encoded=json.dumps([manifest],sort_keys=True).encode()
            m=tarfile.TarInfo("manifest.json")
            m.size=len(encoded)
            tar.addfile(m,io.BytesIO(encoded))
            for i,layer in enumerate(layers):
                m=tarfile.TarInfo(f"layer-{i}/layer.tar")
                m.size=len(layer)
                tar.addfile(m,io.BytesIO(layer))

    def verify(self):
        return _current_rootfs_digests(archive=self.archive)

    def test_eight_first_party_core_and_rust_members_bound_exactly(self):
        self._make([self._layer()])
        result=self.verify()
        self.assertEqual(set(result),set(self.original))
        for path,value in self.original.items():
            self.assertEqual(result[path][0],hashlib.sha256(value).hexdigest())
            self.assertEqual(result[path][1],len(value))
            self.assertEqual(result[path][2:4],(65532,65532))

    def test_packaged_owner_modules_mandatory_when_requested(self):
        self._make([self._layer()])
        with self.assertRaises(PermissionError):
            _current_rootfs_digests(archive=self.archive,require_packaged_owner_runtime=True)
        extra={path:(name+"-reviewed-baked").encode() for name,path in _OWNER_REL.items()}
        self._make([self._layer(files={**self.original,**extra})])
        result=_current_rootfs_digests(archive=self.archive,require_packaged_owner_runtime=True)
        self.assertEqual(set(result),set(self.original)|set(extra))
        for path,value in extra.items():
            self.assertEqual(result[path][0],hashlib.sha256(value).hexdigest())

    def test_packaged_owner_directory_whiteout_or_symlink_denied(self):
        extra={path:b"baked" for path in _OWNER_REL.values()}
        base=self._layer(files={**self.original,**extra})
        for layer in (
            self._layer(files={},other={"opt/postmaster/.wh.operator":tarfile.REGTYPE}),
            self._layer(files={"opt/postmaster/operator":{"type":tarfile.SYMTYPE,"linkname":"/tmp"}}),
        ):
            self._make([base,layer])
            with self.assertRaises(PermissionError):
                _current_rootfs_digests(archive=self.archive,require_packaged_owner_runtime=True)

    def test_multiple_layers_choose_final_byte_not_older_rust_or_core(self):
        newer=b"replaced-after-base-in-actual-signed-runtime-rootfs"
        self._make([
            self._layer(),self._layer(files={_RUNNER:newer,_ENTRY:newer}),
        ])
        result=self.verify()
        self.assertEqual(result[_RUNNER][0],hashlib.sha256(newer).hexdigest())
        self.assertEqual(result[_ENTRY][0],hashlib.sha256(newer).hexdigest())
        self.assertNotEqual(
            result[_RUNNER][0],
            hashlib.sha256(self.original[_RUNNER]).hexdigest(),
        )

    def test_missing_original_core_signed_admission_refused(self):
        content=dict(self.original)
        content.pop(_REL["signed_live_admission"])
        self._make([self._layer(files=content)])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()

    def test_duplicate_runner_entries_in_one_layer_refused(self):
        first=self._layer()
        with tarfile.open(fileobj=io.BytesIO(first),mode="r:") as original:
            data=[(m.name,original.extractfile(m).read()) for m in original
                  if m.isfile()]
        content=io.BytesIO()
        with tarfile.open(fileobj=content,mode="w") as tar:
            for name,payload in [*data,(_RUNNER,b"attacker-shadow")]:
                m=tarfile.TarInfo(name)
                m.uid=m.gid=65532
                m.size=len(payload)
                tar.addfile(m,io.BytesIO(payload))
        self._make([content.getvalue()])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()

    def test_target_symlink_runner_denied_instead_of_followed(self):
        content=dict(self.original)
        content[_RUNNER]={"type":tarfile.SYMTYPE,
                          "linkname":"../../foreign-root"}
        self._make([self._layer(files=content)])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()

    def test_target_hardlink_core_entrypoint_denied(self):
        content=dict(self.original)
        content[_ENTRY]={"type":tarfile.LNKTYPE,"linkname":_RUNNER}
        self._make([self._layer(files=content)])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()

    def test_parent_directory_symlink_denied_even_with_valid_children(self):
        self._make([self._layer(other={"opt/postmaster/bin":tarfile.SYMTYPE})])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()

    def test_runner_whiteout_denied_even_if_other_files_remain(self):
        self._make([
            self._layer(),
            self._layer(files={},other={
                "opt/postmaster/bin/.wh.postmaster-plugin-runner":
                    tarfile.REGTYPE,
            }),
        ])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()

    def test_parent_opaque_whiteout_denied_not_silently_ignored(self):
        self._make([
            self._layer(),
            self._layer(files={},other={
                "opt/postmaster/scripts/.wh..wh..opq":tarfile.REGTYPE,
            }),
        ])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()

    def test_whiteout_of_unrelated_python_cache_does_not_change_runtime(self):
        self._make([
            self._layer(),
            self._layer(files={},other={
                "var/cache/.wh.unrelated-test-cache":tarfile.REGTYPE,
            }),
        ])
        self.assertEqual(set(self.verify()),set(self.original))

    def test_encoded_traversal_absolute_and_backslash_refused(self):
        for path in ("/opt/postmaster/bin/x","opt/../foreign",
                     "opt\\postmaster\\bin","bad\nname","bad//name"):
            with self.subTest(path=path):
                with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
                    _normal_member(path)

    def test_relevant_parent_file_alias_denied_before_runner_claim(self):
        self._make([
            self._layer(other={"opt/postmaster":tarfile.REGTYPE}),
        ])
        with self.assertRaises(V10OriginalOCIImageRuntimeBindingDenied):
            self.verify()


if __name__=="__main__":
    unittest.main()
