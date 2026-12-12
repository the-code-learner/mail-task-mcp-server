"""26 original migrated SMTP restart HMAC witness physical inode tests.

Synthetic witness and HMAC keys ONLY. Linux /tmp private files, no SMTP,
provider, operator installation, original v9 DATA or external network.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest.mock import patch

from v10_original_mail_restart_witness_pin import (
    V10OriginalMailWitnessPinDenied,read_pinned_original_mail_witness,
)

_VERSION="postmaster.v10.preproduction.original-migrated-mail-owner-runtime.v1"
_FIELDS=frozenset((
    "kind","original_manifest_sha256","generation_sha256",
    "original_scheduler_sha256","original_smtp_replay_sha256",
    "original_working_scheduler_sha256","original_pending_held_jobs",
    "owner_consent_created","worker_started","smtp_started",
    "live_cutover_authorized",
))


class OriginalV9MigratedOwnerRestartWitnessPhysicalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(
            prefix="v10-original-owner-restart-witness-",
        )
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.owner=self.root/"owner-private"
        self.owner.mkdir(mode=0o700)
        self.path=self.owner/"source.v1.json"
        self.key=bytes(range(32))
        self.payload={
            "kind":_VERSION,
            "original_manifest_sha256":"a"*64,
            "generation_sha256":"b"*64,
            "original_scheduler_sha256":"c"*64,
            "original_smtp_replay_sha256":"d"*64,
            "original_working_scheduler_sha256":"e"*64,
            "original_pending_held_jobs":1,
            "owner_consent_created":False,
            "worker_started":False,
            "smtp_started":False,
            "live_cutover_authorized":False,
        }
        self.write()

    def encoded(self,payload=None,key=None,version=None):
        data=self.payload if payload is None else payload
        secret=self.key if key is None else key
        ver=_VERSION if version is None else version
        mac=hmac.new(secret,(
            ver+"\0"+json.dumps(
                data,sort_keys=True,separators=(",",":"),ensure_ascii=True,
            )
        ).encode("ascii"),hashlib.sha256).hexdigest()
        return (json.dumps(
            {**data,"hmac_sha256":mac},sort_keys=True,
            separators=(",",":"),ensure_ascii=True,
        )+"\n").encode("ascii")

    def write(self,raw=None):
        self.path.write_bytes(self.encoded() if raw is None else raw)
        self.path.chmod(0o600)

    def verify(self,**kwargs):
        return read_pinned_original_mail_witness(
            kwargs.pop("path",self.path),
            kwargs.pop("key",self.key),
            version=kwargs.pop("version",_VERSION),
            required_fields=kwargs.pop("fields",_FIELDS),
            **kwargs,
        )

    def denied(self,**kwargs):
        with self.assertRaises(V10OriginalMailWitnessPinDenied) as err:
            self.verify(**kwargs)
        self.assertEqual(str(err.exception),
                         "original migrated SMTP restart witness physical admission denied")
        self.assertNotIn(str(self.owner),str(err.exception))
        self.assertNotIn(self.key.hex(),str(err.exception))

    def test_exact_signed_original_witness_loads_from_pinned_inode(self):
        self.assertEqual(self.verify(),self.payload)

    def test_read_only_witness_never_changes_original_inode_or_bytes(self):
        old=self.path.lstat()
        raw=self.path.read_bytes()
        for _ in range(10):
            self.assertEqual(self.verify(),self.payload)
        new=self.path.lstat()
        self.assertEqual(raw,self.path.read_bytes())
        self.assertEqual(
            (old.st_dev,old.st_ino,old.st_mtime_ns,old.st_ctime_ns),
            (new.st_dev,new.st_ino,new.st_mtime_ns,new.st_ctime_ns),
        )

    def test_no_open_file_descriptors_left_after_normal_read(self):
        def source_fds():
            s=self.path.stat()
            found=0
            for fd in Path("/proc/self/fd").iterdir():
                try:
                    fs=fd.stat()
                except FileNotFoundError:
                    continue
                found+=(fs.st_dev,fs.st_ino)==(s.st_dev,s.st_ino)
            return found
        self.assertEqual(source_fds(),0)
        self.verify()
        self.assertEqual(source_fds(),0)

    def test_wrong_host_hmac_key_denied(self):
        self.denied(key=bytes(reversed(range(32))))

    def test_wrong_exact_version_denied(self):
        self.denied(version="postmaster.v10.preproduction.other.v1")

    def test_invalid_key_type_or_length_denied(self):
        for key in (b"",b"short",b"x"*33,"synthetic-not-bytes"):
            self.denied(key=key)

    def test_malformed_version_or_field_contract_denied(self):
        for version in ("", "v9", "postmaster.v10."+"X"*200):
            self.denied(version=version)
        for fields in ((),[],("kind","kind")):
            self.denied(fields=fields)

    def test_relative_witness_path_denied(self):
        self.denied(path=Path("source.v1.json"))

    def test_missing_witness_denied(self):
        self.path.unlink()
        self.denied()

    def test_symlink_witness_denied_without_following(self):
        other=self.root/"valid-synthetic-external-receipt.json"
        self.path.rename(other)
        self.path.symlink_to(other)
        self.denied()

    def test_hardlinked_witness_denied_even_with_valid_hmac(self):
        os.link(self.path,self.root/"synthetic-owner-receipt-hardlink")
        self.denied()

    def test_fifo_witness_denied_before_any_blocking_read(self):
        self.path.unlink()
        os.mkfifo(self.path,0o600)
        self.denied()

    def test_directory_witness_denied(self):
        self.path.unlink()
        self.path.mkdir()
        self.denied()

    def test_nonprivate_owner_directory_denied(self):
        self.owner.chmod(0o750)
        self.denied()

    def test_owner_symlink_directory_denied(self):
        moved=self.root/"private-original"
        self.owner.rename(moved)
        self.owner.symlink_to(moved,target_is_directory=True)
        self.denied()

    def test_world_readable_witness_denied(self):
        self.path.chmod(0o644)
        self.denied()

    def test_zero_byte_or_oversized_witness_denied(self):
        for data in (b"",b"X"*4097):
            self.write(data)
            self.denied()

    def test_truncated_valid_hmac_json_denied(self):
        self.write(self.encoded()[:42])
        self.denied()

    def test_duplicate_json_keys_denied_even_if_valid_fields_present(self):
        raw=self.encoded()
        self.write(raw.replace(b'"kind":',b'"kind":"synthetic-extra","kind":',1))
        self.denied()

    def test_unknown_extra_field_denied_even_with_valid_recomputed_mac(self):
        value={**self.payload,"new_untrusted_replay_approval":True}
        self.write(self.encoded(value))
        self.denied()

    def test_missing_required_signed_field_denied(self):
        value={k:v for k,v in self.payload.items() if k!="smtp_started"}
        self.write(self.encoded(value))
        self.denied()

    def test_rewritten_signed_payload_with_stale_hmac_denied(self):
        raw=self.encoded().replace(
            b'"original_pending_held_jobs":1',
            b'"original_pending_held_jobs":0',
        )
        self.write(raw)
        self.denied()

    def test_symlink_swap_after_lstat_before_open_denied(self):
        original_open=os.open
        moved=self.root/"old-valid-signed-receipt"
        swapped=False
        def redirect(path,flags,*args,**kwargs):
            nonlocal swapped
            if str(path)==str(self.path) and not swapped:
                swapped=True
                self.path.rename(moved)
                self.path.symlink_to(moved)
            return original_open(path,flags,*args,**kwargs)
        with patch("v10_original_mail_restart_witness_pin.os.open",side_effect=redirect):
            self.denied()
        self.assertTrue(swapped)

    def test_same_bytes_inode_swap_after_open_denied(self):
        replacement=self.root/"identical-signed-witness"
        shutil.copy2(self.path,replacement)
        original_fstat=os.fstat
        changed=False
        def replace_before_fstat(fd):
            nonlocal changed
            if not changed:
                changed=True
                os.replace(replacement,self.path)
            return original_fstat(fd)
        with patch("v10_original_mail_restart_witness_pin.os.fstat",side_effect=replace_before_fstat):
            self.denied()
        self.assertTrue(changed)

    def test_same_bytes_inode_swap_after_read_denied(self):
        replacement=self.root/"identical-after-read"
        shutil.copy2(self.path,replacement)
        original_lstat=Path.lstat
        calls=0
        def replace_before_final_lstat(path,*args,**kwargs):
            nonlocal calls
            if path==self.path:
                calls+=1
                if calls==2:
                    os.replace(replacement,self.path)
            return original_lstat(path,*args,**kwargs)
        with patch("v10_original_mail_restart_witness_pin.Path.lstat",
                   autospec=True,side_effect=replace_before_final_lstat):
            self.denied()
        self.assertEqual(calls,2)

    def test_exact_hmac_is_bound_to_original_runtime_generation(self):
        value={**self.payload,"generation_sha256":"f"*64}
        self.write(self.encoded(value))
        loaded=self.verify()
        self.assertEqual(loaded["generation_sha256"],"f"*64)
        self.assertNotEqual(loaded,self.payload)
        self.assertFalse(loaded["owner_consent_created"])


if __name__=="__main__":
    unittest.main()
