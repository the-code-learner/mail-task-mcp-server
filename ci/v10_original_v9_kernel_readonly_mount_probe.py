"""Real Linux VFS read-only mount acceptance of original v9 DATA source.

This module runs only in an explicitly disposable OCI, UID65532,
network=none, rootfs read-only with one synthetic source bind-mounted
read-only at /original-v9. Runtime never connects to SMTP, any user
Postmaster, Portainer, external provider or network service.
"""
from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import stat
import tempfile
import unittest

from v10_original_v9_sqlite_physical_freeze_gate import (
    OriginalV9SQLitePhysicalFreezeDenied,
    OriginalV9SQLitePhysicalFreezeGateV10,
)

_SOURCE=Path("/original-v9")


class OriginalV9RealKernelReadOnlyMountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.getegid()!=65532
            or not hasattr(os,"ST_RDONLY")
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or {name for _,name in socket.if_nameindex()}!={"lo"}
            or Path("/data").exists()
            or Path("/var/run/docker.sock").exists()
        ):
            raise AssertionError(
                "requires genuine no-network isolated nonroot 65532 Core fixture"
            )
        root=_SOURCE.lstat()
        if (
            not stat.S_ISDIR(root.st_mode)
            or root.st_uid!=65532
            or stat.S_IMODE(root.st_mode)!=0o700
            or not os.statvfs(_SOURCE).f_flag & os.ST_RDONLY
            or _SOURCE.is_symlink()
        ):
            raise AssertionError(
                "original synthetic source must be true kernel read-only bind"
            )
        cls.key=secrets.token_bytes(32)
        cls.files=tuple(_SOURCE/name for name in (
            "analytics.db","scheduler.db",
        ))
        for path in cls.files:
            info=path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid!=65532
                or stat.S_IMODE(info.st_mode)!=0o600
                or info.st_nlink!=1
            ):
                raise AssertionError("incorrect synthetic original SQLite inode")

    def guard(self,*,source=_SOURCE,require_readonly=True):
        return OriginalV9SQLitePhysicalFreezeGateV10(
            original_v9_data_root=source,
            independent_host_hmac_key=self.key,
            explicit_original_writers_stopped=True,
            explicit_core_development_review_only=True,
            require_kernel_readonly_mount=require_readonly,
        )

    @staticmethod
    def original_sha():
        return tuple(
            hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (
                _SOURCE/"analytics.db",
                _SOURCE/"scheduler.db",
            )
        )

    def test_real_vfs_ro_st_RDONLY_flag_not_merely_chmod_bits(self):
        self.assertNotEqual(
            os.statvfs(_SOURCE).f_flag & os.ST_RDONLY,0,
        )
        self.assertFalse(
            os.statvfs(Path("/tmp")).f_flag & os.ST_RDONLY,
        )
        self.assertEqual(self.original_sha(),self.original_sha())

    def test_kernel_ro_hmac_pin_is_rechecked_without_original_sqlite_write(self):
        before=self.original_sha()
        gate=self.guard()
        for _ in range(5):
            receipt=gate.audit_exact_original_source_without_sqlite_by_host()
            self.assertTrue(receipt.kernel_readonly_source_mount_verified)
            self.assertTrue(receipt.readonly_fd_only)
            self.assertEqual(receipt.original_database_count,2)
            self.assertEqual(receipt.original_sidecar_count,0)
            self.assertFalse(receipt.smtp_or_worker_authorized)
            self.assertFalse(receipt.automatic_retry_allowed)
            self.assertFalse(receipt.cutover_authorized)
            self.assertFalse(receipt.production_ready)
        self.assertEqual(self.original_sha(),before)

    def test_actual_kernel_denies_original_sqlite_open_for_writing(self):
        before=self.original_sha()
        for file in self.files:
            with self.assertRaises(OSError) as exc:
                fd=os.open(file,os.O_WRONLY|os.O_NOFOLLOW)
                os.close(fd)
            self.assertIn(exc.exception.errno,(errno.EROFS,errno.EACCES))
        self.guard().audit_exact_original_source_without_sqlite_by_host()
        self.assertEqual(self.original_sha(),before)

    def test_actual_kernel_denies_original_inode_unlink_and_rename(self):
        before=self.original_sha()
        path=self.files[0]
        with self.assertRaises(OSError) as exc:
            os.unlink(path)
        self.assertIn(exc.exception.errno,(errno.EROFS,errno.EACCES))
        with self.assertRaises(OSError) as exc:
            os.rename(path,_SOURCE/"changed.db")
        self.assertIn(exc.exception.errno,(errno.EROFS,errno.EACCES))
        self.assertEqual(self.original_sha(),before)
        self.guard().audit_exact_original_source_without_sqlite_by_host()

    def test_actual_kernel_denies_new_sqlite_wal_and_create(self):
        before=self.original_sha()
        for path in (_SOURCE/"analytics.db-wal",_SOURCE/"new.sqlite3"):
            with self.assertRaises(OSError) as exc:
                fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                os.close(fd)
            self.assertIn(exc.exception.errno,(errno.EROFS,errno.EACCES))
            self.assertFalse(path.exists())
        self.guard().audit_exact_original_source_without_sqlite_by_host()
        self.assertEqual(self.original_sha(),before)

    def test_sqlite3_direct_rw_sql_update_refused_by_kernel_ro_mount(self):
        before=self.original_sha()
        try:
            with sqlite3.connect(
                "file:"+str(self.files[0])+"?mode=rw",
                uri=True,timeout=2,
            ) as db:
                db.execute("PRAGMA user_version=54321")
        except (sqlite3.OperationalError,PermissionError):
            pass
        else:
            self.fail(
                "actual direct SQLite write unexpectedly succeeded on kernel ro mount"
            )
        self.guard().audit_exact_original_source_without_sqlite_by_host()
        self.assertEqual(self.original_sha(),before)

    def test_readonly_mount_enforcement_refuses_untrusted_writable_scratch(self):
        scratch=Path(tempfile.mkdtemp(prefix="v10-untrusted-owned-source-",dir="/tmp"))
        self.addCleanup(lambda: scratch.rmdir())
        scratch.chmod(0o700)
        test=scratch/"store.db"
        test.write_bytes(self.files[0].read_bytes())
        test.chmod(0o444)
        self.addCleanup(lambda: test.unlink(missing_ok=True))
        self.assertFalse(os.statvfs(scratch).f_flag & os.ST_RDONLY)
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied):
            self.guard(source=scratch,require_readonly=True)
        self.assertEqual(self.original_sha(),self.original_sha())

    def test_no_weak_host_key_untrusted_mounted_file_or_source_escape(self):
        with self.assertRaises(OriginalV9SQLitePhysicalFreezeDenied) as cm:
            OriginalV9SQLitePhysicalFreezeGateV10(
                original_v9_data_root=_SOURCE,
                independent_host_hmac_key=b"x"*16,
                explicit_original_writers_stopped=True,
                explicit_core_development_review_only=True,
                require_kernel_readonly_mount=True,
            )
        self.assertNotIn(str(_SOURCE),str(cm.exception))
        self.assertNotIn("analytics.db",str(cm.exception))
        self.assertFalse((_SOURCE/"unknown.sqlite").exists())
        self.guard().audit_exact_original_source_without_sqlite_by_host()


if __name__=="__main__":
    unittest.main()
