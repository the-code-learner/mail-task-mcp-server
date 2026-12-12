"""Crash/exception safety for partial cgroup admission (synthetic only).

Temporary files here emulate cgroupfs control pseudo-files and cannot prove
real kernel containment; optional real-kernel tests cover actual cgroup v2.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from postmaster.plugin_linux_cgroup_v10 import CoreLinuxCgroupV2Admission
from postmaster.plugin_signed_wasm_package_v10 import SignedWasmPackageDenied
from postmaster.plugin_signed_wasm_installer_v10 import SignedExternalRunnerSession


class IncompleteCgroupAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.gate=CoreLinuxCgroupV2Admission(delegated_root=self.root)

    def test_partially_moved_pid_stays_tracked_until_explicit_abort(self):
        token="d"*24
        real_read=Path.read_text

        def forged_membership(path,*args,**kwargs):
            if path.name=="cgroup.procs":
                return "999999"
            return real_read(path,*args,**kwargs)

        with (mock.patch.object(self.gate,"_verify_root"),
              mock.patch.object(Path,"read_text",forged_membership)):
            with self.assertRaises(SignedWasmPackageDenied):
                self.gate.admit_before_wasm(child_pid=os.getpid(),token=token)
        directory=self.root/("signed-"+token)
        self.assertIn(directory,self.gate._pending)
        self.assertNotIn(directory,self.gate._active)
        self.assertTrue(directory.is_dir())
        self.assertEqual((directory/"cgroup.procs").read_text(),str(os.getpid()))
        # Can't remove a cgroup that still contains an active PID.
        with mock.patch.object(self.gate,"_verify_root"):
            self.assertFalse(self.gate.abort_admission_by_host(token=token))
        self.assertIn(directory,self.gate._pending)

        # Now emulate a *reaped* child and kernel pseudo-files that don't
        # prevent rmdir of an empty cgroupfs directory.
        (directory/"cgroup.procs").write_text("")
        original_rmdir=Path.rmdir
        def cgroupfs_rmdir(path):
            if path==directory:
                for pseudo_file in path.iterdir():
                    pseudo_file.unlink()
            return original_rmdir(path)
        with (mock.patch.object(self.gate,"_verify_root"),
              mock.patch.object(Path,"rmdir",cgroupfs_rmdir)):
            self.assertTrue(self.gate.abort_admission_by_host(token=token))
        self.assertFalse(directory.exists())
        self.assertEqual(self.gate._pending,set())
        self.assertTrue(self.gate.abort_admission_by_host(token=token))

    def test_foreign_token_never_touches_foreign_group(self):
        token="e"*24
        foreign=self.root/("signed-"+token)
        foreign.mkdir()
        (foreign/"cgroup.procs").write_text("777")
        self.assertTrue(self.gate.abort_admission_by_host(token=token))
        self.assertEqual((foreign/"cgroup.procs").read_text(),"777")
        with self.assertRaises(SignedWasmPackageDenied):
            self.gate.abort_admission_by_host(token="../danger")

    def test_launch_failure_calls_abort_even_if_admission_did_not_return(self):
        src=(Path(__file__).parents[1]/
             "src/postmaster/plugin_signed_wasm_installer_v10.py").read_text()
        assert "cgroup_token = secrets.token_hex(12)" in src
        assert "abort_admission_by_host(" in src
        self.assertLess(src.index("proc.wait(timeout=3)"),
                        src.index("abort_admission_by_host("))
        self.assertIn("cleanup_ok = self._cgroup_admission.abort_admission_by_host",src)


    def test_signed_worker_stop_is_idempotent_under_concurrent_host_calls(self):
        path=self.root/"test-signed.sock"
        path.write_text("")
        proc=subprocess.Popen(
            [sys.executable,"-c","import time; time.sleep(20)"],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,start_new_session=True,
        )
        session=SignedExternalRunnerSession(
            artifact=None,generation=1,path=path,uid=os.getuid(),
            process=proc,
        )
        errors=[]
        try:
            def stop_once():
                try:
                    session.stop()
                except Exception as exc:
                    errors.append(exc)
            workers=[threading.Thread(target=stop_once) for _ in range(4)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=8)
                self.assertFalse(worker.is_alive())
            self.assertEqual(errors,[])
            self.assertIsNotNone(proc.poll())
            self.assertFalse(path.exists())
            self.assertTrue(session._closed)
            session.stop()
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)


if __name__=="__main__":
    unittest.main()
