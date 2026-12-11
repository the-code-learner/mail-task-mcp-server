"""Real Linux pidfd negative contracts; ephemeral child PIDs only."""
from __future__ import annotations

import os
import select
import signal
import subprocess
import sys
import time
import unittest

from v10_original_v9_host_writer_pidfd_handoff import (
    _pidfd_exited,_require_exited,
)


@unittest.skipUnless(
    sys.platform.startswith("linux") and hasattr(os,"pidfd_open"),
    "this CI must run on a Linux kernel with pidfd",
)
class OriginalV9HostPidfdTests(unittest.TestCase):
    def setUp(self):
        self.child=subprocess.Popen(
            [sys.executable,"-c","import time;time.sleep(30)"],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,close_fds=True,
        )
        self.addCleanup(self.cleanup_child)
        self.fd=os.pidfd_open(self.child.pid)
        self.addCleanup(os.close,self.fd)

    def cleanup_child(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait(timeout=5)

    def terminate_and_wait(self,sig=signal.SIGKILL):
        self.child.send_signal(sig)
        self.child.wait(timeout=5)
        deadline=time.monotonic()+3
        while not _pidfd_exited(self.fd) and time.monotonic()<deadline:
            time.sleep(.01)
        self.assertTrue(_pidfd_exited(self.fd))

    def test_running_real_pidfd_is_not_exit_proof(self):
        self.assertFalse(_pidfd_exited(self.fd))
        self.assertIsNone(self.child.poll())

    def test_running_original_writer_denies_admission(self):
        with self.assertRaises(RuntimeError):
            _require_exited(self.fd,was_supervisor_observed_alive=True)

    def test_sigkill_causes_kernel_pidfd_exit(self):
        self.terminate_and_wait()

    def test_sigkill_then_trusted_observation_admits(self):
        self.terminate_and_wait()
        _require_exited(self.fd,was_supervisor_observed_alive=True)

    def test_sigterm_then_trusted_observation_admits(self):
        self.terminate_and_wait(signal.SIGTERM)
        _require_exited(self.fd,was_supervisor_observed_alive=True)

    def test_missing_trusted_original_observation_denies_even_after_exit(self):
        self.terminate_and_wait()
        with self.assertRaises(RuntimeError):
            _require_exited(self.fd,was_supervisor_observed_alive=False)

    def test_readable_regular_file_is_not_pidfd(self):
        fd=os.open(__file__,os.O_RDONLY)
        try:
            with self.assertRaises(RuntimeError):
                _pidfd_exited(fd)
        finally:
            os.close(fd)

    def test_signalled_pipe_is_not_pidfd(self):
        read,write=os.pipe()
        try:
            os.close(write)
            with self.assertRaises(RuntimeError):
                _pidfd_exited(read)
        finally:
            os.close(read)

    def test_closed_descriptor_is_not_valid_pidfd(self):
        read,write=os.pipe()
        os.close(read)
        os.close(write)
        # Reusing a just-closed FD number is possible; the pidfd type
        # validation must still fail closed regardless of this race.
        if read!=self.fd:
            with self.assertRaises(RuntimeError):
                _pidfd_exited(read)


if __name__=="__main__":
    unittest.main()
