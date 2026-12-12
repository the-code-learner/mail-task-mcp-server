"""Original Rust Runner kernel death with a real separately forked Core.

NEVER kill the user's Core, only a disposable Python Core *child* inside
the no-network nonroot OCI. /proc checks pin the Rust process incarnation
and accept only actual exit or zombie (never an orphaned running Runner).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest


class OriginalCoreParentKernelDeathSIGKILLTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not hasattr(os,"pidfd_open")
            or not hasattr(socket,"SO_PEERCRED")
        ):
            self.fail("real Linux nonroot original parent-death SIGKILL only, no skips")
        self.binary=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        if not self.binary.is_file() or self.binary.is_symlink():
            self.fail("actual original Rust Wasmtime ELF mandatory")
        self.digest=hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.private=tempfile.TemporaryDirectory(
            prefix="v10-real-core-parent-kill-",dir="/tmp",
        )
        self.addCleanup(self.private.cleanup)
        self.root=Path(self.private.name)

    def cli(self,env):
        return subprocess.run(
            [str(self.binary),"--ipc-parent-fenced-smoke",
             str(self.root/"missing-parent.sock"),str(os.geteuid()),"1"],
            env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            timeout=8,check=False,
        )

    def test_strict_rust_fence_missing_original_core_parent_marker_refused(self):
        proc=self.cli({"POSTMASTER_V10_DEV_ONLY":"1","HOME":"/tmp"})
        self.assertNotEqual(proc.returncode,0)
        self.assertFalse((self.root/"missing-parent.sock").exists())

    def test_strict_rust_fence_forged_original_core_parent_pid_refused(self):
        proc=self.cli({
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_CORE_PARENT_PID":str(os.getpid()+500000),
            "HOME":"/tmp",
        })
        self.assertNotEqual(proc.returncode,0)
        self.assertFalse((self.root/"missing-parent.sock").exists())

    def test_strict_rust_fence_noncanonical_parent_marker_refused(self):
        proc=self.cli({
            "POSTMASTER_V10_DEV_ONLY":"1",
            "POSTMASTER_V10_CORE_PARENT_PID":"000"+str(os.getpid()),
            "HOME":"/tmp",
        })
        self.assertNotEqual(proc.returncode,0)
        self.assertFalse((self.root/"missing-parent.sock").exists())

    @staticmethod
    def _pid_state_and_start(pid:int)->tuple[str,str]|None:
        try:
            raw=Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except (FileNotFoundError,ProcessLookupError):
            return None
        # The executable comm can contain spaces and parentheses. Parse only
        # after the final ') ', then state is field3, start_time is field22.
        fields=raw.rsplit(") ",1)[1].split()
        if len(fields)<20:
            raise AssertionError("Linux /proc pid state unavailable")
        return fields[0],fields[19]

    def test_real_sigkill_original_core_parent_also_kills_rust_no_live_orphan(self):
        # The *child* is the actual parent of the compiled Rust Runner.
        # The main CI process NEVER changes its own PID or launches a
        # process that has access to real operator data/credentials.
        child_src=r"""
import asyncio,hashlib,json,os,signal,sys
from pathlib import Path
from postmaster.plugin_runner_process_host_v10 import OriginalV10CoreRunnerProcessHost
binary=Path(sys.argv[1])
root=Path(sys.argv[2])
digest=sys.argv[3]
host=OriginalV10CoreRunnerProcessHost(
    binary=binary,expected_original_binary_sha256=digest,
    private_ipc_directory=root,max_connections=2,
    explicit_development_opt_in=True,
)
async def run():
    report=await host.start()
    assert report["core_parent_kernel_uid_and_pid_required"] is True
    assert host.healthy_by_host()
    assert host._pidfd is not None
    print(json.dumps({"original_core_parent":os.getpid(),
                      "original_rust_runner":host.pinned_child_pid,
                      "pidfd_pinned":True}),flush=True)
    # This process is intentionally killed by its separate CI test parent.
    # No WIT request or provider call is ever sent by this child.
    while True:
        await asyncio.sleep(.2)
asyncio.run(run())
"""
        core=None
        rust_pid=None
        before=None
        try:
            core=subprocess.Popen(
                [sys.executable,"-c",child_src,
                 str(self.binary),str(self.root),self.digest],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={
                    "POSTMASTER_V10_DEV_ONLY":"1",
                    "HOME":"/tmp",
                    "PATH":"/usr/bin:/bin",
                    "PYTHONPATH":os.environ.get("PYTHONPATH",""),
                },
                close_fds=True,
            )
            readable,_,_=select.select([core.stdout],[],[],18)
            self.assertTrue(readable,"real Core-parent child never started Runner")
            line=core.stdout.readline()
            self.assertLessEqual(len(line),256)
            receipt=json.loads(line)
            self.assertEqual(receipt["original_core_parent"],core.pid)
            self.assertTrue(receipt["pidfd_pinned"])
            rust_pid=receipt["original_rust_runner"]
            self.assertIsInstance(rust_pid,int)
            self.assertGreater(rust_pid,1)
            self.assertNotEqual(rust_pid,core.pid)
            before=self._pid_state_and_start(rust_pid)
            self.assertIsNotNone(before)
            self.assertNotEqual(before[0],"Z")
            sock=self.root/"original-core-runner.sock"
            self.assertTrue(sock.exists())
            # Kernel event under test: parent is physically killed, never a
            # cooperative Python shutdown or Runner terminate() call.
            os.kill(core.pid,signal.SIGKILL)
            self.assertEqual(core.wait(timeout=5),-signal.SIGKILL)
            alive=False
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                after=self._pid_state_and_start(rust_pid)
                if (
                    after is None
                    or after[0] in ("Z","X","x")
                    or after[1]!=before[1]
                ):
                    break
                time.sleep(.025)
            else:
                alive=True
            self.assertFalse(alive,"Rust orphan survived genuine Core SIGKILL")
            # A stale Unix socket pathname must not accept connections from
            # a different process after Rust parent-death fencing.
            if sock.exists():
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                    conn.settimeout(1)
                    with self.assertRaises((ConnectionRefusedError,FileNotFoundError,OSError)):
                        conn.connect(str(sock))
        finally:
            if core is not None:
                if core.poll() is None:
                    core.kill()
                core.wait(timeout=5)
                core.stdout.close()
            # If a defect leaves Rust alive, fail closed *and* kill this
            # disposable CI child before releasing test resources.
            if rust_pid is not None:
                after=self._pid_state_and_start(rust_pid)
                if after is not None and after[0] not in ("Z","X","x"):
                    if before is not None and after[1]==before[1]:
                        os.kill(rust_pid,signal.SIGKILL)


if __name__=="__main__":
    unittest.main()
