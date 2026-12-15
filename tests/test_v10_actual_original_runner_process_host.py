"""Actual original Wasmtime binary Core-parent process host, Linux OCI only.

No mock process or guest. An unreviewed same-UID process must fail the
original Rust SO_PEERCRED exact parent PID check before any request JSON.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from postmaster.plugin_runner_process_host_v10 import (
    OriginalV10CoreRunnerProcessHost,OriginalV10RunnerProcessDenied,_kernel_status,
)
from postmaster.plugin_runner_ipc_v10 import RunnerIPCRejected
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact


_MINIMAL_COMPONENT=b"\0asm\r\0\x01\0"


class RealOriginalV10ParentPinnedRunnerHostTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or not hasattr(socket,"SO_PEERCRED")
        ):
            self.fail("mandatory nonroot real Linux original Runner host, no skip")
        self.binary=Path("/opt/postmaster/bin/postmaster-plugin-runner")
        if not self.binary.is_file() or self.binary.is_symlink():
            self.fail("original compiled Rust Wasmtime Runner required")
        self.expected=hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.private=tempfile.TemporaryDirectory(prefix="v10-real-runner-host-",dir="/tmp")
        self.addCleanup(self.private.cleanup)
        self.root=Path(self.private.name)
        self.identity=VerifiedArtifact(
            "com.postmaster.smoke","inst_smoke123",
            hashlib.sha256(_MINIMAL_COMPONENT).hexdigest(),
        )

    def host(self,*,binary=None,digest=None,connections=2,optin=True,root=None):
        return OriginalV10CoreRunnerProcessHost(
            binary=self.binary if binary is None else binary,
            expected_original_binary_sha256=self.expected if digest is None else digest,
            private_ipc_directory=self.root if root is None else root,
            max_connections=connections,
            explicit_development_opt_in=optin,
        )

    def test_exact_pinned_original_rust_parent_wit_probe_works(self):
        async def run():
            h=self.host(connections=1)
            report=await h.start()
            try:
                self.assertTrue(report["actual_rust_runner_process_spawned"])
                self.assertTrue(report["core_parent_kernel_uid_and_pid_required"])
                self.assertTrue(report["runner_pid_pinned_for_python_core_peer"])
                self.assertTrue(report["actual_runner_additional_kernel_seccomp_filter_verified"])
                self.assertTrue(report["mandatory_runner_landlock_and_negative_checks_before_Wasmtime"])
                self.assertTrue(report["runner_no_new_privileges_and_clean_null_stdio"])
                nnp,mode,filters=_kernel_status(h.pinned_child_pid)
                self.assertEqual((nnp,mode),(1,2))
                self.assertGreater(filters,_kernel_status(os.getpid())[2])
                self.assertFalse((self.root/".runner-kernel-probe-denied").exists())
                self.assertFalse(report["production_ready"])
                self.assertEqual(report["actual_original_rust_pid"],h.pinned_child_pid)
                self.assertIsInstance(h._pidfd,int)
                self.assertGreaterEqual(os.fstat(h._pidfd).st_ino,0)
                self.assertEqual(h.probe(self.identity),1)
            finally:
                await h.stop()
            self.assertIsNone(h.pinned_child_pid)
            self.assertIsNone(h._pidfd)
        asyncio.run(run())

    def direct_parent_runner(self,*,landlock=True,stdin=subprocess.DEVNULL,pass_fds=()):
        env={"POSTMASTER_V10_DEV_ONLY":"1","POSTMASTER_V10_CORE_PARENT_PID":str(os.getpid()),
             "HOME":"/tmp","PATH":"/usr/bin:/bin"}
        if landlock:
            env["POSTMASTER_V10_REQUIRE_LANDLOCK"]="1"
        return subprocess.run(
            [str(self.binary),"--ipc-parent-fenced-smoke",str(self.root/"original-core-runner.sock"),
             str(os.geteuid()),"1"],env=env,stdin=stdin,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,close_fds=True,pass_fds=pass_fds,timeout=8,check=False)

    def test_actual_parent_runner_cannot_skip_mandatory_landlock(self):
        result=self.direct_parent_runner(landlock=False)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((self.root/"original-core-runner.sock").exists())

    def test_actual_parent_runner_refuses_inherited_private_file_descriptor(self):
        canary=self.root/"synthetic-owner-secret"
        canary.write_bytes(b"synthetic-only-secret")
        canary.chmod(0o600)
        with canary.open("rb") as private:
            result=self.direct_parent_runner(pass_fds=(private.fileno(),))
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((self.root/"original-core-runner.sock").exists())
        self.assertEqual(canary.read_bytes(),b"synthetic-only-secret")

    def test_actual_parent_runner_refuses_private_file_as_stdio(self):
        canary=self.root/"synthetic-owner-secret"
        canary.write_bytes(b"synthetic-only-secret")
        canary.chmod(0o600)
        with canary.open("rb") as private:
            result=self.direct_parent_runner(stdin=private)
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((self.root/"original-core-runner.sock").exists())
        self.assertEqual(canary.read_bytes(),b"synthetic-only-secret")

    def test_original_rust_wrong_generation_then_valid_generation(self):
        async def run():
            h=self.host(connections=2)
            await h.start()
            try:
                with self.assertRaises(RunnerIPCRejected):
                    h.probe(self.identity,generation=99)
                self.assertEqual(h.probe(self.identity,generation=1),1)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_forged_signed_artifact_digest_denied_by_actual_rust(self):
        async def run():
            h=self.host(connections=2)
            await h.start()
            try:
                forged=VerifiedArtifact(
                    "com.postmaster.smoke","inst_smoke123","f"*64,
                )
                with self.assertRaises(RunnerIPCRejected):
                    h.probe(forged)
                self.assertEqual(h.probe(self.identity),1)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_unrelated_same_uid_other_linux_process_denied_before_json(self):
        async def run():
            h=self.host(connections=2)
            await h.start()
            try:
                # The child has the same UID and can reach our private UDS
                # path, but Rust must reject its DIFFERENT kernel PID.
                script=(
                    "import socket,sys,json\n"
                    "with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:\n"
                    " s.settimeout(4); s.connect(sys.argv[1])\n"
                    " received=b''\n"
                    " while not received.endswith(b'\\n'):\n"
                    "  part=s.recv(4096)\n"
                    "  if not part: break\n"
                    "  received+=part\n"
                    " print(received.decode('ascii'),end='')\n"
                )
                intruder=subprocess.run(
                    [sys.executable,"-c",script,str(self.root/"original-core-runner.sock")],
                    env={"LANG":"C.UTF-8"},capture_output=True,timeout=8,
                    check=False,
                )
                self.assertEqual(intruder.returncode,0)
                self.assertEqual(
                    json.loads(intruder.stdout),
                    {"ok":False,"error":"unauthorized_peer"},
                )
                self.assertEqual(h.probe(self.identity),1)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_untrusted_binary_sha_denied_before_runner_process_spawn(self):
        with self.assertRaises(OriginalV10RunnerProcessDenied):
            asyncio.run(self.host(digest="f"*64).start())
        self.assertFalse((self.root/"original-core-runner.sock").exists())

    def test_missing_explicit_core_host_optin_denied(self):
        with self.assertRaises(OriginalV10RunnerProcessDenied):
            self.host(optin=False)

    def test_invalid_zero_and_unbounded_connections_denied(self):
        for count in (0,-1,17,100,True):
            with self.subTest(count=count):
                with self.assertRaises(OriginalV10RunnerProcessDenied):
                    self.host(connections=count)

    def test_source_binary_symlink_denied_even_with_matching_digest(self):
        linked=self.root/"link-to-rust-runner"
        linked.symlink_to(self.binary)
        with self.assertRaises(OriginalV10RunnerProcessDenied):
            asyncio.run(self.host(binary=linked).start())

    def test_runner_binary_must_be_readonly_0500_not_writable(self):
        copy=self.root/"copied-runner"
        # This is a throwaway copy of only the already verified original ELF.
        # The trusted executable in the immutable image remains untouched.
        copy.write_bytes(self.binary.read_bytes())
        copy.chmod(0o700)
        with self.assertRaises(OriginalV10RunnerProcessDenied):
            asyncio.run(self.host(binary=copy).start())

    def test_runner_socket_parent_must_be_private_mode_0700(self):
        self.root.chmod(0o755)
        try:
            with self.assertRaises(OriginalV10RunnerProcessDenied):
                asyncio.run(self.host().start())
        finally:
            self.root.chmod(0o700)

    def test_second_launch_fails_closed_without_replacing_live_socket(self):
        async def run():
            h=self.host(connections=2)
            await h.start()
            first=h.pinned_child_pid
            try:
                with self.assertRaises(OriginalV10RunnerProcessDenied):
                    await h.start()
                self.assertEqual(h.pinned_child_pid,first)
                self.assertEqual(h.probe(self.identity),1)
            finally:
                await h.stop()
        asyncio.run(run())

    def test_real_sigkill_runner_crash_cannot_replay_stale_private_socket(self):
        async def run():
            h=self.host(connections=2)
            await h.start()
            oldpid=h.pinned_child_pid
            os.kill(oldpid,signal.SIGKILL)
            deadline=time.monotonic()+8
            while h._child.poll() is None and time.monotonic()<deadline:
                await asyncio.sleep(.035)
            self.assertIsNotNone(h._child.poll())
            with self.assertRaises(OriginalV10RunnerProcessDenied):
                h.probe(self.identity)
            await h.stop()
            self.assertTrue((self.root/"original-core-runner.sock").exists())
            new=self.host(connections=1)
            with self.assertRaises(OriginalV10RunnerProcessDenied):
                await new.start()
        asyncio.run(run())

    def test_live_smtp_environment_cannot_cross_runner_host(self):
        with patch.dict(os.environ,{"SMTP_HOST":"smtp.untrusted.test"}):
            with self.assertRaises(OriginalV10RunnerProcessDenied):
                asyncio.run(self.host().start())


if __name__=="__main__":
    unittest.main()
