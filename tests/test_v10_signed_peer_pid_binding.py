"""Host-side signed Runner SO_PEERCRED PID+UID checks against same-UID socket spoofing.

The negative test creates a real Linux child listener with the SAME host UID
as Core, but the wrong OS PID. The Core MUST reject before transmitting a
single byte of its service invocation or executing any resource callback.
"""
from __future__ import annotations

import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import unittest

from postmaster.plugin_runner_ipc_v10 import (
    RunnerProbeClient, RunnerIPCRejected, authenticate_runner_peer,
    validate_expected_runner_pid,
)
from postmaster.plugin_runner_brokered_import_ipc_v10 import RunnerBrokeredContactClient
from postmaster.plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from postmaster.plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact


@unittest.skipUnless(
    sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED")
    and hasattr(os, "getuid") and os.getuid()!=0,
    "nonroot Linux kernel peer credentials required",
)
class RunnerHostPIDSecurity(unittest.TestCase):
    def test_bad_pid_config_is_rejected_for_all_core_clients(self):
        for klass in (
            RunnerProbeClient, RunnerBrokeredContactClient,
            RunnerMultiServiceClient, RunnerFlexibleServiceClient,
        ):
            for value in (0,-1,1,True,"42"):
                with self.subTest(klass=klass.__name__,value=value):
                    with self.assertRaises(ValueError):
                        klass(
                            Path("/nonexistent/ipc.sock"),
                            expected_runner_uid=os.getuid(),
                            expected_runner_pid=value,
                        )

    def test_live_kernel_rejects_same_uid_forged_socket_before_any_core_data(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"forged-runner.sock"
            script=(
                "import os,socket,sys\n"
                "with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:\n"
                " server.bind(sys.argv[1])\n"
                " server.listen(1)\n"
                " print('READY',flush=True)\n"
                " peer,_=server.accept()\n"
                " with peer:\n"
                "  peer.settimeout(4)\n"
                "  try: data=peer.recv(4096)\n"
                "  except socket.timeout: data=b'timeout'\n"
                "  print('RECEIVED',len(data),flush=True)\n"
            )
            fake=subprocess.Popen(
                [sys.executable,"-c",script,str(path)],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,env={"LANG":"C.UTF-8"},
            )
            try:
                self.assertTrue(select.select([fake.stdout],[],[],5)[0],
                                "same-UID fake listener did not become ready")
                self.assertEqual(fake.stdout.readline().strip(),b"READY")
                self.assertNotEqual(fake.pid,os.getpid())
                callbacks=[]
                client=RunnerMultiServiceClient(
                    path,expected_runner_uid=os.getuid(),
                    expected_runner_pid=os.getpid(),
                )
                with self.assertRaises(RunnerIPCRejected):
                    client.invoke(
                        VerifiedArtifact(
                            "com.postmaster.multi-service",
                            "inst_signed_peer","a"*64,
                        ),
                        runner_generation=1,invocation_id="b"*32,
                        read_slot=lambda slot: callbacks.append(slot) or 1,
                    )
                self.assertEqual(callbacks,[])
                output,error=fake.communicate(timeout=6)
                self.assertEqual(fake.returncode,0,error.decode(errors="replace"))
                self.assertIn(b"RECEIVED 0",output)
            finally:
                if fake.poll() is None:
                    fake.kill()
                    fake.communicate(timeout=4)

    def test_shared_authentication_is_required_by_all_clients(self):
        base=Path(__file__).parents[1]/"src/postmaster"
        for path in (
            "plugin_runner_ipc_v10.py",
            "plugin_runner_brokered_import_ipc_v10.py",
            "plugin_runner_multiservice_ipc_v10.py",
            "plugin_runner_flex_ipc_v10.py",
        ):
            with self.subTest(path=path):
                text=(base/path).read_text()
                self.assertIn("authenticate_runner_peer(",text)
                self.assertIn("expected_runner_pid=self.expected_runner_pid",text)
        session=(base/"plugin_signed_wasm_installer_v10.py").read_text()
        self.assertIn("expected_runner_pid=self.process.pid",session)
        supervisor=(base/"plugin_signed_runner_supervisor_v10.py").read_text()
        self.assertIn("expected_runner_pid=install.runner.process.pid",supervisor)


if __name__=="__main__":
    unittest.main()
