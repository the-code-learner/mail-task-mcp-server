"""Original Core live signed Rust session fence: no scalar after host revoke.

These are deliberately NO-RUNNER-BINARY, NO-NETWORK protocol tests. The
existing real Ed25519 Rust integration suite additionally tests actual
process stop, original Core authority revocation and cached IPC clients.

The IPC tests make a fake permitted same-PID Unix socket to prove the
precise mid-read adversarial race: Core service callback finishes with
a bounded scalar while an administrator has revoked the session; NONE
of that scalar may be written to the plugin's host_result frame.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest
from unittest.mock import MagicMock,patch

from postmaster.plugin_core_wit_import_catalog_v10 import (
    WIT_ABI, PinnedWitImportContract, bounded_three_slot_manifest,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_runner_flex_ipc_v10 import RunnerFlexibleServiceClient
from postmaster.plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact


ARTIFACT=VerifiedArtifact(
    "com.postmaster.multi-service",
    "inst_signed_live_lease",
    "d"*64,
)
INVOCATION="e"*32
PID=23456
UID=10001


def fake_socket():
    wire=MagicMock()
    wire.__enter__.return_value=wire
    wire.__exit__.return_value=False
    wire.getsockopt.return_value=struct.pack("3i",PID,UID,UID)
    wire.sendall=MagicMock()
    return wire


def frames(wire):
    return [json.loads(args.args[0]) for args in wire.sendall.call_args_list]


class OriginalCoreSignedWitLiveSessionLeaseTests(unittest.TestCase):
    def test_two_slot_guest_must_not_see_scalar_after_mid_read_revoke(self):
        session={"alive":True}
        phases=[]
        def recheck():
            phases.append("live" if session["alive"] else "revoked")
            if not session["alive"]:
                raise SurfaceDenied("original owner revoked live IPC process")
        def read(slot):
            self.assertEqual(slot,0)
            session["alive"]=False
            return 4  # Sensitive original Core data: MUST never escape.
        request={
            "v":1,"type":"host_import","invocation_id":INVOCATION,
            "slot":0,"abi":WIT_ABI,"manifest_sha256":"a"*64,
        }
        wire=fake_socket()
        client=RunnerMultiServiceClient(
            Path("/private/nonlive.sock"),expected_runner_uid=UID,
            expected_runner_pid=PID,trusted_core_preflight=recheck,
        )
        with patch(
            "postmaster.plugin_runner_multiservice_ipc_v10.socket.socket",
            return_value=wire,
        ), patch(
            "postmaster.plugin_runner_multiservice_ipc_v10._read_frame",
            side_effect=[request,{"ok":False,"error":"component_failed"}],
        ):
            with self.assertRaises(SurfaceDenied):
                client.invoke_versioned(
                    ARTIFACT,runner_generation=1,invocation_id=INVOCATION,
                    abi=WIT_ABI,manifest_sha256="a"*64,read_slot=read,
                )
        sent=frames(wire)
        self.assertEqual(len(sent),2)
        self.assertEqual(sent[0]["op"],"multi_service_versioned")
        self.assertEqual(sent[1]["type"],"host_result")
        self.assertFalse(sent[1]["ok"])
        self.assertNotIn("value",sent[1])
        self.assertIn("revoked",phases)

    def test_three_slot_guest_must_not_see_scalar_after_mid_read_revoke(self):
        session={"alive":True}
        def recheck():
            if not session["alive"]:
                raise SurfaceDenied("original Core signed WIT contract revoked")
        def read(slot):
            self.assertEqual(slot,0)
            session["alive"]=False
            return 4
        manifest=bounded_three_slot_manifest()
        contract=PinnedWitImportContract(
            "tenant-a",ARTIFACT,1,manifest,
        )
        request={
            "v":1,"type":"host_import","invocation_id":INVOCATION,
            "slot":0,"abi":WIT_ABI,"manifest_sha256":contract.digest,
        }
        wire=fake_socket()
        client=RunnerFlexibleServiceClient(
            Path("/private/nonlive.sock"),expected_runner_uid=UID,
            expected_runner_pid=PID,trusted_core_preflight=recheck,
        )
        with patch(
            "postmaster.plugin_runner_flex_ipc_v10.socket.socket",
            return_value=wire,
        ), patch(
            "postmaster.plugin_runner_flex_ipc_v10._read_frame",
            side_effect=[request,{"ok":False,"error":"component_failed"}],
        ):
            with self.assertRaises(SurfaceDenied):
                client.invoke_signed(
                    ARTIFACT,runner_generation=1,
                    invocation_id=INVOCATION,contract=contract,
                    read_slot=read,
                )
        sent=frames(wire)
        self.assertEqual(len(sent),2)
        self.assertEqual(sent[0]["op"],"multi_service_flex")
        self.assertEqual(sent[1]["type"],"host_result")
        self.assertFalse(sent[1]["ok"])
        self.assertNotIn("value",sent[1])

    def test_original_core_stop_prevents_first_request_before_any_socket(self):
        for kind in ("legacy","flex"):
            with self.subTest(kind=kind):
                wire=fake_socket()
                def stopped():
                    raise SurfaceDenied("original Core stop revoked session")
                if kind=="legacy":
                    client=RunnerMultiServiceClient(
                        Path("/private/fenced.sock"),
                        expected_runner_uid=UID,expected_runner_pid=PID,
                        trusted_core_preflight=stopped,
                    )
                    call=lambda:client.invoke_versioned(
                        ARTIFACT,runner_generation=1,
                        invocation_id=INVOCATION,
                        abi=WIT_ABI,manifest_sha256="a"*64,
                        read_slot=lambda s: self.fail("no callback permitted"),
                    )
                    name="postmaster.plugin_runner_multiservice_ipc_v10.socket.socket"
                else:
                    client=RunnerFlexibleServiceClient(
                        Path("/private/fenced.sock"),
                        expected_runner_uid=UID,expected_runner_pid=PID,
                        trusted_core_preflight=stopped,
                    )
                    call=lambda:client.invoke_signed(
                        ARTIFACT,runner_generation=1,
                        invocation_id=INVOCATION,
                        contract=PinnedWitImportContract(
                            "tenant-a",ARTIFACT,1,bounded_three_slot_manifest(),
                        ),
                        read_slot=lambda s: self.fail("no callback permitted"),
                    )
                    name="postmaster.plugin_runner_flex_ipc_v10.socket.socket"
                with patch(name,return_value=wire):
                    with self.assertRaises(SurfaceDenied):
                        call()
                wire.connect.assert_not_called()
                wire.sendall.assert_not_called()

    def test_signed_ipc_refusal_is_per_original_session_not_untrusted_guest_id(self):
        # The host-provided preflight executes outside guest-controlled
        # invocation_id/capability values. A malicious guest cannot supply
        # an "unrevoked" invocation to bypass the current session.
        for fake_id in ("0"*32, "1"*32, "f"*32):
            with self.subTest(invocation=fake_id):
                calls=[]
                def stopped():
                    calls.append(True)
                    raise SurfaceDenied("revoked exact original Core session")
                client=RunnerMultiServiceClient(
                    Path("/private/nonlive.sock"),
                    expected_runner_uid=UID,expected_runner_pid=PID,
                    trusted_core_preflight=stopped,
                )
                wire=fake_socket()
                with patch(
                    "postmaster.plugin_runner_multiservice_ipc_v10.socket.socket",
                    return_value=wire,
                ):
                    with self.assertRaises(SurfaceDenied):
                        client.invoke(
                            ARTIFACT,runner_generation=1,
                            invocation_id=fake_id,
                            read_slot=lambda slot:0,
                        )
                self.assertEqual(calls,[True])
                wire.sendall.assert_not_called()


if __name__=="__main__":
    unittest.main()
