"""Cross-language v10 smoke: actual Rust Wasmtime Runner + Python Core broker.

Requires POSTMASTER_V10_RUNNER_BIN pointing to a precompiled Linux binary.
Development proof only: invoking a probe is NOT invoking a plugin WIT export.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from postmaster.plugin_brokered_catalog_v10 import BrokeredToolHost
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest, PluginIdentity
from postmaster.plugin_runner_ipc_v10 import RunnerProbeClient, RunnerIPCRejected
from postmaster.plugin_tool_catalog_v10 import (
    CatalogDenied, ToolDeclaration, TrustedCaller, VerifiedArtifact,
)

RUNNER_BINARY = os.environ.get("POSTMASTER_V10_RUNNER_BIN", "")
MINIMAL_COMPONENT = b"\0asm\r\0\x01\0"
DIGEST = hashlib.sha256(MINIMAL_COMPONENT).hexdigest()


@unittest.skipUnless(RUNNER_BINARY and os.name == "posix" and hasattr(socket, "SO_PEERCRED") and os.getuid() != 0,
                     "Linux nonroot compiled Rust Runner required")
class RustRunnerRealIPC(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.socket_path = Path(self.temp.name) / "runner.sock"
        self.proc = None
        self.identity = VerifiedArtifact("com.postmaster.smoke", "inst_smoke123", DIGEST)
        self.caller = TrustedCaller("alice", "tenant-a")
        self.broker = PermissionBroker(Path(self.temp.name) / "grants.sqlite")
        self.audit = []
        self.runner = RunnerProbeClient(self.socket_path, expected_runner_uid=os.getuid())
        self.tenant = "tenant-a"
        self.actors_allowed = True
        self.contacts_allowed = {"contact_1"}
        self.transport_calls = 0

    async def asyncTearDown(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.socket_path.exists():
            self.socket_path.unlink()

    async def start_runner(self, connections=1):
        env = dict(os.environ, POSTMASTER_V10_DEV_ONLY="1")
        self.proc = subprocess.Popen(
            [RUNNER_BINARY, "--ipc-smoke", str(self.socket_path), str(os.getuid()), str(connections)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        for _ in range(150):
            if self.socket_path.exists():
                break
            if self.proc.poll() is not None:
                raise AssertionError("Rust Runner exited before binding IPC socket: " + self.proc.stderr.read().decode("utf-8", "replace")[:2000])
            await asyncio.sleep(.05)
        else:
            raise AssertionError("Rust Runner socket did not become ready")
        self.assertEqual(stat.S_IMODE(self.socket_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(Path(self.temp.name).stat().st_mode), 0o700)

    def grant(self):
        return self.broker.grant_by_host(
            PluginIdentity(self.identity.plugin_id, self.identity.artifact_sha256),
            PermissionRequest("contacts", "list_full"),
            scope="selected", allowed_resources=("contact_1",),
            visibility="full", authorized_actor="alice", user_confirmed=True,
        )

    def host_catalog(self, dispatch=None):
        def run(caller, entry, args, pre_effect):
            self.transport_calls += 1
            pre_effect()
            return {"runner_generation": self.runner.probe(entry.identity, runner_generation=1)}
        host = BrokeredToolHost(
            broker=self.broker,
            tenant_of_installation=lambda entry: self.tenant,
            can_discover=lambda caller, entry: caller.principal_id == "alice",
            actor_may_invoke=lambda caller, entry: self.actors_allowed,
            resource_for_capability=lambda caller, entry, request, args: args.get("target"),
            actor_resource_acl=lambda caller, entry, request, decision:
                request.resource_id in self.contacts_allowed,
            audit=lambda event, caller, entry: self.audit.append(event),
            dispatch_to_runner=dispatch or run,
        )
        catalog = host.catalog()
        catalog.register(self.identity, [ToolDeclaration(
            export_name="probe_smoke",
            title="Probe smoke component",
            purpose="Instantiate import-free Wasmtime test component",
            input_schema={"type": "object", "properties": {
                "target": {"type": "string", "minLength": 1},
            }, "required": ["target"], "additionalProperties": False},
            risk="read",
            required_capabilities=("contacts.list_full",),
        )])
        return catalog

    async def invoke(self, catalog):
        entry = catalog.search(self.caller, "smoke")["results"][0]
        return await catalog.invoke(
            self.caller, entry["tool_id"], {"target": "contact_1"}, entry["schema_digest"],
        )

    async def test_real_broker_catalog_and_rust_wasmtime_instantiate(self):
        await self.start_runner()
        self.grant()
        catalog = self.host_catalog()
        reply = await self.invoke(catalog)
        self.assertEqual(reply, {"runner_generation": 1})
        self.assertEqual(self.transport_calls, 1)
        self.assertEqual(self.audit, ["attempt", "authorized", "pre_effect", "completed"])

    async def test_no_grant_never_contacts_runner(self):
        catalog = self.host_catalog()
        with self.assertRaises(CatalogDenied):
            await self.invoke(catalog)
        self.assertEqual(self.transport_calls, 0)
        self.assertEqual(self.audit, ["attempt", "denied"])

    async def test_cross_tenant_and_actor_denied_before_runner(self):
        self.grant()
        catalog = self.host_catalog()
        self.tenant = "tenant-b"
        self.assertEqual(catalog.search(self.caller, "smoke")["results"], [])
        self.tenant = "tenant-a"
        self.actors_allowed = False
        with self.assertRaises(CatalogDenied):
            await self.invoke(catalog)
        self.assertEqual(self.transport_calls, 0)

    async def test_revoke_after_dispatch_wait_cancels_before_socket(self):
        self.grant()
        entered, release = asyncio.Event(), asyncio.Event()

        async def deferred(caller, entry, args, pre_effect):
            entered.set()
            await release.wait()
            pre_effect()
            self.transport_calls += 1
            return {"runner_generation": self.runner.probe(entry.identity, runner_generation=1)}

        catalog = self.host_catalog(dispatch=deferred)
        call = asyncio.create_task(self.invoke(catalog))
        await asyncio.wait_for(entered.wait(), 2)
        with self.broker._connect() as db:
            grant_id = db.execute("SELECT id FROM plugin_grants LIMIT 1").fetchone()[0]
        self.broker.revoke_by_host(grant_id, authorized_actor="alice", user_confirmed=True)
        release.set()
        with self.assertRaises(CatalogDenied):
            await call
        self.assertEqual(self.transport_calls, 0)

    async def test_exact_runner_generation_and_digest_rejected(self):
        await self.start_runner(connections=2)
        with self.assertRaises(RunnerIPCRejected):
            self.runner.probe(self.identity, runner_generation=2)
        stale = VerifiedArtifact("com.postmaster.smoke", "inst_smoke123", "b" * 64)
        with self.assertRaises(RunnerIPCRejected):
            self.runner.probe(stale, runner_generation=1)

    async def test_same_uid_unrelated_process_cannot_impersonate_core_pid(self):
        await self.start_runner(connections=2)
        # A separate Python child has exactly the same host UID but its
        # SO_PEERCRED PID differs from the original Core parent process.
        # It sends NO JSON: denial must precede application-layer parsing.
        script = (
            "import socket,sys\\n"
            "with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:\\n"
            " s.settimeout(4)\\n"
            " s.connect(sys.argv[1])\\n"
            " message=b''\\n"
            " while not message.endswith(b'\\\\n'):\\n"
            "  block=s.recv(4096)\\n"
            "  if not block: break\\n"
            "  message+=block\\n"
            " print(message.decode('ascii'),end='')\\n"
        )
        attacker = subprocess.run(
            [sys.executable, "-c", script, str(self.socket_path)],
            env={"LANG":"C.UTF-8"},
            capture_output=True, timeout=8, check=False,
        )
        self.assertEqual(attacker.returncode, 0,
                         attacker.stderr.decode(errors="replace"))
        self.assertEqual(json.loads(attacker.stdout),
                         {"ok":False,"error":"unauthorized_peer"})
        # The real Core parent PID remains authorized for the other slot.
        self.assertEqual(self.runner.probe(self.identity, runner_generation=1), 1)

    async def test_runner_rejects_unsolicited_mutation_rpc(self):
        await self.start_runner()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(4)
            conn.connect(str(self.socket_path))
            conn.sendall(b'{"v":1,"op":"load","artifact_sha256":"untrusted"}\n')
            raw = b""
            while not raw.endswith(b"\n"):
                part = conn.recv(4096)
                if not part:
                    break
                raw += part
        self.assertEqual(json.loads(raw), {"ok": False, "error": "invalid_request"})

    async def test_refuses_unguarded_production_startup(self):
        bare = subprocess.run([RUNNER_BINARY], capture_output=True, timeout=8)
        self.assertNotEqual(bare.returncode, 0)
        no_opt_in = subprocess.run(
            [RUNNER_BINARY, "--ipc-smoke", str(self.socket_path), str(os.getuid()), "1"],
            capture_output=True, timeout=8, env=dict(os.environ, POSTMASTER_V10_DEV_ONLY="0"),
        )
        self.assertNotEqual(no_opt_in.returncode, 0)
        self.assertFalse(self.socket_path.exists())


if __name__ == "__main__":
    unittest.main()
