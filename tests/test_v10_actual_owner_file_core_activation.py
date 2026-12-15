"""Real original file-intent -> external Ed25519 -> consumed -> Core/Rust.

No mocked SQLite, TLS/MCP, signed OCI receipt or Rust child. The fixture
intercepts the upgrade's trusted host factory only to supply the actual
new adapter BEFORE native writable Core construction. CI source data only.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import select
import shutil
import subprocess
import sys
import time
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_v10_actual_original_single_host_core_runner_boot as base_boot_module
from test_v10_actual_original_single_host_core_runner_boot import (
    RealOriginalSingleHostCompositeCoreRunnerBootTests,
)
from test_v10_actual_both_modes_receipt_bound_core_rust import (
    RealBothModesSignedOperatorReceiptHostTests,
)
from test_v10_actual_operator_intent_cli import RealOwnerPrivateOriginalInstallCLITests
from test_v10_signed_image_archive_binding import RealSignedImageArchivePairTests
from test_v10_core_mcp_asgi_real_sdk import HOST
from v10_single_offline_handoff_bundle import (
    attest_v10_preexisting_completed_original_offline_install_by_host,
)
from v10_fresh_native_bootstrap_files import _ANCHOR,_KEYS as _NATIVE_KEYS
from v10_upgrade_native_bootstrap_files import _ANCHOR as _UPGRADE_ANCHOR,_KEYS as _UPGRADE_KEYS,_ROOTS as _UPGRADE_ROOTS
from test_v10_actual_original_signed_install_bridge import ActualOriginalOfflineInstallSignedSourceBridgeTests
from test_v10_core_mcp_asgi_real_sdk import RealSDKCoreFileASGIAssemblyTests
from v10_container_real_loopback_tls_core import _make_ephemeral_tls
from v10_owner_file_first_party_runtime_profile import _SCHEMA,_KEY_NAMES,_WIRING_KEYS
from v10_remote_monotonic_head_authority import V10RemoteMonotonicAuthority, V10RemoteMonotonicHTTPServer
from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient, expected_remote_head_stream_for_host
from v10_owner_file_bound_core_activation import (
    _DOMAIN,_canonical,V10OwnerFileCoreActivationDenied,
    preview_original_v10_owner_file_core_activation_by_host,
    assemble_original_v10_owner_file_core_activation_by_host,
)


class _ApprovalFiles:
    def __init__(self,test,*,mode,preview,stage,planned,compose,receipt,
                 upgrade_host_parameters=None,fresh_core_parameters=None,
                 fresh_runner_parameters=None,file_profile_sdk=None,
                 upgrade_native_parameters=None):
        def folder(label):
            d=tempfile.TemporaryDirectory(dir="/tmp",prefix="v10-"+label+"-")
            test.addCleanup(d.cleanup)
            return Path(d.name)
        serializer=RealOwnerPrivateOriginalInstallCLITests(
            "test_complete_real_source_free_first_install_via_external_cli"
        )
        serializer.root=folder("activation-intent")
        serializer.intent=serializer.root/"intent.json"
        serializer.trust_root=folder("activation-publisher")
        serializer.trusted_key=serializer.trust_root/"publisher.pub"
        obj=serializer.construct_from_material(
            mode=mode,preview=preview,stage=stage,planned=planned,
            compose=compose,receipt=receipt,
        )
        serializer.write_intent(obj)
        self.intent=serializer.intent
        self.release_key=serializer.trusted_key
        self.ledger=folder("activation-ledger")
        self.operator_key=folder("activation-owner")/"owner.pub"
        self.signer=Ed25519PrivateKey.generate()
        public=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.operator_key.write_bytes(public)
        self.operator_key.chmod(0o600)
        self.approval=serializer.root/"operator-approval.json"
        self.params=dict(
            intent_file=self.intent,trusted_release_root_file=self.release_key,
            operator_public_key_file=self.operator_key,
            independent_operator_key_sha256=hashlib.sha256(public).hexdigest(),
            ledger_root=self.ledger,upgrade_host_parameters=upgrade_host_parameters,
            fresh_core_parameters=fresh_core_parameters,
            fresh_runner_parameters=fresh_runner_parameters,
            explicit_preproduction_only=True,
        )
        if upgrade_native_parameters is not None:
            self.params.update(upgrade_native_parameters)
        if file_profile_sdk is not None:
            self.profile_root=folder("runtime-profile")
            self.profile_file=self.profile_root/"profile.json"
            self.profile_keys=folder("runtime-profile-keys")
            if mode=="upgrade":
                self.profile_state=stage["workspace"]/(
                    "v10-first-party-profile-state-"+stage["job_id"]
                )
                self.profile_state.mkdir(mode=0o700)
            else:
                self.profile_state=folder("runtime-profile-state")
            self.profile_document={
                "schema":_SCHEMA,"public_host":HOST,
                "issuer":file_profile_sdk.verifier.issuer,
                "audience":file_profile_sdk.verifier.audience,
                "jwks":file_profile_sdk.jwks,
                "subjects":{
                    "person-1":{"tenant":"tenant-a","admin":True},
                    "person-2":{"tenant":"tenant-b","admin":False},
                },
                "settings":{
                    "FILE_STORE_MAX_BYTES":"16777216",
                    "FILE_STORE_MAX_TOTAL_BYTES":"536870912",
                    "FILE_STORE_MAX_FILES":"100000",
                },
            }
            self.profile_file.write_bytes(_canonical(self.profile_document))
            self.profile_file.chmod(0o600)
            for name in _KEY_NAMES:
                key=self.profile_keys/(name+".key")
                key.write_bytes(os.urandom(32))
                key.chmod(0o600)
            target=("fresh_core_parameters" if mode=="fresh" else "upgrade_host_parameters")
            if self.params[target] is not None:
                self.params[target]={k:v for k,v in self.params[target].items()
                                     if k not in _WIRING_KEYS}
            self.params.update(
                runtime_profile_file=self.profile_file,
                runtime_profile_key_root=self.profile_keys,
                runtime_profile_state_root=self.profile_state,
            )
        self.claim=preview_original_v10_owner_file_core_activation_by_host(**self.params)
        self.sign()

    def sign(self,*,claim=None,signer=None):
        claim=self.claim if claim is None else claim
        signer=self.signer if signer is None else signer
        sig=signer.sign(_DOMAIN+_canonical(claim))
        self.approval.write_bytes(_canonical({
            "claim":claim,"signature_ed25519_base64":base64.b64encode(sig).decode("ascii"),
        }))
        self.approval.chmod(0o600)

    def build(self,**changes):
        return assemble_original_v10_owner_file_core_activation_by_host(
            signed_operator_approval_file=self.approval,**{**self.params,**changes},
        )


class RealOwnerFileCoreActivationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealBothModesSignedOperatorReceiptHostTests.setUpClass()
        RealOriginalSingleHostCompositeCoreRunnerBootTests.setUpClass()

    def fresh(self,*,file_profile=False,real_image=None):
        f=RealBothModesSignedOperatorReceiptHostTests(
            "test_REAL_fresh_one_signed_receipt_to_core_rust_HTTPS_MCP_clean_HEAD"
        )
        self.addCleanup(f.doCleanups)
        f.setUp()
        if real_image is not None:
            f.fresh.preview.update(real_image)
            f.source_commit=real_image["expected_source_commit"]
        f.attest()
        files=_ApprovalFiles(
            self,mode="fresh",preview=f.fresh.preview,stage=f.fresh.install,
            planned=f.plan,compose=f.compose,receipt=f.receipt,
            fresh_core_parameters=f.core_args,fresh_runner_parameters=f.runner_args,
            file_profile_sdk=f.fresh.sdk.fixture if file_profile else None,
        )
        root=f.fresh.install["workspace"]/(
            "fresh-first-party-native-core-"+f.fresh.install["job_id"]
        )
        self.assertFalse(root.exists())
        self.assertEqual(list(files.ledger.iterdir()),[])
        return f,files,root

    def close_unstarted(self,activation):
        host=activation._host._host
        if host.mode=="fresh" and not host.core._closed:
            host.core.close()

    async def actual_live(self,activation,*,ca,headers,signum,unknown_token=None):
        task=asyncio.create_task(activation.serve())
        port=await asyncio.wait_for(activation.wait_until_ready(),timeout=60)
        host=activation._host._host
        self.assertIsNotNone(host.runner_pid)
        verify=ssl.create_default_context(cafile=str(ca))
        async with httpx.AsyncClient(
            verify=verify,trust_env=False,
            base_url=f"https://127.0.0.1:{port}",timeout=httpx.Timeout(30.0),
        ) as client:
            response=await client.post("/mcp",headers={**headers,"Host":HOST},json={
                "jsonrpc":"2.0","id":5271,"method":"tools/list",
            })
            self.assertEqual(response.status_code,200)
            self.assertIn("v10_core_files",response.text)
            self.assertIn("v10_core_knowledge",response.text)
            if unknown_token is not None:
                unlisted=await client.post(
                    "/mcp",headers={**headers,"Host":HOST,
                                     "Cf-Access-Jwt-Assertion":unknown_token},
                    json={"jsonrpc":"2.0","id":5272,"method":"tools/list"},
                )
                self.assertEqual(unlisted.status_code,403)
                self.assertNotIn("v10_core_files",unlisted.text)
                self.assertFalse(any("plugin" in item["name"] for item in
                                     response.json()["result"]["tools"]))
            os.kill(os.getpid(),signum)
        report=await asyncio.wait_for(task,timeout=120)
        self.assertIsNone(host.runner_pid)
        self.assertTrue(report["independent_owner_file_activation_signature_verified"])
        self.assertTrue(report["one_use_activation_consumption_preserved"])
        self.assertTrue(report["clean_process_signal_shutdown_by_host"])
        self.assertFalse(report["production_ready"])
        self.assertFalse(report["live_cutover_authorized"])
        return report

    def test_REAL_fresh_file_approval_before_native_ctor_TLS_and_no_replay(self):
        f,files,root=self.fresh()
        activated=files.build()
        self.addCleanup(self.close_unstarted,activated)
        self.assertTrue(root.exists())
        markers=list(files.ledger.iterdir())
        self.assertEqual(len(markers),1)
        old=markers[0].read_bytes()
        result=asyncio.run(self.actual_live(
            activated,ca=f.ca,headers=f.fresh.sdk.headers,signum=signal.SIGTERM,
        ))
        self.assertEqual(result["install_mode"],"fresh")
        self.assertEqual(result["clean_signed_generation"],1)
        # Re-read same authenticated installation and the same valid
        # signature; the consumed file, not just a Python flag, blocks.
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        self.assertEqual(markers[0].read_bytes(),old)
        self.assertEqual(len(list(files.ledger.iterdir())),1)
        f.unchanged()

    def test_wrong_signature_or_modified_intent_never_constructs_Core(self):
        f,files,root=self.fresh()
        files.sign(signer=Ed25519PrivateKey.generate())
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        files.sign()
        before=files.intent.read_bytes()
        files.intent.write_bytes(before+b"\n")
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        self.assertFalse(root.exists())
        self.assertEqual(list(files.ledger.iterdir()),[])
        f.unchanged()

    def test_publisher_signer_substitution_and_alternate_ledger_are_denied(self):
        f,files,root=self.fresh()
        alt=tempfile.TemporaryDirectory(dir="/tmp",prefix="v10-wrong-activation-ledger-")
        self.addCleanup(alt.cleanup)
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build(ledger_root=Path(alt.name))
        publisher=files.release_key.read_bytes()
        files.operator_key.write_bytes(publisher)
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build(independent_operator_key_sha256=hashlib.sha256(publisher).hexdigest())
        self.assertFalse(root.exists())
        self.assertEqual(list(files.ledger.iterdir()),[])
        self.assertEqual(list(Path(alt.name).iterdir()),[])
        f.unchanged()

    def test_failed_native_constructor_retains_durable_consumption(self):
        f,files,root=self.fresh()
        # A bad TRUSTED in-process dependency is not a JSON-selected
        # executable and cannot manufacture Core. The approval is spent
        # even if the native constructor subsequently refuses.
        invalid={**f.core_args,"settings":None}
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build(fresh_core_parameters=invalid)
        self.assertFalse(root.exists())
        markers=list(files.ledger.iterdir())
        self.assertEqual(len(markers),1)
        before=markers[0].read_bytes()
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        self.assertEqual(markers[0].read_bytes(),before)
        f.unchanged()

    def test_consumed_approval_tamper_before_TLS_does_not_rearm(self):
        f,files,root=self.fresh()
        activated=files.build()
        self.addCleanup(self.close_unstarted,activated)
        self.assertTrue(root.exists())
        marker=next(files.ledger.iterdir())
        before=marker.read_bytes()
        signed=files.approval.read_bytes()
        files.approval.write_bytes(signed+b"\n")
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            asyncio.run(activated.serve())
        self.assertIsNone(activated._host._host.runner_pid)
        files.approval.write_bytes(signed)
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        self.assertEqual(marker.read_bytes(),before)
        f.unchanged()

    def test_REAL_fresh_signed_profile_builds_identity_and_settings_after_approval(self):
        f,files,root=self.fresh(file_profile=True)
        self.assertEqual(list(files.profile_state.iterdir()),[])
        self.assertTrue(files.claim["first_party_runtime_profile_sha256"])
        self.assertFalse(files.claim["first_party_runtime_extensions_enabled"])
        activated=files.build()
        self.addCleanup(self.close_unstarted,activated)
        self.assertTrue(root.exists())
        self.assertTrue((files.profile_state/"authority.db").is_file())
        self.assertTrue((files.profile_state/"settings.db").is_file())
        self.assertTrue((files.profile_state/"reviewed-wit.db").is_file())
        report=asyncio.run(self.actual_live(
            activated,ca=f.ca,headers=f.fresh.sdk.headers,signum=signal.SIGTERM,
            unknown_token=f.fresh.sdk.fixture.sign(subject="unlisted-person"),
        ))
        self.assertTrue(report["first_party_runtime_identity_loaded_from_signed_profile"])
        f.unchanged()

    def test_profile_changed_key_or_typed_override_never_creates_authority_db(self):
        f,files,root=self.fresh(file_profile=True)
        key=files.profile_keys/(_KEY_NAMES[0]+".key")
        before=key.read_bytes()
        key.write_bytes(os.urandom(32))
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        key.write_bytes(before)
        changed={**files.profile_document,"subjects":{
            **files.profile_document["subjects"],"unlisted-person":{
                "tenant":"tenant-a","admin":True,
            },
        }}
        files.profile_file.write_bytes(_canonical(changed))
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        files.profile_file.write_bytes(_canonical(files.profile_document))
        override={**files.params["fresh_core_parameters"],"access_bridge":f.core_args["access_bridge"]}
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build(fresh_core_parameters=override)
        self.assertEqual(list(files.profile_state.iterdir()),[])
        self.assertEqual(list(files.ledger.iterdir()),[])
        self.assertFalse(root.exists())
        f.unchanged()

    def _fresh_cli_material(self,*,real_image=None):
        f,files,root=self.fresh(file_profile=True,real_image=real_image)
        for label in ("native","ipc"):
            d=tempfile.TemporaryDirectory(dir="/tmp",prefix="v10-fresh-cli-"+label+"-")
            self.addCleanup(d.cleanup)
            setattr(files,label+"_root",Path(d.name))
        native=files.native_root
        (native/_ANCHOR).mkdir(mode=0o700)
        for name,value in {
            "runner.sha256":f.sha.encode("ascii"),
            "tls.pem":f.cert.read_bytes(),"tls.key":f.key.read_bytes(),
            **{name+".key":os.urandom(32) for name in _NATIVE_KEYS},
        }.items():
            dest=native/name
            dest.write_bytes(value)
            dest.chmod(0o600)
        files.params.pop("fresh_core_parameters")
        files.params.pop("fresh_runner_parameters")
        files.params.pop("upgrade_host_parameters")
        files.params.update(fresh_native_bootstrap_root=native,
                            fresh_native_ipc_root=files.ipc_root)
        command=[sys.executable,"-m","v10_owner_file_fresh_service_cli"]
        flags=[]
        for name,value in files.params.items():
            if name=="explicit_preproduction_only":
                self.assertIs(value,True)
                flags.append("--explicit-preproduction-only")
            else:
                flags.extend(("--"+name.replace("_","-"),str(value)))
        preview=subprocess.run(
            command+["preview"]+flags,stdin=subprocess.DEVNULL,
            capture_output=True,timeout=90,close_fds=True,
        )
        self.assertEqual(preview.returncode,0)
        files.claim=json.loads(preview.stdout)
        self.assertTrue(files.claim["first_party_native_fresh_initial_boot_only"])
        self.assertEqual(list(files.profile_state.iterdir()),[])
        self.assertEqual(list(files.ledger.iterdir()),[])
        self.assertFalse(root.exists())
        files.sign()
        return f,files,root,command+["serve"]+flags,[
            "--signed-operator-approval-file",str(files.approval),
        ]

    def _fresh_cli_ready(self,command,*,env=None,readiness_timeout=120):
        # Independent exec, not raw fork of a live TLS/SQLite event loop.
        proc=subprocess.Popen(
            command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True,
            bufsize=0,env=env,
        )
        def reap():
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait(timeout=30)
            if proc.stdout is not None:
                proc.stdout.close()
        self.addCleanup(reap)
        deadline=time.monotonic()+readiness_timeout
        line=b""
        while time.monotonic()<deadline and len(line)<4096:
            remain=max(0,deadline-time.monotonic())
            if not select.select([proc.stdout],[],[],remain)[0]:
                break
            byte=proc.stdout.read(1)
            if not byte:
                break
            if byte==b"\n":
                break
            line+=byte
        event=json.loads(line)
        self.assertEqual(event["event"],"ready")
        self.assertFalse(event["production_ready"])
        self.assertFalse(event["live_cutover_authorized"])
        self.assertTrue(1<=event["loopback_port"]<=65535)
        self.assertIsNone(proc.poll())
        return proc,event["loopback_port"]

    def _fresh_cli_denied(self,command):
        result=subprocess.run(
            command,stdin=subprocess.DEVNULL,capture_output=True,
            timeout=90,close_fds=True,
        )
        self.assertEqual(result.returncode,71)
        self.assertEqual(result.stdout,b"")
        self.assertIn(b"service refused",result.stderr)

    def _verify_stopped_cli(self,files,command,approval,result):
        self.assertTrue(result["first_party_profile_clean_state_verified"])
        self.assertEqual(result["profile_database_count"],3)
        self.assertFalse(result["automatic_recovery_authorized"])
        install=files.claim["original_handoff_receipt_hmac_sha256"]
        marker=files.ledger/(install+".consumed.json")
        witness=files.ledger/(install+".profile-clean.json")
        self.assertEqual(set(files.ledger.iterdir()),{marker,witness})
        self.assertEqual(witness.stat().st_mode & 0o777,0o600)
        head=result["trusted_independent_host_generation_head_sha256"]
        pin=result["first_party_profile_clean_receipt_sha256"]
        self.assertEqual(hashlib.sha256(witness.read_bytes()).hexdigest(),pin)
        verify=[*command[:3],"verify-stopped",*command[4:],*approval]
        pins=["--expected-clean-head-sha256",head,
              "--expected-clean-profile-receipt-sha256",pin]
        def inventory():
            return {p.name:(p.stat().st_ino,p.stat().st_mtime_ns,p.read_bytes())
                    for p in files.profile_state.iterdir()}
        state=inventory()
        ledger={p.name:p.read_bytes() for p in files.ledger.iterdir()}
        for _ in range(2):
            checked=subprocess.run(verify+pins,stdin=subprocess.DEVNULL,
                                   capture_output=True,timeout=90,close_fds=True)
            self.assertEqual(checked.returncode,0)
            report=json.loads(checked.stdout)
            self.assertEqual(report["event"],"verified_stopped")
            self.assertTrue(report["read_only_recovery_admission"])
            self.assertFalse(report["automatic_recovery_authorized"])
            self.assertFalse(report["production_ready"])
        self._fresh_cli_denied(verify)
        self._fresh_cli_denied(verify+pins[:1]+["0"*64]+pins[2:])
        self._fresh_cli_denied(verify+pins[:3]+["0"*64])
        self.assertEqual(inventory(),state)
        self.assertEqual({p.name:p.read_bytes() for p in files.ledger.iterdir()},ledger)
        self._fresh_cli_denied(command+approval)
        # Reject uncertainty without checkpointing or deleting the extra file.
        wal=files.profile_state/"settings.db-wal"
        wal.write_bytes(b"synthetic uncertain WAL")
        wal.chmod(0o600)
        self._fresh_cli_denied(verify+pins)
        self.assertEqual(wal.read_bytes(),b"synthetic uncertain WAL")
        wal.unlink()
        # A same-path byte edit must be rejected even with the true owner
        # approval, true outside HEAD and previously pinned receipt.
        db=files.profile_state/"authority.db"
        with db.open("ab") as out:
            out.write(b"synthetic tamper")
        self._fresh_cli_denied(verify+pins)
        self.assertTrue(db.read_bytes().endswith(b"synthetic tamper"))
        self.assertEqual({p.name:p.read_bytes() for p in files.ledger.iterdir()},ledger)

    def _remote_authority_for_cli(self,files,mode,core_root):
        # The test parent is a different PID from the independent native Core
        # processes. Only it retains the private remote receipt signer and DB.
        temp=tempfile.TemporaryDirectory(dir="/tmp",prefix="v10-remote-file-authority-")
        self.addCleanup(temp.cleanup)
        server_root=Path(temp.name)
        signer=Ed25519PrivateKey.generate()
        tls_key=Ed25519PrivateKey.generate()
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-timedelta(minutes=2)).not_valid_after(now+timedelta(days=1))
              .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False)
              .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
              .sign(tls_key,algorithm=None))
        def write_private(root,name,data):
            path=root/name
            path.write_bytes(data)
            path.chmod(0o600)
            return path
        cert_bytes=cert.public_bytes(serialization.Encoding.PEM)
        cert_path=write_private(server_root,"server.pem",cert_bytes)
        key_path=write_private(server_root,"server.key",tls_key.private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        token=os.urandom(32).hex()
        authority=V10RemoteMonotonicAuthority(directory=server_root,signer=signer,operator_token=token)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(cert_path),str(key_path))
        server=V10RemoteMonotonicHTTPServer(authority=authority,tls=tls,operator_token=token)
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        def stop():
            server.shutdown()
            worker.join(timeout=10)
            server.server_close()
        self.addCleanup(stop)
        remote=files.native_root/"remote-head"
        remote.mkdir(mode=0o700)
        url="https://localhost:"+str(server.server_address[1])
        write_private(remote,"url.txt",url.encode("ascii"))
        write_private(remote,"operator-token.hex",token.encode("ascii"))
        write_private(remote,"signer.pub",signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        ca=write_private(remote,"ca.pem",cert_bytes)
        client=V10TrustedRemoteHeadClient(url=url,operator_token=token,
            trust_public_key=signer.public_key(),ca_file=ca,
            expected_ca_sha256=hashlib.sha256(cert_bytes).hexdigest(),
            stream=expected_remote_head_stream_for_host(mode=mode,private_core_root=core_root))
        return client,remote

    def _exercise_remote_native_file_lifecycle(self,mode):
        if mode=="fresh":
            f,files,root,command,approval=self._fresh_cli_material()
            ca=f.ca
            headers=f.fresh.sdk.headers
            unchanged=f.unchanged
        else:
            original,sdk,ca,files,command,approval=self._upgrade_cli_material()
            root=files.workspace
            headers=sdk.headers
            unchanged=original.base.assert_original_untouched
        client,remote=self._remote_authority_for_cli(files,mode,root)
        def run(args):
            result=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,
                                  timeout=90,close_fds=True)
            self.assertEqual(result.returncode,0)
            return json.loads(result.stdout)
        def action(name,report):
            return [*command[:3],name,*command[4:],*approval,
                    "--expected-clean-generation",str(report["clean_signed_generation"]),
                    "--expected-clean-head-sha256",report["trusted_independent_host_generation_head_sha256"],
                    "--expected-clean-profile-receipt-sha256",report["first_party_profile_clean_receipt_sha256"]]
        def clean_stop(proc,generation):
            proc.send_signal(signal.SIGTERM)
            stdout,_=proc.communicate(timeout=120)
            self.assertEqual(proc.returncode,0)
            receipt=json.loads(stdout)
            self.assertEqual(receipt["clean_signed_generation"],generation)
            self.assertTrue(receipt["independent_signed_remote_monotonic_HEAD_committed"])
            self.assertTrue(receipt["independent_signed_remote_monotonic_HEAD_verified"])
            self.assertFalse(receipt["production_ready"])
            self.assertFalse(receipt["live_cutover_authorized"])
            client.assert_prior((generation,receipt["trusted_independent_host_generation_head_sha256"]))
            unchanged()
            return receipt
        def list_tools(port):
            with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)),trust_env=False,
                              base_url=f"https://127.0.0.1:{port}",timeout=30) as http:
                r=http.post("/mcp",headers={**headers,"Host":HOST},json={
                    "jsonrpc":"2.0","id":5341,"method":"tools/list",
                })
                self.assertEqual(r.status_code,200)
                self.assertIn("v10_core_knowledge",r.text)
        # Adding the independent authority changes the exact owner claim;
        # old approval may not silently opt into or out of it.
        self._fresh_cli_denied(command+approval)
        preview=[*command[:3],"preview",*command[4:]]
        claim=run(preview)
        self.assertTrue(claim["first_party_native_independent_remote_HEAD_required"])
        self.assertNotEqual(claim,files.claim)
        files.claim=claim
        files.sign()
        # Even a new owner signature for the wrong remote trust key cannot
        # consume or initialize local profile state: TLS succeeds, Ed25519 fails.
        signer_file=remote/"signer.pub"
        correct_public=signer_file.read_bytes()
        signer_file.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        wrong_claim=run(preview)
        files.sign(claim=wrong_claim)
        self._fresh_cli_denied(command+approval)
        self.assertEqual(list(files.profile_state.iterdir()),[])
        self.assertEqual(list(files.ledger.iterdir()),[])
        signer_file.write_bytes(correct_public)
        files.sign()
        client.assert_prior(None)
        claim_sha=hashlib.sha256(_canonical(claim)).hexdigest()
        new_ipc=Path("/tmp")/("v10-recovery-ipc-"+claim_sha[:32]+"-00000002")
        self.assertFalse(new_ipc.exists())
        self.addCleanup(shutil.rmtree,new_ipc,ignore_errors=True)
        proc,port=self._fresh_cli_ready(command+approval)
        list_tools(port)
        first=clean_stop(proc,1)
        checked=run(action("verify-stopped",first))
        self.assertTrue(checked["independent_signed_remote_monotonic_HEAD_verified"])
        recovery=run(action("recovery-preview",first))
        signature=files.signer.sign(_DOMAIN+_canonical(recovery))
        recovery_file=files.approval.parent/"remote-recovery-approval.json"
        recovery_file.write_bytes(_canonical({
            "claim":recovery,"signature_ed25519_base64":base64.b64encode(signature).decode("ascii"),
        }))
        recovery_file.chmod(0o600)
        proc,port=self._fresh_cli_ready(action("recover",first)+[
            "--signed-recovery-approval-file",str(recovery_file)])
        list_tools(port)
        second=clean_stop(proc,2)
        self.assertTrue(run(action("verify-stopped",second))["independent_signed_remote_monotonic_HEAD_verified"])
        # A newer signed remote checkpoint now supersedes an otherwise
        # valid, untouched local clean generation and its two correct pins.
        before={p.name:p.read_bytes() for p in files.ledger.iterdir()}
        profile_before={p.name:p.read_bytes() for p in files.profile_state.iterdir()}
        next_head=hashlib.sha256(b"synthetic independently advanced checkpoint").hexdigest()
        client.publish(generation=3,head_sha256=next_head,
                       expected_previous_head_sha256=second["trusted_independent_host_generation_head_sha256"])
        self._fresh_cli_denied(action("verify-stopped",second))
        self._fresh_cli_denied(action("recovery-preview",second))
        self.assertEqual({p.name:p.read_bytes() for p in files.ledger.iterdir()},before)
        self.assertEqual({p.name:p.read_bytes() for p in files.profile_state.iterdir()},profile_before)
        unchanged()

    def test_REAL_fresh_cli_independent_signed_remote_monotonic_HEAD_lifecycle(self):
        self._exercise_remote_native_file_lifecycle("fresh")

    def test_REAL_upgrade_cli_independent_signed_remote_monotonic_HEAD_lifecycle(self):
        self._exercise_remote_native_file_lifecycle("upgrade")

    def test_REAL_fresh_cli_independent_exec_TLS_signal_and_clean_HEAD(self):
        f,files,root,command,approval=self._fresh_cli_material()
        proc,port=self._fresh_cli_ready(command+approval)
        self.assertTrue(root.exists())
        self.assertEqual(len(list(files.ledger.iterdir())),1)
        with httpx.Client(
            verify=ssl.create_default_context(cafile=str(f.ca)),trust_env=False,
            base_url=f"https://127.0.0.1:{port}",timeout=30,
        ) as client:
            response=client.post("/mcp",headers={**f.fresh.sdk.headers,"Host":HOST},json={
                "jsonrpc":"2.0","id":5291,"method":"tools/list",
            })
            self.assertEqual(response.status_code,200)
            self.assertIn("v10_core_files",response.text)
            self.assertIn("v10_core_knowledge",response.text)
            self.assertFalse(any("plugin" in item["name"] for item in
                                 response.json()["result"]["tools"]))
        proc.send_signal(signal.SIGTERM)
        stdout,_=proc.communicate(timeout=120)
        self.assertEqual(proc.returncode,0)
        result=json.loads(stdout)
        self.assertEqual(result["event"],"clean_stop")
        self.assertTrue(result["first_party_native_fresh_loaded_from_signed_files"])
        self.assertTrue(result["first_party_runtime_identity_loaded_from_signed_profile"])
        self.assertTrue(result["clean_process_signal_shutdown_by_host"])
        self.assertEqual(result["clean_signed_generation"],1)
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertTrue((files.native_root/_ANCHOR/"host-head-00000001.json").is_file())
        self._verify_stopped_cli(files,command,approval,result)
        f.unchanged()

    def test_REAL_fresh_cli_explicit_signed_recovery_generations_and_SIGKILL_spend(self):
        f,files,root,command,approval=self._fresh_cli_material()
        install=files.claim["original_handoff_receipt_hmac_sha256"]
        initial_marker=files.ledger/(install+".consumed.json")
        claim_sha=hashlib.sha256(_canonical(files.claim)).hexdigest()
        for generation in (2,3):
            new_ipc=Path("/tmp")/("v10-recovery-ipc-"+claim_sha[:32]+f"-{generation:08d}")
            self.assertFalse(new_ipc.exists())
            self.addCleanup(shutil.rmtree,new_ipc,ignore_errors=True)
        recovery_file=files.approval.parent/"recovery-approval.json"
        def action(name,report):
            return [*command[:3],name,*command[4:],*approval,
                    "--expected-clean-generation",str(report["clean_signed_generation"]),
                    "--expected-clean-head-sha256",report["trusted_independent_host_generation_head_sha256"],
                    "--expected-clean-profile-receipt-sha256",report["first_party_profile_clean_receipt_sha256"]]
        def checked(command):
            result=subprocess.run(command,stdin=subprocess.DEVNULL,capture_output=True,
                                  timeout=90,close_fds=True)
            self.assertEqual(result.returncode,0)
            return json.loads(result.stdout)
        def sign_recovery(claim,signer):
            sig=signer.sign(_DOMAIN+_canonical(claim))
            recovery_file.write_bytes(_canonical({
                "claim":claim,"signature_ed25519_base64":base64.b64encode(sig).decode("ascii"),
            }))
            recovery_file.chmod(0o600)
        def stop(proc,generation):
            proc.send_signal(signal.SIGTERM)
            stdout,_=proc.communicate(timeout=120)
            self.assertEqual(proc.returncode,0)
            report=json.loads(stdout)
            self.assertEqual(report["event"],"clean_stop")
            self.assertEqual(report["clean_signed_generation"],generation)
            self.assertTrue(report["first_party_profile_clean_state_verified"])
            self.assertFalse(report["production_ready"])
            return report
        def knowledge(port,action_name,**args):
            with httpx.Client(verify=ssl.create_default_context(cafile=str(f.ca)),trust_env=False,
                              base_url=f"https://127.0.0.1:{port}",timeout=30) as client:
                response=client.post("/mcp",headers={**f.fresh.sdk.headers,"Host":HOST},json={
                    "jsonrpc":"2.0","id":5321,"method":"tools/call",
                    "params":{"name":"v10_core_knowledge","arguments":{"action":action_name,**args}},
                })
                self.assertEqual(response.status_code,200)
                self.assertNotIn('"isError":true',response.text)
                return response.text
        proc,port=self._fresh_cli_ready(command+approval)
        title="Synthetic persistent fresh recovery knowledge"
        self.assertIn(title,knowledge(port,"create",kind="memory",title=title,
                                       content="Native file-only generation persistence"))
        first=stop(proc,1)
        original=initial_marker.read_bytes()
        first_witness=(files.ledger/(install+".profile-clean.json")).read_bytes()
        verify=checked(action("verify-stopped",first))
        self.assertTrue(verify["fresh_full_Core_generation_read_only_verified"])
        preview=checked(action("recovery-preview",first))
        self.assertEqual(preview["prior_generation"],1)
        self.assertEqual(preview["next_generation"],2)
        self.assertEqual(preview,checked(action("recovery-preview",first)))
        recover=action("recover",first)
        extra=["--signed-recovery-approval-file",str(recovery_file)]
        spent1=files.ledger/(install+".profile-recovery-00000001.consumed.json")
        self._fresh_cli_denied(recover)
        sign_recovery(preview,Ed25519PrivateKey.generate())
        self._fresh_cli_denied(recover+extra)
        self.assertFalse(spent1.exists())
        sign_recovery(preview,files.signer)
        proc,port=self._fresh_cli_ready(recover+extra)
        self.assertTrue(spent1.is_file())
        self.assertTrue((Path("/tmp")/("v10-recovery-ipc-"+claim_sha[:32]+"-00000002")).is_dir())
        spent1_bytes=spent1.read_bytes()
        self.assertIn(title,knowledge(port,"search",query="persistent fresh recovery"))
        title2="Synthetic second generation recovery record"
        self.assertIn(title2,knowledge(port,"create",kind="memory",title=title2,
                                        content="Second recovered generation persisted"))
        self._fresh_cli_denied(recover+extra)
        second=stop(proc,2)
        self.assertTrue(second["explicit_native_recovery_performed"])
        self.assertNotEqual(first["trusted_independent_host_generation_head_sha256"],
                            second["trusted_independent_host_generation_head_sha256"])
        self.assertTrue((files.native_root/_ANCHOR/"host-head-00000002.json").is_file())
        self.assertTrue((files.ledger/(install+".profile-clean-00000002.json")).is_file())
        self._fresh_cli_denied(action("verify-stopped",first))
        self._fresh_cli_denied(recover+extra)
        self.assertTrue(checked(action("verify-stopped",second))["fresh_full_Core_generation_read_only_verified"])
        preview2=checked(action("recovery-preview",second))
        self.assertEqual(preview2["next_generation"],3)
        sign_recovery(preview2,files.signer)
        recover2=action("recover",second)+extra
        proc,port=self._fresh_cli_ready(recover2)
        self.assertIn(title2,knowledge(port,"search",query="second generation recovery"))
        spent2=files.ledger/(install+".profile-recovery-00000002.consumed.json")
        self.assertTrue(spent2.is_file())
        os.killpg(proc.pid,signal.SIGKILL)
        stdout,_=proc.communicate(timeout=30)
        self.assertEqual(proc.returncode,-signal.SIGKILL)
        self.assertNotIn(b"clean_stop",stdout)
        self.assertFalse((files.ledger/(install+".profile-clean-00000003.json")).exists())
        self.assertFalse((files.native_root/_ANCHOR/"host-head-00000003.json").exists())
        self._fresh_cli_denied(recover2)
        self._fresh_cli_denied(action("verify-stopped",second))
        self._fresh_cli_denied(command+approval)
        self.assertEqual(initial_marker.read_bytes(),original)
        self.assertEqual((files.ledger/(install+".profile-clean.json")).read_bytes(),first_witness)
        self.assertEqual(spent1.read_bytes(),spent1_bytes)
        f.unchanged()

    def test_fresh_cli_missing_approval_changed_key_and_runner_pin_no_state(self):
        f,files,root,command,approval=self._fresh_cli_material()
        self._fresh_cli_denied(command)
        key=files.native_root/"scheduler-event.key"
        old=key.read_bytes()
        key.write_bytes(os.urandom(32))
        self._fresh_cli_denied(command+approval)
        key.write_bytes(old)
        pin=files.native_root/"runner.sha256"
        pin.write_bytes(b"0"*64)
        self._fresh_cli_denied(command+approval)
        self.assertFalse(root.exists())
        self.assertEqual(list(files.ledger.iterdir()),[])
        self.assertEqual(list(files.profile_state.iterdir()),[])
        f.unchanged()

    def test_REAL_fresh_cli_SIGKILL_no_clean_receipt_and_no_restart(self):
        f,files,root,command,approval=self._fresh_cli_material()
        proc,_=self._fresh_cli_ready(command+approval)
        self.assertTrue(root.exists())
        marker=next(files.ledger.iterdir())
        before=marker.read_bytes()
        # Kill the disposable process group, including any compiled Runner.
        os.killpg(proc.pid,signal.SIGKILL)
        stdout,_=proc.communicate(timeout=30)
        self.assertEqual(proc.returncode,-signal.SIGKILL)
        self.assertNotIn(b"clean_stop",stdout)
        self.assertFalse((files.native_root/_ANCHOR/"host-head-00000001.json").exists())
        self.assertEqual(list(files.ledger.iterdir()),[marker])
        verify=[*command[:3],"verify-stopped",*command[4:],*approval]
        self._fresh_cli_denied(verify+["--expected-clean-head-sha256","0"*64,
            "--expected-clean-profile-receipt-sha256","0"*64])
        self._fresh_cli_denied(command+approval)
        self.assertEqual(marker.read_bytes(),before)
        f.unchanged()

    def _upgrade_cli_material(self,*,real_image=None):
        def folder(label):
            d=tempfile.TemporaryDirectory(dir="/tmp",prefix="v10-upgrade-cli-"+label+"-")
            self.addCleanup(d.cleanup)
            return Path(d.name)
        original=ActualOriginalOfflineInstallSignedSourceBridgeTests(
            "test_real_original_nine_service_upgrade_and_smtp_held_bind_signed_source"
        )
        self.addCleanup(original.doCleanups)
        original.setUp()
        original.base.call()
        tar=RealSignedImageArchivePairTests("test_real_signed_oci_manifest_and_whole_tar_both_bound")
        self.addCleanup(tar.doCleanups)
        tar.setUp()
        tar.archive.chmod(0o600)
        preview=original.inputs("upgrade")
        preview.update(owner_release_policy=tar.policy,signed_release_manifest=tar.manifest,
                       detached_release_signature=tar.signature,archive_path=tar.archive,
                       expected_archive_sha256=tar.archive_sha,host_evidence_key=os.urandom(32))
        if real_image is not None:
            preview.update(real_image)
        stage=original.stage("upgrade")
        planned=preview["proposed_new_volume_names"]
        output=folder("handoff")
        compose=output/"original-activation.yml"
        receipt=output/"original-activation.json"
        attest_v10_preexisting_completed_original_offline_install_by_host(
            preview_parameters=preview,offline_install_parameters=stage,
            planned_new_volume_names=planned,output_compose=compose,
            output_receipt=receipt,explicit_offline_preproduction_only=True,
        )
        sdk=RealSDKCoreFileASGIAssemblyTests("test_isolated_sdk_host_registers_one_schema_without_secret_fields")
        self.addCleanup(sdk.doCleanups)
        sdk.setUp()
        ca,cert,key=_make_ephemeral_tls(folder("tls"))
        native=folder("native")
        ipc=folder("ipc")
        (native/_UPGRADE_ANCHOR).mkdir(mode=0o700)
        for name,value in {
            "runner.sha256":hashlib.sha256(Path("/opt/postmaster/bin/postmaster-plugin-runner").read_bytes()).hexdigest().encode("ascii"),
            "tls.pem":cert.read_bytes(),"tls.key":key.read_bytes(),
            **{name+".key":os.urandom(32) for name in _UPGRADE_KEYS},
        }.items():
            dest=native/name
            dest.write_bytes(value)
            dest.chmod(0o600)
        files=_ApprovalFiles(
            self,mode="upgrade",preview=preview,stage=stage,planned=planned,
            compose=compose,receipt=receipt,file_profile_sdk=sdk.fixture,
            upgrade_native_parameters=dict(upgrade_native_bootstrap_root=native,upgrade_native_ipc_root=ipc),
        )
        files.native_root=native
        files.workspace=stage["workspace"]
        flags=[]
        for name,value in files.params.items():
            if value is None:
                continue
            if name=="explicit_preproduction_only":
                flags.append("--explicit-preproduction-only")
            else:
                flags.extend(("--"+name.replace("_","-"),str(value)))
        command=[sys.executable,"-m","v10_owner_file_upgrade_service_cli"]
        result=subprocess.run(command+["preview"]+flags,stdin=subprocess.DEVNULL,
                              capture_output=True,timeout=90,close_fds=True)
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout),files.claim)
        self.assertTrue(files.claim["first_party_native_upgrade_initial_boot_only"])
        self.assertEqual(files.claim["original_held_mail_count"],1)
        self.assertEqual(list(files.ledger.iterdir()),[])
        self.assertEqual(list(files.profile_state.iterdir()),[])
        self.assertFalse(any((files.workspace/name).exists() for name in _UPGRADE_ROOTS))
        original.base.assert_original_untouched()
        return original,sdk,ca,files,command+["serve"]+flags,[
            "--signed-operator-approval-file",str(files.approval),
        ]

    def test_REAL_upgrade_cli_independent_exec_TLS_clean_HEAD_and_original_rollback(self):
        original,sdk,ca,files,command,approval=self._upgrade_cli_material()
        proc,port=self._fresh_cli_ready(command+approval)
        with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)),trust_env=False,
                          base_url=f"https://127.0.0.1:{port}",timeout=30) as client:
            response=client.post("/mcp",headers={**sdk.headers,"Host":HOST},json={
                "jsonrpc":"2.0","id":5301,"method":"tools/list",
            })
            self.assertEqual(response.status_code,200)
            self.assertIn("v10_core_files",response.text)
            self.assertIn("v10_core_knowledge",response.text)
        proc.send_signal(signal.SIGTERM)
        stdout,_=proc.communicate(timeout=120)
        self.assertEqual(proc.returncode,0)
        result=json.loads(stdout)
        self.assertEqual(result["event"],"clean_stop")
        self.assertTrue(result["first_party_native_upgrade_loaded_from_signed_files"])
        self.assertTrue(result["original_v9_rollback_preserved"])
        self.assertTrue(result["original_held_mail_count_unchanged"])
        self.assertEqual(result["clean_signed_generation"],1)
        self.assertTrue((files.native_root/_UPGRADE_ANCHOR/"host-head-00000001.json").is_file())
        self._verify_stopped_cli(files,command,approval,result)
        original.base.assert_original_untouched()

    def test_REAL_upgrade_cli_explicit_signed_recovery_generations_SIGKILL_and_v9_rollback(self):
        original,sdk,ca,files,command,approval=self._upgrade_cli_material()
        install=files.claim["original_handoff_receipt_hmac_sha256"]
        initial_marker=files.ledger/(install+".consumed.json")
        claim_sha=hashlib.sha256(_canonical(files.claim)).hexdigest()
        for generation in (2,3):
            new_ipc=Path("/tmp")/("v10-recovery-ipc-"+claim_sha[:32]+f"-{generation:08d}")
            self.assertFalse(new_ipc.exists())
            self.addCleanup(shutil.rmtree,new_ipc,ignore_errors=True)
        recovery_file=files.approval.parent/"recovery-approval.json"
        def action(name,report):
            return [*command[:3],name,*command[4:],*approval,
                    "--expected-clean-generation",str(report["clean_signed_generation"]),
                    "--expected-clean-head-sha256",report["trusted_independent_host_generation_head_sha256"],
                    "--expected-clean-profile-receipt-sha256",report["first_party_profile_clean_receipt_sha256"]]
        def checked(command):
            result=subprocess.run(command,stdin=subprocess.DEVNULL,capture_output=True,
                                  timeout=90,close_fds=True)
            self.assertEqual(result.returncode,0)
            return json.loads(result.stdout)
        def sign_recovery(claim,signer):
            sig=signer.sign(_DOMAIN+_canonical(claim))
            recovery_file.write_bytes(_canonical({
                "claim":claim,"signature_ed25519_base64":base64.b64encode(sig).decode("ascii"),
            }))
            recovery_file.chmod(0o600)
        def stop(proc,generation):
            proc.send_signal(signal.SIGTERM)
            stdout,_=proc.communicate(timeout=120)
            self.assertEqual(proc.returncode,0)
            report=json.loads(stdout)
            self.assertEqual(report["event"],"clean_stop")
            self.assertEqual(report["clean_signed_generation"],generation)
            self.assertTrue(report["first_party_profile_clean_state_verified"])
            self.assertFalse(report["production_ready"])
            self.assertTrue(report["original_v9_rollback_preserved"])
            self.assertTrue(report["original_held_mail_count_unchanged"])
            original.base.assert_original_untouched()
            return report
        def knowledge(port,action_name,**args):
            with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)),trust_env=False,
                              base_url=f"https://127.0.0.1:{port}",timeout=30) as client:
                response=client.post("/mcp",headers={**sdk.headers,"Host":HOST},json={
                    "jsonrpc":"2.0","id":5321,"method":"tools/call",
                    "params":{"name":"v10_core_knowledge","arguments":{"action":action_name,**args}},
                })
                self.assertEqual(response.status_code,200)
                self.assertNotIn('"isError":true',response.text)
                return response.text
        proc,port=self._fresh_cli_ready(command+approval)
        title="Synthetic persistent upgraded recovery knowledge"
        self.assertIn(title,knowledge(port,"create",kind="memory",title=title,
                                       content="Native file-only generation persistence"))
        first=stop(proc,1)
        original_marker_bytes=initial_marker.read_bytes()
        first_witness=(files.ledger/(install+".profile-clean.json")).read_bytes()
        verify=checked(action("verify-stopped",first))
        self.assertTrue(verify["upgrade_full_Core_generation_read_only_verified"])
        preview=checked(action("recovery-preview",first))
        self.assertEqual(preview["prior_generation"],1)
        self.assertEqual(preview["next_generation"],2)
        self.assertEqual(preview,checked(action("recovery-preview",first)))
        recover=action("recover",first)
        extra=["--signed-recovery-approval-file",str(recovery_file)]
        spent1=files.ledger/(install+".profile-recovery-00000001.consumed.json")
        self._fresh_cli_denied(recover)
        sign_recovery(preview,Ed25519PrivateKey.generate())
        self._fresh_cli_denied(recover+extra)
        self.assertFalse(spent1.exists())
        sign_recovery(preview,files.signer)
        proc,port=self._fresh_cli_ready(recover+extra)
        self.assertTrue(spent1.is_file())
        self.assertTrue((Path("/tmp")/("v10-recovery-ipc-"+claim_sha[:32]+"-00000002")).is_dir())
        spent1_bytes=spent1.read_bytes()
        self.assertIn(title,knowledge(port,"search",query="persistent upgraded recovery"))
        title2="Synthetic second generation recovery record"
        self.assertIn(title2,knowledge(port,"create",kind="memory",title=title2,
                                        content="Second recovered generation persisted"))
        self._fresh_cli_denied(recover+extra)
        second=stop(proc,2)
        self.assertTrue(second["explicit_native_recovery_performed"])
        self.assertNotEqual(first["trusted_independent_host_generation_head_sha256"],
                            second["trusted_independent_host_generation_head_sha256"])
        self.assertTrue((files.native_root/_UPGRADE_ANCHOR/"host-head-00000002.json").is_file())
        self.assertTrue((files.ledger/(install+".profile-clean-00000002.json")).is_file())
        self._fresh_cli_denied(action("verify-stopped",first))
        self._fresh_cli_denied(recover+extra)
        self.assertTrue(checked(action("verify-stopped",second))["upgrade_full_Core_generation_read_only_verified"])
        preview2=checked(action("recovery-preview",second))
        self.assertEqual(preview2["next_generation"],3)
        sign_recovery(preview2,files.signer)
        recover2=action("recover",second)+extra
        proc,port=self._fresh_cli_ready(recover2)
        self.assertIn(title2,knowledge(port,"search",query="second generation recovery"))
        spent2=files.ledger/(install+".profile-recovery-00000002.consumed.json")
        self.assertTrue(spent2.is_file())
        os.killpg(proc.pid,signal.SIGKILL)
        stdout,_=proc.communicate(timeout=30)
        self.assertEqual(proc.returncode,-signal.SIGKILL)
        self.assertNotIn(b"clean_stop",stdout)
        self.assertFalse((files.ledger/(install+".profile-clean-00000003.json")).exists())
        self.assertFalse((files.native_root/_UPGRADE_ANCHOR/"host-head-00000003.json").exists())
        self._fresh_cli_denied(recover2)
        self._fresh_cli_denied(action("verify-stopped",second))
        self._fresh_cli_denied(command+approval)
        self.assertEqual(initial_marker.read_bytes(),original_marker_bytes)
        self.assertEqual((files.ledger/(install+".profile-clean.json")).read_bytes(),first_witness)
        self.assertEqual(spent1.read_bytes(),spent1_bytes)
        original.base.assert_original_untouched()

    def test_upgrade_cli_missing_approval_changed_key_and_existing_derivative_refused(self):
        original,_,_,files,command,approval=self._upgrade_cli_material()
        self._fresh_cli_denied(command)
        key=files.native_root/"database-derivative.key"
        old=key.read_bytes()
        key.write_bytes(os.urandom(32))
        self._fresh_cli_denied(command+approval)
        key.write_bytes(old)
        root=files.workspace/_UPGRADE_ROOTS[0]
        root.mkdir(mode=0o700)
        self._fresh_cli_denied(command+approval)
        self.assertEqual(list(root.iterdir()),[])
        self.assertEqual(list(files.ledger.iterdir()),[])
        self.assertEqual(list(files.profile_state.iterdir()),[])
        self.assertFalse(any((files.workspace/name).exists() for name in _UPGRADE_ROOTS[1:]))
        original.base.assert_original_untouched()

    def test_REAL_upgrade_cli_SIGKILL_no_clean_receipt_no_restart_and_original_untouched(self):
        original,_,_,files,command,approval=self._upgrade_cli_material()
        proc,_=self._fresh_cli_ready(command+approval)
        marker=next(files.ledger.iterdir())
        before=marker.read_bytes()
        os.killpg(proc.pid,signal.SIGKILL)
        stdout,_=proc.communicate(timeout=30)
        self.assertEqual(proc.returncode,-signal.SIGKILL)
        self.assertNotIn(b"clean_stop",stdout)
        self.assertFalse((files.native_root/_UPGRADE_ANCHOR/"host-head-00000001.json").exists())
        self.assertEqual(list(files.ledger.iterdir()),[marker])
        verify=[*command[:3],"verify-stopped",*command[4:],*approval]
        self._fresh_cli_denied(verify+["--expected-clean-head-sha256","0"*64,
            "--expected-clean-profile-receipt-sha256","0"*64])
        self._fresh_cli_denied(command+approval)
        self.assertEqual(marker.read_bytes(),before)
        original.base.assert_original_untouched()

    def test_REAL_upgrade_file_approval_before_first_private_Core_and_TLS(self):
        self._exercise_upgrade(file_profile=False)

    def test_REAL_upgrade_signed_profile_builds_identity_and_settings(self):
        self._exercise_upgrade(file_profile=True)

    def _exercise_upgrade(self,*,file_profile):
        tar=RealSignedImageArchivePairTests(
            "test_real_signed_oci_manifest_and_whole_tar_both_bound"
        )
        self.addCleanup(tar.doCleanups)
        tar.setUp()
        tar.archive.chmod(0o600)
        private=tempfile.TemporaryDirectory(dir="/tmp",prefix="v10-approved-upgrade-")
        self.addCleanup(private.cleanup)
        root=Path(private.name)
        compose=root/"original-activation.yml"
        receipt=root/"original-activation.json"
        base=RealOriginalSingleHostCompositeCoreRunnerBootTests(
            "test_exact_host_only_original_first_boot_then_two_real_HTTPS_Rust_service_generations_and_safe_v9"
        )
        self.addCleanup(base.doCleanups)
        original_build=base.build
        holder={}

        def approved_build(**changes):
            original=base.fixture.original.stage
            preview=original.signed.inputs("upgrade")
            preview.update({
                "owner_release_policy":tar.policy,
                "signed_release_manifest":tar.manifest,
                "detached_release_signature":tar.signature,
                "archive_path":tar.archive,
                "expected_archive_sha256":tar.archive_sha,
                "host_evidence_key":os.urandom(32),
            })
            stage=original.original
            planned=preview["proposed_new_volume_names"]
            attest_v10_preexisting_completed_original_offline_install_by_host(
                preview_parameters=preview,offline_install_parameters=stage,
                planned_new_volume_names=planned,output_compose=compose,
                output_receipt=receipt,explicit_offline_preproduction_only=True,
            )

            def actual_approved_constructor(**kwargs):
                files=_ApprovalFiles(
                    self,mode="upgrade",preview=preview,stage=stage,planned=planned,
                    compose=compose,receipt=receipt,upgrade_host_parameters=kwargs,
                    file_profile_sdk=base.fixture.sdk.fixture if file_profile else None,
                )
                self.assertEqual(list(files.ledger.iterdir()),[])
                self.assertEqual(files.claim["original_held_mail_count"],1)
                if file_profile:
                    self.assertEqual(files.profile_state.parent,stage["workspace"])
                    self.assertEqual(list(files.profile_state.iterdir()),[])
                    # An external profile state is NOT a valid original
                    # upgrade Settings location. Reject BEFORE consumption.
                    outside=tempfile.TemporaryDirectory(
                        dir="/tmp",prefix="v10-wrong-upgrade-profile-",
                    )
                    self.addCleanup(outside.cleanup)
                    with self.assertRaises(V10OwnerFileCoreActivationDenied):
                        files.build(runtime_profile_state_root=Path(outside.name))
                    self.assertEqual(list(Path(outside.name).iterdir()),[])
                    self.assertEqual(list(files.ledger.iterdir()),[])
                    self.assertEqual(list(files.profile_state.iterdir()),[])
                activation=files.build()
                self.assertEqual(len(list(files.ledger.iterdir())),1)
                holder.update(files=files,activation=activation)
                return activation._host._host.host

            with patch.object(
                base_boot_module,"assemble_original_v10_complete_one_host_core_runner_by_host",
                actual_approved_constructor,
            ):
                return original_build(**changes)

        base.build=approved_build
        base.setUp()
        activated=holder["activation"]
        self.assertIs(activated._host._host.host,base.first)
        result=asyncio.run(self.actual_live(
            activated,ca=base.ca,headers=base.fixture.headers,signum=signal.SIGINT,
            unknown_token=(base.fixture.sdk.fixture.sign(subject="unlisted-person")
                           if file_profile else None),
        ))
        self.assertIs(result["first_party_runtime_identity_loaded_from_signed_profile"],
                      file_profile)
        self.assertEqual(result["install_mode"],"upgrade")
        self.assertEqual(result["clean_signed_generation"],1)
        self.assertTrue(result["original_v9_rollback_preserved"])
        files=holder["files"]
        marker=next(files.ledger.iterdir())
        before=marker.read_bytes()
        with self.assertRaises(V10OwnerFileCoreActivationDenied):
            files.build()
        self.assertEqual(marker.read_bytes(),before)
        base.fixture.original.stage.signed.base.assert_original_untouched()


if __name__=="__main__":
    unittest.main()
