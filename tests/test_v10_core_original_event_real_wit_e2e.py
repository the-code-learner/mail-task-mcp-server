"""Real Rust/Wasmtime WIT event roundtrip after signed Core domain WAL commit.

This is the original import-free synthetic numeric WIT fixture, not a
production event subscriber or provider. Requires native compiled Rust
Runner, nonroot Linux, authenticated Unix SO_PEERCRED and real SQLite
PermissionBroker. Missing prerequisites are FAILURES, not skipped tests.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import tempfile
import unittest

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_event_handoff_v10 import (
    CoreGenericEventHandoffV10, CoreV10EventHandoffDenied,
)
from postmaster.plugin_core_original_wit_event_bridge_v10 import (
    CoreOriginalWitEventDenied,OriginalCorePureWitEventBridgeV10,
    original_core_pure_numeric_event_input_digest_v10,
)
from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,
)
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution,Surface,SurfaceRegistry,
)
from postmaster.plugin_permissions_v10 import (
    PermissionBroker,PermissionRequest,
)
from postmaster.plugin_runner_ipc_v10 import RunnerProbeClient
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from postmaster.plugin_wit_extension_dispatch_v10 import (
    CoreWitExtensionDispatcher,
)

RUNNER_BIN=os.environ.get("POSTMASTER_V10_RUNNER_BIN","")
_EVENT="crm.event"
_DIGEST="a"*64
_SOURCE_PAYLOAD=hashlib.sha256(b"original Core mock typed event; no body").hexdigest()


class RealOriginalCoreWitEventAfterCommitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        if (
            os.name!="posix" or os.geteuid()==0 or not RUNNER_BIN
            or not Path(RUNNER_BIN).is_file()
            or not hasattr(socket,"SO_PEERCRED")
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        ):
            raise AssertionError("real nonroot Linux original Rust Runner + dev gate mandatory")
        tmp=tempfile.TemporaryDirectory(prefix="v10-real-original-event-wit-")
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        os.chmod(self.root,0o700)
        self.socket=self.root/"real-extension.sock"
        self.proc=None
        self.broker=PermissionBroker(self.root/"permissions.sqlite")
        self.scoped=ScopedPermissionBroker(self.broker)
        self.authority=CoreAuthorityLedger(self.broker)
        self.caller=TrustedCaller("alice","tenant-a")
        self.foreign=TrustedCaller("mallory","tenant-b")
        raw=subprocess.run(
            [RUNNER_BIN,"--extension-fixture-info"],
            capture_output=True,text=True,timeout=8,check=True,
            env=dict(os.environ,POSTMASTER_V10_DEV_ONLY="1"),
        )
        self.fixture=json.loads(raw.stdout)
        self.artifact=VerifiedArtifact(
            self.fixture["plugin_id"],self.fixture["installation_id"],
            self.fixture["artifact_sha256"],
        )
        self.assertEqual(self.artifact.plugin_id,"com.postmaster.extensions")
        self.assertEqual(self.fixture["generation"],3)
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id="tenant-a",generation=3,
            authorized_actor="alice",user_confirmed=True,
        )
        self.session=self.authority.start_session_by_host(
            self.caller,authenticated_actor="alice",
            verified_login=True,ttl_seconds=3600,
        )
        self.authority.set_actor_access_by_host(
            self.caller,resource_id="contact_1",
            capability="contacts.edit",allowed=True,
            authorized_actor="alice",user_confirmed=True,
        )
        self.actor_allowed=True
        self.owner=True
        self.registry=SurfaceRegistry(
            [Surface(
                _EVENT,"event",1,"after_commit",_DIGEST,"contacts.edit",
            )],
            can_publish=lambda art,point:art==self.artifact,
            can_publish_tenant=lambda tenant,art,point:
                tenant=="tenant-a" and art==self.artifact,
            can_view=lambda caller,point:
                isinstance(caller,TrustedCaller) and caller==self.caller,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=entry.tenant_id,generation=3,
                ),
            multi_tenant=True,
        )
        self.registry.install(
            self.artifact,[Contribution("on_event",_EVENT,1)],
            tenant_id="tenant-a",
        )
        self.entry=self.registry.discover(self.caller,_EVENT)[0]
        self.domain_root=self.root/"core-domain"
        self.domain_root.mkdir(mode=0o700)
        self.source=CoreGenericTransactionalEventOutboxV10(
            root=self.domain_root,host_hmac_key=b"A"*32,
            surfaces=self.registry,explicit_development_opt_in=True,
            initialize_new_database=True,
        )
        with self.source._connect() as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute(
                "CREATE TABLE original_core_domain (key TEXT PRIMARY KEY,score INTEGER)"
            )
            db.execute("INSERT INTO original_core_domain VALUES('contact_1',0)")
            db.commit()
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE original_core_domain SET score=3 WHERE key='contact_1'"
            )
            pinned_scalar=db.execute(
                "SELECT score FROM original_core_domain WHERE key='contact_1'"
            ).fetchone()[0]
            self.assertEqual(pinned_scalar,3)
            original=self.source.append_under_domain_transaction(
                db=db,core_caller=self.caller,
                operation_id="op_original11111111",
                event_name=_EVENT,
                resource_handle="res_contact12345678",
                payload_sha256=original_core_pure_numeric_event_input_digest_v10(
                    caller=self.caller,event_name=_EVENT,
                    resource_id="contact_1",scalar_input=pinned_scalar,
                ),
            )
        self.event_id=original.event_id
        self.assertEqual(self.source.audit_all()["event_count"],1)
        self.handoff=CoreGenericEventHandoffV10(
            source=self.source,host_hmac_key=b"B"*32,
            original_installation_active=lambda caller,entry,gen:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=caller.tenant_id,generation=gen,
                ),
            owner_scoped_event_access=lambda caller,entry,point:
                self.owner and caller==self.caller and point.name==_EVENT,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        self.client=RunnerProbeClient(
            self.socket,expected_runner_uid=os.getuid(),
        )
        self.dispatcher=CoreWitExtensionDispatcher(
            runner=self.client,surfaces=self.registry,
            authority=self.authority,scoped=self.scoped,
            runner_generation=3,
            host_session_for=lambda caller:self.session,
            actor_may_consume=lambda caller,entry,point,resource:
                self.actor_allowed and caller==self.caller and resource=="contact_1",
        )
        self.bridge=OriginalCorePureWitEventBridgeV10(
            handoff=self.handoff,dispatcher=self.dispatcher,
            explicit_import_free_fixture_only=True,
        )

    async def asyncTearDown(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.socket.unlink(missing_ok=True)

    def grant(self):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",self.artifact,3),
            PermissionRequest("contacts","edit"),
            scope="selected",allowed_resources=("contact_1",),
            authorized_actor="alice",user_confirmed=True,
            approver=self.caller,
        )

    async def start_runner(self):
        self.proc=subprocess.Popen(
            [RUNNER_BIN,"--ipc-smoke",str(self.socket),
             str(os.getuid()),"1"],
            env=dict(os.environ,POSTMASTER_V10_DEV_ONLY="1"),
            stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
        )
        for _ in range(120):
            if self.socket.exists():
                return
            if self.proc.poll() is not None:
                raise AssertionError("real WIT Runner startup denied")
            await asyncio.sleep(.025)
        raise AssertionError("bounded real WIT Runner socket never started")

    async def invoke(self,**changes):
        settings={
            "caller":self.caller,
            "contribution":self.entry,
            "event_id":self.event_id,
            "original_host_resource_id":"contact_1",
            "pure_scalar_input":3,
            "explicit_owner_approval":True,
        }
        settings.update(changes)
        return await self.bridge.evaluate_original_after_commit_once(**settings)

    def source_score(self):
        with sqlite3.connect(str(self.source.path)) as db:
            return db.execute(
                "SELECT score FROM original_core_domain WHERE key='contact_1'"
            ).fetchone()[0]

    async def test_real_original_domain_transaction_to_wit_ipc_to_terminal_ack(self):
        self.grant()
        await self.start_runner()
        result=await self.invoke()
        self.assertEqual(result.status,"accepted")
        self.assertTrue(result.real_rust_wasmtime_ipc_checked)
        self.assertEqual(result.proposal_scalar,3)
        self.assertEqual(result.source_event_id,self.event_id)
        self.assertFalse(result.external_effects_authorized)
        self.assertFalse(result.auto_replay_allowed)
        self.assertFalse(result.production_ready)
        self.assertEqual(self.source_score(),3)
        self.assertEqual(self.source.audit_all()["event_count"],1)
        self.assertEqual(self.handoff.audit_all()["accepted"],1)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],0)
        await asyncio.to_thread(self.proc.wait,5)
        self.assertFalse(self.socket.exists())
        with self.assertRaises(CoreV10EventHandoffDenied):
            await self.invoke()

    async def test_missing_scoped_grant_never_mints_an_attempt_or_starts_runner(self):
        with self.assertRaises(CoreOriginalWitEventDenied):
            await self.invoke()
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
        self.assertFalse(self.socket.exists())

    async def test_wrong_actor_resource_acl_preflight_denies_without_arm(self):
        self.grant()
        self.authority.set_actor_access_by_host(
            self.caller,resource_id="contact_1",capability="contacts.edit",
            allowed=False,authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(CoreOriginalWitEventDenied):
            await self.invoke()
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)

    async def test_unauthorized_tenant_denied_before_the_original_source_id(self):
        self.grant()
        with self.assertRaises((CoreOriginalWitEventDenied,CoreV10EventHandoffDenied)):
            await self.invoke(caller=self.foreign)
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)

    async def test_forged_source_event_id_does_not_consume_original_WIT_runner(self):
        self.grant()
        # The new source-HMAC/value fence refuses unknown event IDs BEFORE
        # the handoff module ever needs to create a prepared attempt.
        with self.assertRaises(CoreOriginalWitEventDenied):
            await self.invoke(event_id="evt_"+"a"*32)
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
        self.assertFalse(self.socket.exists())

    async def test_without_explicit_owner_consent_does_not_create_an_attempt(self):
        self.grant()
        with self.assertRaises(CoreOriginalWitEventDenied):
            await self.invoke(explicit_owner_approval=False)
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)

    async def test_original_installation_generation_change_blocks_guest_and_handoff(self):
        self.grant()
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id="tenant-a",generation=4,
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises((CoreOriginalWitEventDenied,CoreV10EventHandoffDenied)):
            await self.invoke()
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)

    async def test_real_runner_missing_after_arm_is_in_doubt_and_never_replayed(self):
        self.grant()
        # Real Rust Runner is intentionally NOT started. This is the
        # exact crash/connection-loss ambiguity AFTER a durable WAL arm.
        with self.assertRaises(Exception):
            await self.invoke()
        report=self.handoff.audit_all()
        self.assertEqual(report["in_doubt"],1)
        self.assertEqual(report["attempts_replayable_after_crash"],0)
        with self.assertRaises(CoreV10EventHandoffDenied):
            await self.invoke()
        self.assertEqual(self.source_score(),3)

    async def test_revoke_original_grant_AFTER_real_wit_result_keeps_in_doubt(self):
        grant=self.grant()
        await self.start_runner()
        real_evaluate=self.client.evaluate_extension
        def withdraw_after_wit(*args,**kwargs):
            result=real_evaluate(*args,**kwargs)
            self.scoped.revoke_by_host(
                ScopedInstallation.from_host("tenant-a",self.artifact,3),
                grant,authorized_actor="alice",user_confirmed=True,
                approver=self.caller,
            )
            return result
        self.client.evaluate_extension=withdraw_after_wit
        with self.assertRaises(Exception):
            await self.invoke()
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)
        self.assertEqual(self.handoff.audit_all()["accepted"],0)
        with self.assertRaises(CoreOriginalWitEventDenied):
            await self.invoke()
        await asyncio.to_thread(self.proc.wait,5)

    async def test_modified_numeric_scalar_cannot_rewrite_original_committed_event(self):
        self.grant()
        # Owner, session, resource, scoped grant and WIT are all VALID,
        # but the scalar is different from the one HMAC-sealed at source.
        with self.assertRaises(CoreOriginalWitEventDenied):
            await self.invoke(pure_scalar_input=7)
        self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
        self.assertFalse(self.socket.exists())
        self.assertEqual(self.source_score(),3)

    async def test_tampered_original_event_payload_sha_rejected_before_runner(self):
        self.grant()
        with sqlite3.connect(str(self.source.path)) as db:
            db.execute(
                "UPDATE v10_extension_events SET payload_sha256=? "
                "WHERE event_id=?",
                ("f"*64,self.event_id),
            )
        from postmaster.plugin_core_transactional_event_outbox_v10 import (
            CoreV10EventOutboxDenied,
        )
        with self.assertRaises(CoreV10EventOutboxDenied):
            await self.invoke()
        self.assertFalse(self.socket.exists())
        self.assertEqual(self.source_score(),3)

    def test_numeric_source_digest_is_tenant_actor_schema_resource_and_value_bound(self):
        original=original_core_pure_numeric_event_input_digest_v10(
            caller=self.caller,event_name=_EVENT,
            resource_id="contact_1",scalar_input=3,
        )
        with self.source._connect(readonly=True) as db:
            event=db.execute(
                "SELECT payload_sha256 FROM v10_extension_events WHERE event_id=?",
                (self.event_id,),
            ).fetchone()
        self.assertEqual(event["payload_sha256"],original)
        for actor,kind,resource,value in (
            (self.caller,_EVENT,"contact_1",4),
            (self.caller,_EVENT,"contact_2",3),
            (self.caller,"crm.other","contact_1",3),
            (TrustedCaller("bob","tenant-a"),_EVENT,"contact_1",3),
            (TrustedCaller("alice","tenant-b"),_EVENT,"contact_1",3),
        ):
            with self.subTest(actor=actor,kind=kind,resource=resource,value=value):
                changed=original_core_pure_numeric_event_input_digest_v10(
                    caller=actor,event_name=kind,resource_id=resource,
                    scalar_input=value,
                )
                self.assertNotEqual(changed,original)
        for bad in (True,"3",8,-1):
            with self.assertRaises(CoreOriginalWitEventDenied):
                original_core_pure_numeric_event_input_digest_v10(
                    caller=self.caller,event_name=_EVENT,
                    resource_id="contact_1",scalar_input=bad,
                )

    async def test_cancel_after_durable_arm_preserves_uncertain_one_use_state(self):
        self.grant()
        entered=asyncio.Event()
        async def stalled(*args,**kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.dispatcher.propose=stalled
        work=asyncio.create_task(self.invoke())
        await asyncio.wait_for(entered.wait(),3)
        self.assertEqual(self.handoff.audit_all()["in_doubt"],1)
        work.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await work
        with self.assertRaises(CoreV10EventHandoffDenied):
            await self.invoke()
        self.assertEqual(self.handoff.audit_all()["attempts_replayable_after_crash"],0)


if __name__=="__main__":
    unittest.main()
