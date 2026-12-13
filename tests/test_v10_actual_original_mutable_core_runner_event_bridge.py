"""True original nine-service signed writable Core + SAME Rust WIT event route.

Exercises the ALREADY implemented generic signed original after-commit
event outbox, CoreAuthorityLedger, scoped PermissionBroker, source HMAC and
durable one-use handoff with the original nine-service migrator's actual
writable signed HTTPS/MCP Core and original source-compiled parent-pinned
Rust/Wasmtime Runner in ONE lifespan. No arbitrary plugin ZIP, network,
SMTP, IMAP, v9 Portainer, guest Core SQL or provider effects.

The fixture event's synthetic contact row is a disposable same-SQLite
domain separate from original eight SQLite files; converting original
FileStore/Knowledge/Scheduler transactions to emit these event rows is
STILL a distinct production blocker (do not claim completed).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
import tempfile
import unittest

import httpx

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_event_handoff_v10 import CoreGenericEventHandoffV10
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
from postmaster.plugin_permissions_v10 import PermissionRequest
from postmaster.plugin_runner_ipc_v10 import RunnerProbeClient
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from postmaster.plugin_wit_extension_dispatch_v10 import CoreWitExtensionDispatcher
from test_v10_actual_original_mutable_core_runner_supervisor import (
    RealOriginalMutableCoreRustRunnerTests,
)
from v10_original_mutable_core_runner_supervisor import (
    OriginalV10MutableCoreRunnerDenied,
)


_EVENT="crm.event"
_DIGEST="a"*64
_RESOURCE="contact_1"
_HANDLE="res_contact12345678"
_SCALAR=3


class RealOriginalMigratedCoreRunnerWitEventTests(unittest.TestCase):
    def setUp(self):
        src=RealOriginalMutableCoreRustRunnerTests(
            "test_unapproved_or_forged_smoke_WIT_cannot_start_original_signed_core_or_runner"
        )
        self.addCleanup(src.doCleanups)
        src.setUp()
        self.original=src
        self.fixture=src.fixture
        self.core=src.fixture.runtime
        self.host=src.supervisor(self.core)
        self.authority=self.core.access_bridge._authority
        self.assertIsInstance(self.authority,CoreAuthorityLedger)
        self.scoped=ScopedPermissionBroker(self.authority._broker)
        self.identity=self.core.access_bridge.authenticate_headers(
            self.original.base.headers,
        )
        self.caller=self.identity.caller
        self.assertIsInstance(self.caller,TrustedCaller)
        self.assertEqual(self.caller.tenant_id,"tenant-a")
        # CLI fixture metadata is read via an independent exec BEFORE
        # arming the original Core's live-TLS Python fork-denial hook.
        raw=subprocess.run(
            [str(src.bin),"--extension-fixture-info"],
            capture_output=True,text=True,timeout=8,check=True,
            env={
                "POSTMASTER_V10_DEV_ONLY":"1",
                "HOME":"/tmp","PATH":"/usr/bin:/bin",
            },
        )
        desc=json.loads(raw.stdout)
        self.assertEqual(desc["plugin_id"],"com.postmaster.extensions")
        self.assertEqual(desc["installation_id"],"inst_extensions123")
        self.assertEqual(desc["generation"],3)
        self.artifact=VerifiedArtifact(
            desc["plugin_id"],desc["installation_id"],
            desc["artifact_sha256"],
        )
        actor=self.caller.principal_id
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id="tenant-a",generation=3,
            authorized_actor=actor,user_confirmed=True,
        )
        self.authority.set_actor_access_by_host(
            self.caller,resource_id=_RESOURCE,
            capability="contacts.edit",allowed=True,
            authorized_actor=actor,user_confirmed=True,
        )
        self.registry=SurfaceRegistry(
            [Surface(
                _EVENT,"event",1,"after_commit",_DIGEST,"contacts.edit",
            )],
            can_publish=lambda art,point:art==self.artifact,
            can_publish_tenant=lambda tenant,art,point:
                tenant=="tenant-a" and art==self.artifact,
            can_view=lambda caller,point:
                caller==self.caller,
            installation_active=lambda entry:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=entry.tenant_id,
                    generation=3,
                ),
            multi_tenant=True,
        )
        self.registry.install(
            self.artifact,[Contribution("on_event",_EVENT,1)],
            tenant_id="tenant-a",
        )
        self.contribution=self.registry.discover(self.caller,_EVENT)[0]
        tmp=tempfile.TemporaryDirectory(
            prefix="v10-original-migrated-real-signed-event-",dir="/tmp",
        )
        self.addCleanup(tmp.cleanup)
        self.private=Path(tmp.name)
        os.chmod(self.private,0o700)
        domain=self.private/"core-domain"
        domain.mkdir(mode=0o700)
        self.source=CoreGenericTransactionalEventOutboxV10(
            root=domain,host_hmac_key=b"A"*32,
            surfaces=self.registry,explicit_development_opt_in=True,
            initialize_new_database=True,
        )
        with self.source._connect() as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE original_core_domain("
                       "key TEXT PRIMARY KEY,score INTEGER NOT NULL)")
            db.execute("INSERT INTO original_core_domain VALUES('contact_1',0)")
            db.commit()
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE original_core_domain SET score=3 WHERE key='contact_1'"
            )
            pinned=db.execute(
                "SELECT score FROM original_core_domain WHERE key='contact_1'"
            ).fetchone()[0]
            self.assertEqual(pinned,_SCALAR)
            source_event=self.source.append_under_domain_transaction(
                db=db,core_caller=self.caller,
                operation_id="op_original11111111",
                event_name=_EVENT,resource_handle=_HANDLE,
                payload_sha256=original_core_pure_numeric_event_input_digest_v10(
                    caller=self.caller,event_name=_EVENT,
                    resource_id=_RESOURCE,scalar_input=pinned,
                ),
            )
        self.event_id=source_event.event_id
        self.assertEqual(self.source.audit_all()["event_count"],1)
        self.handoff=CoreGenericEventHandoffV10(
            source=self.source,host_hmac_key=b"B"*32,
            original_installation_active=lambda caller,entry,gen:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=caller.tenant_id,
                    generation=gen,
                ),
            owner_scoped_event_access=lambda caller,entry,point:
                caller==self.caller and point.name==_EVENT,
            explicit_development_opt_in=True,initialize_mode=True,
        )

    def bridge(self):
        runner=self.host._runner
        client=RunnerProbeClient(
            runner._socket,expected_runner_uid=os.geteuid(),
            expected_runner_pid=runner.pinned_child_pid,
        )
        dispatcher=CoreWitExtensionDispatcher(
            runner=client,surfaces=self.registry,
            authority=self.authority,scoped=self.scoped,
            runner_generation=3,
            host_session_for=lambda caller:self.identity.host_session_id,
            actor_may_consume=lambda caller,entry,point,resource:
                caller==self.caller and resource==_RESOURCE,
        )
        return OriginalCorePureWitEventBridgeV10(
            handoff=self.handoff,dispatcher=dispatcher,
            explicit_import_free_fixture_only=True,
        )

    def grant(self):
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",self.artifact,3),
            PermissionRequest("contacts","edit"),
            scope="selected",allowed_resources=(_RESOURCE,),
            authorized_actor=self.caller.principal_id,
            user_confirmed=True,approver=self.caller,
        )

    async def dispatch(self,*,bridge=None,**changes):
        settings={
            "bridge":self.bridge() if bridge is None else bridge,
            "signed_access_headers":self.original.base.headers,
            "contribution":self.contribution,
            "event_id":self.event_id,
            "original_host_resource_id":_RESOURCE,
            "original_source_resource_handle":_HANDLE,
            "pure_scalar_input":_SCALAR,
            "explicit_owner_approval":True,
        }
        settings.update(changes)
        return await self.host.dispatch_pure_original_wit_event_by_host(
            **settings,
        )

    async def live(self,callback):
        await self.host.start()
        self.assertTrue(self.host._runner.healthy_by_host())
        try:
            await callback()
        finally:
            await self.host.stop()
        self.assertIsNotNone(self.host.clean_generation_receipt)
        self.assertIsNotNone(self.host.clean_host_witness_receipt)
        self.assertEqual(self.host.clean_host_witness_receipt["generation"],1)
        self.assertFalse(self.core.files.lease.active)
        self.fixture.untouched()

    def test_same_authenticated_signed_Core_Runner_WIT_after_commit_and_no_double_dispatch(self):
        self.grant()
        async def run():
            bridge=self.bridge()
            report=await self.dispatch(bridge=bridge)
            self.assertEqual(report.status,"accepted")
            self.assertEqual(report.proposal_scalar,3)
            self.assertEqual(report.source_event_id,self.event_id)
            self.assertFalse(report.external_effects_authorized)
            self.assertFalse(report.auto_replay_allowed)
            self.assertEqual(self.handoff.audit_all()["accepted"],1)
            self.assertEqual(self.handoff.audit_all()["in_doubt"],0)
            with self.assertRaises(OriginalV10MutableCoreRunnerDenied):
                # Terminal HMAC ledger bars the same source event forever.
                await self.dispatch(bridge=bridge)
            self.assertEqual(self.handoff.audit_all()["accepted"],1)
            self.assertEqual(self.source.audit_all()["event_count"],1)
            # Original JWT/FastMCP+FileStore remains the SAME live Core.
            verify=ssl.create_default_context(cafile=str(self.original.base.ca))
            async with httpx.AsyncClient(
                verify=verify,
                base_url=f"https://127.0.0.1:{self.host.bound_port}",
                trust_env=False,timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                # The actual original server is already live; verify
                # no unexpected extra MCP tool was registered by WIT.
                tools=await client.post(
                    "/mcp",headers=self.original.base.headers,
                    json={"jsonrpc":"2.0","id":850,"method":"tools/list"},
                )
                self.assertEqual(tools.status_code,200,tools.text[:200])
                names={t["name"] for t in tools.json()["result"]["tools"]}
                self.assertEqual(
                    names,{"v10_core_files","v10_core_knowledge",
                           "v10_core_projects_tasks"},
                )
        asyncio.run(self.live(run))

    def test_mismatched_event_source_handle_or_scalar_cannot_reach_Rust_WIT(self):
        self.grant()
        async def run():
            with self.assertRaises(OriginalV10MutableCoreRunnerDenied):
                await self.dispatch(
                    original_source_resource_handle="res_unauthorized123456",
                )
            self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
            with self.assertRaises(OriginalV10MutableCoreRunnerDenied):
                await self.dispatch(pure_scalar_input=6)
            self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
            self.assertTrue(self.host._runner.healthy_by_host())
        asyncio.run(self.live(run))

    def test_missing_scoped_core_permission_or_revoked_signed_JWT_never_arms_WIT(self):
        async def run():
            with self.assertRaises(OriginalV10MutableCoreRunnerDenied):
                await self.dispatch()
            self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
            self.grant()
            self.authority.revoke_session_by_host(
                self.identity.host_session_id,
                authorized_actor=self.caller.principal_id,
                user_confirmed=True,
            )
            with self.assertRaises(OriginalV10MutableCoreRunnerDenied):
                await self.dispatch()
            self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
            self.assertTrue(self.host._runner.healthy_by_host())
        asyncio.run(self.live(run))


if __name__=="__main__":
    unittest.main()
