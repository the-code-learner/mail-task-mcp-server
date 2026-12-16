"""ACTUAL first-party source-migrated Knowledge event -> real Rust WIT.

One signed original v9 DATA+CODE upgraded Core owns original KnowledgeStore,
the Core authority broker, source-HMAC first-party event, generic outbox and
one SOURCE-COMPILED Wasmtime kernel-pinned Runner during ONE live TLS/MCP
session. Unlike synthetic CRM event tests, the native event is emitted by
the actual original KnowledgeStore._audit inside the original knowledge.db.
No operator DATA, sender, provider, plugin ZIP or real guest Core SQL.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import ssl
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import httpx

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_transactional_event_outbox_v10 import (
    CoreGenericTransactionalEventOutboxV10,
)
from postmaster.plugin_core_event_handoff_v10 import (
    CoreGenericEventHandoffV10,
)
from postmaster.plugin_extension_surfaces_v10 import (
    Surface,SurfaceRegistry,Contribution,
)
from postmaster.plugin_permissions_v10 import PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from postmaster.plugin_runner_ipc_v10 import RunnerProbeClient,NATIVE_EVENT_SCHEMA_SHA256
from postmaster.plugin_wit_extension_dispatch_v10 import CoreWitExtensionDispatcher
from v10_original_native_event_outbox_materializer import (
    NativeCoreSourceEventMaterializer,
)
from v10_original_native_first_party_wit_delivery import (
    OriginalNativeFirstPartyWitDenied,
    dispatch_original_native_first_party_wit_once_by_host,
)
from v10_original_native_owner_event_subscriptions import (
    OriginalOwnerNativeEventSubscriptionLedger,
    OriginalNativeEventSubscriptionDenied,
)
from v10_original_core_native_event_persistent_reattach import (
    OriginalNativeEventPersistentCoreDenied,
    attach_original_native_event_persistent_core_by_host,
)
from v10_original_mutable_core_runner_supervisor import (
    OriginalV10MutableCoreRunnerDenied,
)
from v10_original_host_generation_head_witness import (
    OriginalV10HostGenerationWitnessDenied,
)
from v10_original_three_domain_loopback_tls_host import (
    OriginalV10MutableCoreLoopbackTLS,
    OriginalV10MutableCoreTLSDenied,
)
from postmaster.plugin_core_event_handoff_v10 import (
    CoreV10EventHandoffDenied,
)
from test_v10_actual_original_whole_system_host_boot import (
    RealOriginalWholeSystemOneHostAcceptanceTests,
)
from test_v10_core_mcp_asgi_real_sdk import HOST


class RealOriginalNativeFirstPartyToRustWitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealOriginalWholeSystemOneHostAcceptanceTests.setUpClass()

    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("real nonroot original v9 archive+Core+native WIT required")
        outer=RealOriginalWholeSystemOneHostAcceptanceTests(
            "test_one_source_full_host_live_mcp_events_catalog_clean_head_and_real_restart"
        )
        self.addCleanup(outer.doCleanups)
        outer.setUp()
        self.outer=outer
        self.core=outer.first.core
        self.supervisor=outer.first.supervisor
        self.original=outer.f
        self.authority=self.core.access_bridge._authority
        self.assertIsInstance(self.authority,CoreAuthorityLedger)
        self.identity=self.core.access_bridge.authenticate_headers(
            outer.f.headers,
        )
        self.caller=self.identity.caller
        self.assertEqual(self.caller.tenant_id,"tenant-a")
        self.scoped=ScopedPermissionBroker(self.authority._broker)
        raw=subprocess.run(
            [str(outer.base.bin),"--extension-fixture-info"],
            capture_output=True,text=True,timeout=8,check=True,
            env={
                "POSTMASTER_V10_DEV_ONLY":"1",
                "HOME":"/tmp","PATH":"/usr/bin:/bin",
            },
        )
        actual=json.loads(raw.stdout)
        self.assertEqual(actual["plugin_id"],"com.postmaster.extensions")
        self.assertEqual(actual["installation_id"],"inst_extensions123")
        self.assertEqual(actual["generation"],3)
        self.artifact=VerifiedArtifact(
            actual["plugin_id"],actual["installation_id"],
            actual["artifact_sha256"],
        )
        self.native_domain=(
            "scheduler" if self._testMethodName.startswith("test_scheduler_")
            else "knowledge"
        )
        self.native_event_name=(
            "scheduler.reminder.created"
            if self.native_domain=="scheduler" else "knowledge.create"
        )
        self.native_capability=(
            "scheduler.tasks.read_payload"
            if self.native_domain=="scheduler" else "knowledge.memories.read"
        )
        self.native_permission=(
            ("scheduler.tasks","read_payload")
            if self.native_domain=="scheduler" else ("knowledge.memories","read")
        )
        owner=self.caller.principal_id
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id="tenant-a",generation=3,
            authorized_actor=owner,user_confirmed=True,
        )
        self.registry=self.make_registry(self.authority)
        self.contribution=self.registry.discover(
            self.caller,self.native_event_name,
        )[0]
        tmp=tempfile.TemporaryDirectory(
            dir="/tmp",prefix="v10-real-native-first-party-to-wit-",
        )
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        os.chmod(self.root,0o700)
        self.source=CoreGenericTransactionalEventOutboxV10(
            root=self.root,host_hmac_key=b"A"*32,
            surfaces=self.registry,explicit_development_opt_in=True,
            initialize_new_database=True,
        )
        self.materializer=NativeCoreSourceEventMaterializer(
            host=self.core,outbox=self.source,
            independent_host_hmac_key=b"B"*32,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        self.handoff=None
        self.core.projects.scheduler.create_owner(
            owner,"Original native event WIT owner",
        )
        self.subscriptions=None
        self.headers={**self.original.headers,"Host":HOST}

    def make_registry(self,authority:CoreAuthorityLedger)->SurfaceRegistry:
        """Rehydrate registry with the CURRENT Core generation authority."""
        registry=SurfaceRegistry(
            [Surface(
                self.native_event_name,"event",1,"after_commit",
                ("a"*64 if self._testMethodName=="test_native_unreviewed_typed_schema_never_arms"
                 else NATIVE_EVENT_SCHEMA_SHA256),self.native_capability,
            )],
            can_publish=lambda art,point:art==self.artifact,
            can_publish_tenant=lambda tenant,art,point:
                tenant=="tenant-a" and art==self.artifact,
            can_view=lambda caller,point:caller==self.caller,
            installation_active=lambda entry:
                authority.is_active_installation(
                    entry.identity,tenant_id=entry.tenant_id,generation=3,
                ),
            multi_tenant=True,
        )
        registry.install(
            self.artifact,
            [Contribution("on_event",self.native_event_name,1)],
            tenant_id="tenant-a",
        )
        return registry

    def grant(self,handle:str)->None:
        actor=self.caller.principal_id
        self.authority.set_actor_access_by_host(
            self.caller,resource_id=handle,
            capability=self.native_capability,allowed=True,
            authorized_actor=actor,user_confirmed=True,
        )
        self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",self.artifact,3),
            PermissionRequest(*self.native_permission),
            scope="selected",allowed_resources=(handle,),
            authorized_actor=actor,user_confirmed=True,approver=self.caller,
        )

    def dispatcher(self,handle:str)->CoreWitExtensionDispatcher:
        self.assertTrue(self.supervisor._runner_ready_by_host())
        runner=self.supervisor._runner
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
                caller==self.caller
                and entry.identity==self.artifact
                and point.name==self.native_event_name
                and resource==handle,
        )
        self.subscriptions=OriginalOwnerNativeEventSubscriptionLedger(
            materializer=self.materializer,dispatcher=dispatcher,
            independent_host_hmac_key=b"D"*32,
            explicit_development_opt_in=True,initialize_mode=True,
        )
        self.handoff=CoreGenericEventHandoffV10(
            source=self.source,host_hmac_key=b"C"*32,
            original_installation_active=lambda caller,entry,generation:
                self.authority.is_active_installation(
                    entry.identity,tenant_id=caller.tenant_id,
                    generation=generation,
                ),
            owner_scoped_event_access=lambda caller,entry,point:
                caller==self.caller
                and entry.identity==self.artifact
                and point.name==self.native_event_name,
            owner_subscription_arm_guard=(
                self.subscriptions.assert_live_under_generic_arm_transaction_by_host
            ),
            explicit_development_opt_in=True,initialize_mode=True,
        )
        return dispatcher

    async def create_real_signed_first_party_source(self,client):
        result=await self.outer.base.rpc(
            client,"v10_core_projects_tasks",{
                "action":"create_project",
                "name":"REAL upgraded source HMAC and WIT",
            },self.headers,9100,
        )
        self.assertEqual(result.status_code,200,result.text[:180])
        if self.native_domain=="scheduler":
            created=await self.outer.base.rpc(
                client,"v10_core_projects_tasks",{
                    "action":"create_reminder",
                    "title":"PRIVATE-ORIGINAL-SCHEDULER-WIT-TITLE",
                    "when_utc":"2035-01-01T10:00:00+00:00",
                },self.headers,9101,
            )
        else:
            created=await self.outer.base.rpc(
                client,"v10_core_knowledge",{
                    "action":"create","kind":"memory",
                    "title":"PRIVATE-ORIGINAL-NATIVE-WIT-TITLE",
                    "content":"MUST-NOT-BE-SENT-TO-RUST",
                },self.headers,9101,
            )
        self.assertEqual(created.status_code,200,created.text[:180])
        source=await self.outer.base.rpc(
            client,"v10_core_events",{"domain":self.native_domain},
            self.headers,9102,
        )
        self.assertEqual(source.status_code,200,source.text[:200])
        self.assertIn(self.native_event_name,source.text)
        self.assertNotIn("MUST-NOT-BE-SENT-TO-RUST",source.text)
        self.assertNotIn("PRIVATE-ORIGINAL-SCHEDULER-WIT-TITLE",source.text)
        page=await client.get("/workspace/v10?section=analytics&tab=events&event_domain="+self.native_domain,
                              headers=self.headers)
        self.assertEqual(page.status_code,200,page.text[:250])
        self.assertIn(self.native_event_name,page.text)
        for secret in ("PRIVATE-ORIGINAL-NATIVE-WIT-TITLE","MUST-NOT-BE-SENT-TO-RUST",
                       "PRIVATE-ORIGINAL-SCHEDULER-WIT-TITLE"):
            self.assertNotIn(secret,page.text)

    async def live(self,callback):
        service=asyncio.create_task(self.outer.gated_first.serve())
        port=await asyncio.wait_for(
            self.outer.gated_first.wait_until_ready(),timeout=30,
        )
        tls=ssl.create_default_context(cafile=str(self.outer.base.ca))
        try:
            async with httpx.AsyncClient(
                verify=tls,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                await callback(client)
        finally:
            self.outer.gated_first.request_shutdown_by_host("operator")
            receipt=await asyncio.wait_for(service,timeout=30)
            self.assertTrue(receipt[
                "original_full_host_composite_boot_and_clean_stop"
            ])
            self.original.untouched()

    def test_native_upgraded_source_HMAC_then_real_rust_WIT_one_use_no_replay(self):
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            forwarded=self.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            )
            self.assertEqual(len(forwarded.forwarded),1)
            item=forwarded.forwarded[0]
            native_id=item["original_native_event_id"]
            queued_id=item["generic_queued_event_id"]
            proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="knowledge",
                original_native_event_id=native_id,
                generic_queued_event_id=queued_id,
            )
            self.assertEqual(proof.event_name,"knowledge.create")
            self.assertFalse(proof.external_effects_authorized)
            self.grant(proof.resource_handle)
            dispatch=self.dispatcher(proof.resource_handle)
            consent=self.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="knowledge",original_native_event_id=native_id,
                generic_queued_event_id=queued_id,
                explicit_owner_approval=True,
            )
            self.assertTrue(consent.approved_for_selected_resource)
            self.assertTrue(
                self.subscriptions.authorize_original_native_event_by_host(
                    identity=self.identity,contribution=self.contribution,
                    domain="knowledge",original_native_event_id=native_id,
                    generic_queued_event_id=queued_id,
                )
            )
            accepted=await dispatch_original_native_first_party_wit_once_by_host(
                supervisor=self.supervisor,
                materializer=self.materializer,
                handoff=self.handoff,dispatcher=dispatch,
                subscription_ledger=self.subscriptions,
                signed_access_headers=self.headers,
                contribution=self.contribution,
                domain="knowledge",original_native_event_id=native_id,
                generic_queued_event_id=queued_id,
                explicit_owner_approval=True,
            )
            self.assertEqual(accepted.status,"accepted")
            self.assertEqual(accepted.source_event_id,queued_id)
            self.assertEqual(proof.typed_payload.event_id,queued_id)
            self.assertEqual(proof.typed_payload.resource_handle,proof.resource_handle)
            self.assertEqual(proof.typed_payload.words()[0],1)
            self.assertEqual(accepted.typed_payload_sha256,proof.typed_payload.sha256())
            self.assertEqual(accepted.typed_result_u64,proof.typed_payload.expected_fixture_result())
            self.assertEqual(accepted.proposal_scalar,accepted.typed_result_u64 & 127)
            self.assertFalse(accepted.external_effects_authorized)
            self.assertFalse(accepted.auto_replay_allowed)
            self.assertEqual(self.handoff.audit_all()["accepted"],1)
            self.assertEqual(self.handoff.audit_all()["in_doubt"],0)
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,
                    materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,
                    domain="knowledge",original_native_event_id=native_id,
                    generic_queued_event_id=queued_id,
                    explicit_owner_approval=True,
                )
            self.assertEqual(self.source.audit_all()["event_count"],1)
            self.assertEqual(self.handoff.audit_all()["accepted"],1)
            self.assertEqual(self.core.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ],1)
        asyncio.run(self.live(run))

    def test_native_unreviewed_typed_schema_never_arms(self):
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            row=self.materializer.forward_page_by_host(identity=self.identity,domain="knowledge",
                explicit_owner_approval=True).forwarded[0]
            args=dict(domain="knowledge",original_native_event_id=row["original_native_event_id"],
                      generic_queued_event_id=row["generic_queued_event_id"])
            proof=self.materializer.prove_native_event_and_generic_link_by_host(identity=self.identity,**args)
            self.grant(proof.resource_handle)
            dispatch=self.dispatcher(proof.resource_handle)
            # Even explicit actor grant and a signed selected subscription
            # cannot authorize a different/unreviewed WIT schema.
            self.subscriptions.approve_selected_by_host(identity=self.identity,
                contribution=self.contribution,explicit_owner_approval=True,**args)
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(supervisor=self.supervisor,
                    materializer=self.materializer,handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,signed_access_headers=self.headers,
                    contribution=self.contribution,explicit_owner_approval=True,**args)
            self.assertEqual(self.handoff.audit_all()["distinct_target_count"],0)
            self.assertTrue(self.supervisor._runner.healthy_by_host())
        asyncio.run(self.live(run))

    def test_native_upgraded_source_permission_denial_never_arms_WIT(self):
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            forwarded=self.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            )
            row=forwarded.forwarded[0]
            proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="knowledge",
                original_native_event_id=row["original_native_event_id"],
                generic_queued_event_id=row["generic_queued_event_id"],
            )
            dispatch=self.dispatcher(proof.resource_handle)
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,
                    materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,
                    domain="knowledge",
                    original_native_event_id=row["original_native_event_id"],
                    generic_queued_event_id=row["generic_queued_event_id"],
                    explicit_owner_approval=True,
                )
            self.assertEqual(self.handoff.audit_all()[
                "distinct_target_count"
            ],0)
            self.grant(proof.resource_handle)
            consent=self.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="knowledge",
                original_native_event_id=row["original_native_event_id"],
                generic_queued_event_id=row["generic_queued_event_id"],
                explicit_owner_approval=True,
            )
            self.assertTrue(consent.subscription_id.startswith("sub_"))
            self.assertEqual(self.subscriptions.audit_by_host()[
                "approved_selected_subscriptions"
            ],1)
            # Original Android-style permission revocation must not make
            # cleanup of a formerly approved plugin event impossible.
            installation=ScopedInstallation.from_host(
                "tenant-a",self.artifact,3,
            )
            decision=self.scoped.authorize(
                installation,PermissionRequest(
                    "knowledge.memories","read",proof.resource_handle,
                ),
            )
            self.scoped.revoke_by_host(
                installation,decision.grant_id,
                authorized_actor=self.caller.principal_id,
                user_confirmed=True,approver=self.caller,
            )
            self.subscriptions.revoke_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="knowledge",
                original_native_event_id=row["original_native_event_id"],
                generic_queued_event_id=row["generic_queued_event_id"],
                subscription_id=consent.subscription_id,
                explicit_owner_approval=True,
            )
            self.assertEqual(self.subscriptions.audit_by_host()[
                "revoked_selected_subscriptions"
            ],1)
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,
                    materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,
                    domain="knowledge",
                    original_native_event_id=row["original_native_event_id"],
                    generic_queued_event_id=row["generic_queued_event_id"],
                    explicit_owner_approval=True,
                )
            with self.assertRaises(OriginalNativeEventSubscriptionDenied):
                self.subscriptions.approve_selected_by_host(
                    identity=self.identity,contribution=self.contribution,
                    domain="knowledge",
                    original_native_event_id=row["original_native_event_id"],
                    generic_queued_event_id=row["generic_queued_event_id"],
                    explicit_owner_approval=True,
                )
            self.authority.revoke_session_by_host(
                self.identity.host_session_id,
                authorized_actor=self.caller.principal_id,
                user_confirmed=True,
            )
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,
                    materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,
                    domain="knowledge",
                    original_native_event_id=row["original_native_event_id"],
                    generic_queued_event_id=row["generic_queued_event_id"],
                    explicit_owner_approval=True,
                )
            self.assertEqual(self.handoff.audit_all()[
                "distinct_target_count"
            ],0)
            self.assertEqual(self.source.audit_all()["event_count"],1)
        asyncio.run(self.live(run))


    def test_native_signed_owner_subscription_foreign_and_HMAC_tamper_refuse_WIT(self):
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            forwarded=self.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            )
            event=forwarded.forwarded[0]
            original=event["original_native_event_id"]
            generic=event["generic_queued_event_id"]
            proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="knowledge",
                original_native_event_id=original,
                generic_queued_event_id=generic,
            )
            self.grant(proof.resource_handle)
            dispatch=self.dispatcher(proof.resource_handle)
            grant=self.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="knowledge",original_native_event_id=original,
                generic_queued_event_id=generic,explicit_owner_approval=True,
            )
            self.assertTrue(grant.subscription_id.startswith("sub_"))
            foreign=self.core.access_bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":
                    self.original.sdk.fixture.sign(subject="person-2"),
            })
            with self.assertRaises(OriginalNativeEventSubscriptionDenied):
                self.subscriptions.authorize_original_native_event_by_host(
                    identity=foreign,contribution=self.contribution,
                    domain="knowledge",original_native_event_id=original,
                    generic_queued_event_id=generic,
                )
            self.assertEqual(self.subscriptions.audit_by_host()[
                "approved_selected_subscriptions"
            ],1)
            with self.source._connect() as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "UPDATE v10_owner_event_subscription_transitions "
                    "SET resource_mac=? WHERE seq=1",("0"*64,),
                )
            with self.assertRaises(OriginalNativeEventSubscriptionDenied):
                self.subscriptions.audit_by_host()
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,
                    materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,domain="knowledge",
                    original_native_event_id=original,
                    generic_queued_event_id=generic,
                    explicit_owner_approval=True,
                )
            self.assertEqual(
                self.handoff.audit_all()["distinct_target_count"],0,
            )
            self.assertEqual(self.source.audit_all()["event_count"],1)
            self.assertFalse(self.supervisor.failed_closed)
        asyncio.run(self.live(run))


    def test_native_signed_owner_revoke_race_atomic_with_generic_WAL_in_doubt_arm(self):
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            forwarded=self.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            )
            event=forwarded.forwarded[0]
            original=event["original_native_event_id"]
            generic=event["generic_queued_event_id"]
            proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="knowledge",
                original_native_event_id=original,
                generic_queued_event_id=generic,
            )
            self.grant(proof.resource_handle)
            dispatch=self.dispatcher(proof.resource_handle)
            consent=self.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="knowledge",original_native_event_id=original,
                generic_queued_event_id=generic,explicit_owner_approval=True,
            )
            self.assertTrue(consent.approved_for_selected_resource)
            self.assertEqual(self.handoff.audit_all()[
                "distinct_target_count"
            ],0)
            original_arm=self.handoff.arm_before_any_guest_ipc_by_host
            called=0
            def race_revoke_after_broker_but_before_generic_arm(**kwargs):
                nonlocal called
                called+=1
                self.subscriptions.revoke_selected_by_host(
                    identity=self.identity,contribution=self.contribution,
                    domain="knowledge",
                    original_native_event_id=original,
                    generic_queued_event_id=generic,
                    subscription_id=consent.subscription_id,
                    explicit_owner_approval=True,
                )
                return original_arm(**kwargs)
            with patch.object(
                self.handoff,"arm_before_any_guest_ipc_by_host",
                side_effect=race_revoke_after_broker_but_before_generic_arm,
            ):
                with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                    await dispatch_original_native_first_party_wit_once_by_host(
                        supervisor=self.supervisor,
                        materializer=self.materializer,
                        handoff=self.handoff,dispatcher=dispatch,
                        subscription_ledger=self.subscriptions,
                        signed_access_headers=self.headers,
                        contribution=self.contribution,
                        domain="knowledge",
                        original_native_event_id=original,
                        generic_queued_event_id=generic,
                        explicit_owner_approval=True,
                    )
            self.assertEqual(called,1)
            self.assertEqual(self.handoff.audit_all()["prepared"],1)
            self.assertEqual(self.handoff.audit_all()["in_doubt"],0)
            self.assertEqual(self.handoff.audit_all()["accepted"],0)
            self.assertEqual(self.subscriptions.audit_by_host()[
                "revoked_selected_subscriptions"
            ],1)
            self.assertEqual(self.source.audit_all()["event_count"],1)
            self.assertTrue(self.supervisor._runner.healthy_by_host())
            # No guest ran, nor can a stale preflight rearm it:
            # signed owner revocation is terminal and same-WAL verified.
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,
                    materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,
                    domain="knowledge",
                    original_native_event_id=original,
                    generic_queued_event_id=generic,
                    explicit_owner_approval=True,
                )
            self.assertEqual(self.handoff.audit_all()["in_doubt"],0)
        asyncio.run(self.live(run))


    def test_native_typed_real_WIT_revoke_before_terminal_commit_keeps_in_doubt(self):
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            row=self.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            ).forwarded[0]
            args=dict(domain="knowledge",
                original_native_event_id=row["original_native_event_id"],
                generic_queued_event_id=row["generic_queued_event_id"])
            proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,**args)
            self.grant(proof.resource_handle)
            dispatch=self.dispatcher(proof.resource_handle)
            consent=self.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                explicit_owner_approval=True,**args)
            original_ack=self.handoff.acknowledge_only_after_verified_result_by_host
            original_ipc=dispatch._runner.evaluate_native_event_v1
            called=[]
            def real_ipc(*pos,**kw):
                result=original_ipc(*pos,**kw)
                called.append(result)
                return result
            def revoke_immediately_before_terminal(**kwargs):
                # The actual Rust call and every outer broker check succeeded.
                self.assertEqual(called,[proof.typed_payload.expected_fixture_result()])
                self.assertEqual(self.handoff.audit_all()["in_doubt"],1)
                self.subscriptions.revoke_selected_by_host(
                    identity=self.identity,contribution=self.contribution,
                    subscription_id=consent.subscription_id,
                    explicit_owner_approval=True,**args)
                return original_ack(**kwargs)
            async def deliver():
                return await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,
                    explicit_owner_approval=True,**args)
            with patch.object(dispatch._runner,"evaluate_native_event_v1",
                              side_effect=real_ipc), patch.object(
                    self.handoff,"acknowledge_only_after_verified_result_by_host",
                    side_effect=revoke_immediately_before_terminal) as ack:
                with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                    await deliver()
                self.assertEqual(ack.call_count,1)
                self.assertEqual(self.handoff.audit_all()["accepted"],0)
                self.assertEqual(self.handoff.audit_all()["in_doubt"],1)
                self.assertEqual(self.subscriptions.audit_by_host()[
                    "revoked_selected_subscriptions"],1)
                with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                    await deliver()
                self.assertEqual(called,[proof.typed_payload.expected_fixture_result()])
            self.assertEqual(self.handoff.audit_all()["in_doubt"],1)
            self.assertEqual(self.source.audit_all()["event_count"],1)
            self.assertTrue(self.supervisor._runner.healthy_by_host())
        asyncio.run(self.live(run))

    def test_scheduler_original_private_reminder_real_rust_WIT_one_use(self):
        """Actual original SchedulerEngine._record SQLite job+history+HMAC.

        The exact same signed Core authority, actor, selected resource
        grant, owner subscription, generic outbox and parent-pinned Rust
        Wasmtime WIT that worked for Knowledge must work for Scheduler,
        without starting an automatic job worker, transport or provider.
        """
        self.assertEqual(self.native_domain,"scheduler")
        self.assertEqual(self.native_event_name,"scheduler.reminder.created")
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            self.assertEqual(
                self.core.projects.event_journal.audit_all()[
                    "actual_signed_manual_only_job_events"
                ],1,
            )
            forwarded=self.materializer.forward_page_by_host(
                identity=self.identity,domain="scheduler",
                explicit_owner_approval=True,
            )
            self.assertEqual(len(forwarded.forwarded),1)
            event=forwarded.forwarded[0]
            original=event["original_native_event_id"]
            generic=event["generic_queued_event_id"]
            source=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="scheduler",
                original_native_event_id=original,
                generic_queued_event_id=generic,
            )
            self.assertEqual(source.event_name,"scheduler.reminder.created")
            self.assertEqual(source.deterministic_source_scalar,int(original[4:6],16)&7)
            self.assertFalse(source.external_effects_authorized)
            self.grant(source.resource_handle)
            dispatch=self.dispatcher(source.resource_handle)
            subscribed=self.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="scheduler",original_native_event_id=original,
                generic_queued_event_id=generic,
                explicit_owner_approval=True,
            )
            self.assertTrue(subscribed.approved_for_selected_resource)
            self.assertFalse(subscribed.plugin_execution_or_replay_authorized)
            accepted=await dispatch_original_native_first_party_wit_once_by_host(
                supervisor=self.supervisor,materializer=self.materializer,
                handoff=self.handoff,dispatcher=dispatch,
                subscription_ledger=self.subscriptions,
                signed_access_headers=self.headers,
                contribution=self.contribution,domain="scheduler",
                original_native_event_id=original,
                generic_queued_event_id=generic,
                explicit_owner_approval=True,
            )
            self.assertEqual(accepted.status,"accepted")
            self.assertEqual(accepted.source_event_id,generic)
            self.assertEqual(source.typed_payload.words()[0],4)
            self.assertEqual(accepted.typed_payload_sha256,source.typed_payload.sha256())
            self.assertEqual(accepted.typed_result_u64,source.typed_payload.expected_fixture_result())
            self.assertFalse(accepted.external_effects_authorized)
            self.assertFalse(accepted.auto_replay_allowed)
            self.assertFalse(accepted.production_ready)
            self.assertEqual(self.handoff.audit_all()["accepted"],1)
            self.assertEqual(self.handoff.audit_all()["in_doubt"],0)
            with self.assertRaises(OriginalNativeFirstPartyWitDenied):
                await dispatch_original_native_first_party_wit_once_by_host(
                    supervisor=self.supervisor,materializer=self.materializer,
                    handoff=self.handoff,dispatcher=dispatch,
                    subscription_ledger=self.subscriptions,
                    signed_access_headers=self.headers,
                    contribution=self.contribution,domain="scheduler",
                    original_native_event_id=original,
                    generic_queued_event_id=generic,
                    explicit_owner_approval=True,
                )
            self.assertEqual(self.handoff.audit_all()["accepted"],1)
            self.assertEqual(self.source.audit_all()["event_count"],1)
            self.assertEqual(
                self.core.projects.event_journal.audit_all()[
                    "actual_signed_manual_only_job_events"
                ],1,
            )
        asyncio.run(self.live(run))


    def test_native_core_actual_private_persistent_WAL_reopen_keeps_in_doubt_no_replay(self):
        """Actual original signed Core private host root, not /tmp test outbox.

        Two separate host-opened HMAC object generations reattach the SAME
        actual Core private extension SQLite WAL while the nine-service
        original JWT + source-mounted first-party Core stays live. This
        does NOT impersonate a Linux SIGKILL or authorize a crash restart;
        external signed generation-witness integration remains blocked.
        """
        self.assertEqual(self.native_domain,"knowledge")
        async def run(client):
            await self.create_real_signed_first_party_source(client)
            # Build the real reviewed runner/authority/selected-resource
            # dispatcher, but do NOT invoke the guest in this test.
            # The source ID is first-party, NEVER caller-supplied.
            first=self.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            ).forwarded[0]
            original=first["original_native_event_id"]
            source_id=first["generic_queued_event_id"]
            first_proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="knowledge",
                original_native_event_id=original,
                generic_queued_event_id=source_id,
            )
            self.grant(first_proof.resource_handle)
            dispatch=self.dispatcher(first_proof.resource_handle)
            keys=(b"R"*32,b"S"*32,b"T"*32,b"U"*32)
            open_args=dict(
                host=self.core,dispatcher=dispatch,surfaces=self.registry,
                trusted_host_keys=keys,explicit_development_opt_in=True,
            )
            state=self.supervisor.attach_original_native_events_by_host(
                dispatcher=dispatch,surfaces=self.registry,
                trusted_host_keys=keys,
                initialize_new_private_state=True,
                explicit_development_opt_in=True,
            )
            self.assertIs(self.supervisor._native_event_state,state)
            self.assertFalse(state.root.is_relative_to(
                self.core.source._mount._stage,
            ))
            self.assertFalse(state.root.is_relative_to(
                self.core.source._mount._backup,
            ))
            self.assertTrue(state.root.is_relative_to(
                Path(self.core.files.settings.db_path).parent,
            ))
            forwarded=state.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            )
            self.assertEqual(len(forwarded.forwarded),1)
            real=forwarded.forwarded[0]
            generic=real["generic_queued_event_id"]
            proof=state.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="knowledge",
                original_native_event_id=real["original_native_event_id"],
                generic_queued_event_id=generic,
            )
            self.assertEqual(proof.resource_handle,first_proof.resource_handle)
            consent=state.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="knowledge",
                original_native_event_id=original,
                generic_queued_event_id=generic,
                explicit_owner_approval=True,
            )
            self.assertTrue(consent.approved_for_selected_resource)
            prepared=state.handoff.prepare_once_by_host(
                caller=self.caller,contribution=self.contribution,
                generation=3,event_id=generic,
                explicit_owner_approval=True,
            )
            self.assertEqual(prepared.status,"prepared")
            burned=state.handoff.arm_before_any_guest_ipc_by_host(
                caller=self.caller,contribution=self.contribution,
                generation=3,event_id=generic,
                claim_hash=prepared.claim_hash,
                explicit_core_dispatch=True,
            )
            self.assertEqual(burned.status,"in_doubt")
            before=self.supervisor.audit_attached_original_native_events_by_host()
            self.assertEqual(before,state.audit_by_host())
            self.assertEqual(before["generic_sqlite_FULL_WAL_event_count"],1)
            self.assertEqual(before["attempt_in_doubt_no_auto_replay_count"],1)
            self.assertFalse(before["guest_started_by_recovery"])
            self.assertFalse(before["auto_rearm_or_dispatch_allowed"])
            self.assertFalse(before["original_external_rollback_witness_integrated"])
            self.assertEqual(state.root.joinpath(
                "v10-core-extensions.sqlite"
            ).stat().st_nlink,1)
            reopened=attach_original_native_event_persistent_core_by_host(
                **open_args,initialize_new_private_state=False,
            )
            after=reopened.audit_by_host()
            self.assertEqual(after,before)
            self.assertTrue(
                reopened.subscriptions.authorize_original_native_event_by_host(
                    identity=self.identity,contribution=self.contribution,
                    domain="knowledge",original_native_event_id=original,
                    generic_queued_event_id=generic,
                )
            )
            with self.assertRaises(CoreV10EventHandoffDenied):
                reopened.handoff.prepare_once_by_host(
                    caller=self.caller,contribution=self.contribution,
                    generation=3,event_id=generic,
                    explicit_owner_approval=True,
                )
            with self.assertRaises(CoreV10EventHandoffDenied):
                reopened.handoff.arm_before_any_guest_ipc_by_host(
                    caller=self.caller,contribution=self.contribution,
                    generation=3,event_id=generic,
                    claim_hash=prepared.claim_hash,
                    explicit_core_dispatch=True,
                )
            # No implicit create-on-missing or same-name directory reset.
            with self.assertRaises(OriginalNativeEventPersistentCoreDenied):
                attach_original_native_event_persistent_core_by_host(
                    **open_args,initialize_new_private_state=True,
                )
            with self.assertRaises(OriginalNativeEventPersistentCoreDenied):
                attach_original_native_event_persistent_core_by_host(
                    **{**open_args,"trusted_host_keys":
                       (b"V"*32,keys[1],keys[2],keys[3])},
                    initialize_new_private_state=False,
                )
            self.assertEqual(reopened.audit_by_host(),before)
            self.assertEqual(
                self.supervisor.audit_attached_original_native_events_by_host(),
                before,
            )
            self.assertTrue(self.supervisor._runner.healthy_by_host())
            self.original.untouched()
        asyncio.run(self.live(run))


    def test_native_signed_original_host_HEAD_pins_extension_WAL_across_two_real_Core_Rust_generations(self):
        """Actual original v9 DATA+CODE, two distinct full TLS+Rust boot generations.

        The trusted operator's original independently HMAC-signed generation
        HEAD carries an exact pre-shutdown snapshot SHA of all FOUR native
        event HMAC WALs, computed AFTER real SDK/HTTPS drain. A later
        explicitly signed original Core generation refuses both absent and
        mismatched externally expected extension SHA before opening the
        copied source. Its attached extension WAL remains in_doubt and
        cannot run or retry any old event.
        """
        self.assertEqual(self.native_domain,"knowledge")
        captured={}
        keys=(b"J"*32,b"K"*32,b"L"*32,b"M"*32)
        async def first(client):
            await self.create_real_signed_first_party_source(client)
            row=self.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            ).forwarded[0]
            original=row["original_native_event_id"]
            proof=self.materializer.prove_native_event_and_generic_link_by_host(
                identity=self.identity,domain="knowledge",
                original_native_event_id=original,
                generic_queued_event_id=row["generic_queued_event_id"],
            )
            self.grant(proof.resource_handle)
            dispatch=self.dispatcher(proof.resource_handle)
            state=self.supervisor.attach_original_native_events_by_host(
                dispatcher=dispatch,surfaces=self.registry,
                trusted_host_keys=keys,initialize_new_private_state=True,
                explicit_development_opt_in=True,
            )
            forwarded=state.materializer.forward_page_by_host(
                identity=self.identity,domain="knowledge",
                explicit_owner_approval=True,
            ).forwarded
            self.assertEqual(len(forwarded),1)
            generic=forwarded[0]["generic_queued_event_id"]
            # Preserve a REAL, internally authenticated older whole
            # extension WAL via the SQLite Online Backup API (not a fake
            # corrupt row). It still has the valid source-link HMAC, but
            # predates owner approval and the irreversible in_doubt claim.
            # Restoring it after the signed host HEAD must NOT be admitted.
            captured["original_private_db"]=state.outbox.path
            captured["old_valid_private_db"]=(
                self.root/"pre-consent-valid-extension.sqlite"
            )
            source_db=sqlite3.connect(str(state.outbox.path))
            old_snapshot=sqlite3.connect(
                str(captured["old_valid_private_db"])
            )
            try:
                source_db.backup(old_snapshot)
            finally:
                old_snapshot.close()
                source_db.close()
            captured["old_valid_snapshot_sha256"]=(
                state.snapshot_sha256_by_host()
            )
            approval=state.subscriptions.approve_selected_by_host(
                identity=self.identity,contribution=self.contribution,
                domain="knowledge",original_native_event_id=original,
                generic_queued_event_id=generic,
                explicit_owner_approval=True,
            )
            self.assertTrue(approval.approved_for_selected_resource)
            prepared=state.handoff.prepare_once_by_host(
                caller=self.caller,contribution=self.contribution,
                generation=3,event_id=generic,
                explicit_owner_approval=True,
            )
            arm=state.handoff.arm_before_any_guest_ipc_by_host(
                caller=self.caller,contribution=self.contribution,
                generation=3,event_id=generic,claim_hash=prepared.claim_hash,
                explicit_core_dispatch=True,
            )
            self.assertEqual(arm.status,"in_doubt")
            self.assertEqual(state.handoff.audit_all()["in_doubt"],1)
            captured.update({
                "event":generic,"original":original,
                "claim":prepared.claim_hash,
                "resource":proof.resource_handle,
                "snapshot":state.snapshot_sha256_by_host(),
            })
            self.assertTrue(self.supervisor._runner.healthy_by_host())
        asyncio.run(self.live(first))
        # A second consistent SQLite online backup captures the *latest*
        # fully signed four-domain state after the original Core cleanly
        # stopped. The tests will switch between this and the old signed
        # SQLite state without touching a single original v9 source byte.
        captured["current_valid_private_db"]=(
            self.root/"current-valid-extension.sqlite"
        )
        source_db=sqlite3.connect(
            str(captured["original_private_db"])
        )
        current_snapshot=sqlite3.connect(
            str(captured["current_valid_private_db"])
        )
        try:
            source_db.backup(current_snapshot)
        finally:
            current_snapshot.close()
            source_db.close()
        original_supervisor=self.outer.gated_first.host.supervisor
        witness=original_supervisor.clean_host_witness_receipt
        self.assertIsNotNone(witness)
        self.assertEqual(
            witness["original_native_extension_snapshot_sha256"],
            captured["snapshot"],
        )
        self.assertTrue(witness["external_monotonic_anchor_still_required"])
        head_one=witness["host_witness_sha256"]
        self.assertEqual(
            len(head_one),64,
        )
        with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
            self.outer.base.load(1,head_one)
        with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
            self.outer.base.load(
                1,head_one,
                expected_native_extension_snapshot_sha256="0"*64,
            )
        proof=self.outer.base.load(
            1,head_one,
            expected_native_extension_snapshot_sha256=captured["snapshot"],
        )
        self.assertEqual(
            proof.host_head_guard.expected_native_extension_snapshot_sha256,
            captured["snapshot"],
        )
        second=self.outer.base.build(
            previous_head=head_one,recovered_clean_generation_by_host=proof,
        )
        self.addCleanup(second.core.close)
        self.assertTrue(proof.spent)
        self.assertIs(self.outer.gated_second.host,second)
        self.assertTrue(
            second.core.knowledge.event_journal.audit_all()[
                "original_first_party_atomic_signed_event_count"
            ]==1
        )
        async def second_live():
            service=asyncio.create_task(self.outer.gated_second.serve())
            port=await asyncio.wait_for(
                self.outer.gated_second.wait_until_ready(),timeout=30,
            )
            # The actual second-generation HTTPS/Rust host is live, but
            # the last signed HEAD's native WAL has NOT yet been attached.
            # A valid JWT/MCP request must get only 503, not mutate
            # Knowledge or kill the listener needed for host recovery.
            tls=ssl.create_default_context(cafile=str(self.outer.base.ca))
            async with httpx.AsyncClient(
                verify=tls,trust_env=False,
                base_url=f"https://127.0.0.1:{port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                for rpc_id in (9210,9211):
                    denied=await self.outer.base.rpc(
                        client,"v10_core_knowledge",{
                            "action":"create","kind":"memory",
                            "title":"MUST-NOT-COMMIT-BEFORE-EXTENSION-HEAD",
                            "content":"MUST-NOT-REACH-ORIGINAL-KNOWLEDGE",
                        },self.headers,rpc_id,
                    )
                    self.assertEqual(denied.status_code,503)
                self.assertFalse(second.supervisor._tls._revoked)
                # The host must also reject an INCOMPLETE recovery
                # before writing a misleading second clean-generation
                # receipt (not merely fail its later signed HEAD).
                with self.assertRaises(OriginalV10MutableCoreTLSDenied):
                    second.supervisor._tls._sealed_extension_snapshot_by_host()
                self.assertEqual(
                    second.core.knowledge.event_journal.audit_all()[
                        "original_first_party_atomic_signed_event_count"
                    ],1,
                )
            # A different host must not bypass the recovery fence by
            # instantiating the original HTTPS host without the trusted
            # supervisor's request gate.
            with self.assertRaises(OriginalV10MutableCoreTLSDenied):
                OriginalV10MutableCoreLoopbackTLS(
                    core=second.core,
                    tls_cert_file=second.supervisor._tls._cert,
                    tls_key_file=second.supervisor._tls._key,
                    generation_seal_host_parameters=(
                        second.supervisor._tls._generation_seal
                    ),
                    host_head_witness_parameters=(
                        second.supervisor._tls._host_head_witness
                    ),
                    explicit_development_opt_in=True,
                )
            runner=second.supervisor._runner
            # This is a DISTINCT original signed Core generation. The
            # trust boundary must use its NEW authority/session handles,
            # never the prior Core's broker object or stale JWT session.
            second_authority=second.core.access_bridge._authority
            second_scoped=ScopedPermissionBroker(second_authority._broker)
            second_identity=second.core.access_bridge.authenticate_headers(
                self.headers,
            )
            second_registry=self.make_registry(second_authority)
            self.assertIsNot(second_registry,self.registry)
            second_contribution=second_registry.discover(
                second_identity.caller,"knowledge.create",
            )[0]
            self.assertEqual(second_contribution,self.contribution)
            dispatch=CoreWitExtensionDispatcher(
                runner=RunnerProbeClient(
                    runner._socket,expected_runner_uid=os.geteuid(),
                    expected_runner_pid=runner.pinned_child_pid,
                ),
                surfaces=second_registry,authority=second_authority,
                scoped=second_scoped,runner_generation=3,
                host_session_for=lambda caller:second_identity.host_session_id,
                actor_may_consume=lambda caller,entry,point,resource:
                    caller==self.caller and entry.identity==self.artifact
                    and point.name=="knowledge.create"
                    and resource==captured["resource"],
            )
            try:
                def restore_authenticated_sqlite_snapshot(path):
                    """Restore FULL SQLite contents, not a forged HMAC row."""
                    original=sqlite3.connect(str(path))
                    restored=sqlite3.connect(
                        str(captured["original_private_db"])
                    )
                    try:
                        original.backup(restored)
                    finally:
                        restored.close()
                        original.close()

                self.assertNotEqual(
                    captured["old_valid_snapshot_sha256"],
                    captured["snapshot"],
                )
                restore_authenticated_sqlite_snapshot(
                    captured["old_valid_private_db"]
                )
                # The older DB is *internally HMAC VALID*, not corrupt:
                # independently verify every complete chain while the
                # second signed host's externally pinned HEAD denies it.
                with self.assertRaises(OriginalV10MutableCoreRunnerDenied):
                    second.supervisor.attach_original_native_events_by_host(
                        dispatcher=dispatch,surfaces=second_registry,
                        trusted_host_keys=keys,
                        initialize_new_private_state=False,
                        explicit_development_opt_in=True,
                    )
                self.assertIsNone(
                    second.supervisor._native_event_state
                )
                self.assertFalse(second.supervisor._tls._revoked)
                async with httpx.AsyncClient(
                    verify=tls,trust_env=False,
                    base_url=f"https://127.0.0.1:{port}",
                    timeout=httpx.Timeout(30.0),http2=False,
                ) as client:
                    rejected=await self.outer.base.rpc(
                        client,"v10_core_events",
                        {"domain":"knowledge"},self.headers,9213,
                    )
                    self.assertEqual(rejected.status_code,503)
                # Reattach ONLY the exact post-consent/in_doubt signed WAL,
                # never reissue consent or recreate the missing attempt.
                restore_authenticated_sqlite_snapshot(
                    captured["current_valid_private_db"]
                )
                state=second.supervisor.attach_original_native_events_by_host(
                    dispatcher=dispatch,surfaces=second_registry,
                    trusted_host_keys=keys,
                    initialize_new_private_state=False,
                    explicit_development_opt_in=True,
                )
                self.assertEqual(
                    state.snapshot_sha256_by_host(),captured["snapshot"],
                )
                self.assertEqual(
                    second.supervisor._tls._sealed_extension_snapshot_by_host(),
                    captured["snapshot"],
                )
                # Only a *verified* native HEAD/WAL reattach opens
                # authenticated MCP. It may now read the original event.
                async with httpx.AsyncClient(
                    verify=tls,trust_env=False,
                    base_url=f"https://127.0.0.1:{port}",
                    timeout=httpx.Timeout(30.0),http2=False,
                ) as client:
                    allowed=await self.outer.base.rpc(
                        client,"v10_core_events",
                        {"domain":"knowledge"},self.headers,9212,
                    )
                    self.assertEqual(
                        allowed.status_code,200,allowed.text[:150],
                    )
                    self.assertIn("knowledge.create",allowed.text)
                    page=await client.get("/workspace/v10?section=analytics&tab=overview",headers=self.headers)
                    self.assertEqual(page.status_code,200,page.text[:250])
                    self.assertIn("knowledge.create",page.text)
                    self.assertNotIn("MUST-NOT-BE-SENT-TO-RUST",page.text)
                self.assertEqual(
                    second.supervisor.audit_attached_original_native_events_by_host()[
                        "attempt_in_doubt_no_auto_replay_count"
                    ],1,
                )
                with self.assertRaises(CoreV10EventHandoffDenied):
                    state.handoff.prepare_once_by_host(
                        caller=self.caller,contribution=second_contribution,
                        generation=3,event_id=captured["event"],
                        explicit_owner_approval=True,
                    )
                with self.assertRaises(CoreV10EventHandoffDenied):
                    state.handoff.arm_before_any_guest_ipc_by_host(
                        caller=self.caller,contribution=second_contribution,
                        generation=3,event_id=captured["event"],
                        claim_hash=captured["claim"],
                        explicit_core_dispatch=True,
                    )
                self.assertEqual(
                    state.handoff.audit_all()["in_doubt"],1,
                )
                self.assertTrue(
                    second.supervisor._runner.healthy_by_host(),
                )
            finally:
                self.outer.gated_second.request_shutdown_by_host("operator")
                receipt=await asyncio.wait_for(service,timeout=30)
                self.assertEqual(
                    receipt["clean_signed_original_generation"],2,
                )
                self.assertTrue(
                    receipt["original_full_host_composite_boot_and_clean_stop"]
                )
        asyncio.run(second_live())
        witness_two=second.supervisor.clean_host_witness_receipt
        self.assertIsNotNone(witness_two)
        self.assertEqual(
            witness_two["original_native_extension_snapshot_sha256"],
            captured["snapshot"],
        )
        self.assertEqual(
            witness_two["prior_generation_head_sha256"],head_one,
        )
        head_two=witness_two["host_witness_sha256"]
        newer=self.outer.base.load(
            2,head_two,
            expected_native_extension_snapshot_sha256=captured["snapshot"],
        )
        self.assertEqual(newer.payload["generation"],2)
        self.assertFalse(newer.spent)
        self.original.untouched()


if __name__=="__main__":
    unittest.main()
