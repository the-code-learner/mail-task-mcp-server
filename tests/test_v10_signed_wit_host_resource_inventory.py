"""Signed host-selected resource inventory integration and owner approval tests.

A currently approved Ed25519 publisher WIT manifest is NOT sufficient to
grant access. Host admin separately selects exact current install/generation
resources, seals the selection in the original Core broker DB, and owner
consent later checks the same row under BEGIN IMMEDIATE. Reselection
revokes all old scoped grants atomically, before another owner can approve.
"""
from __future__ import annotations

import sqlite3
import unittest

from postmaster.plugin_authority_ledger_v10 import AuthorityDenied
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_permissions_v10 import (
    PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_signed_wit_admin_console_v10 import (
    HostSelectedWitResourcePlan,
)
from postmaster.plugin_signed_wit_host_resource_inventory_v10 import (
    CoreSignedWitHostResourceInventory,CoreHostWitInventoryDenied,
    CoreHostWitSelectedReceipt,
)
from postmaster.plugin_signed_wit_owner_grant_flow_v10 import (
    CoreSignedWitOwnerGrantFlow,CoreOwnerGrantDenied,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_signed_wit_owner_grant_flow import (
    SignedResourceOwnerGrantTests,A,OWNER,RESOURCES,
)


class DurableHostSelectedWitInventoryTests(unittest.TestCase):
    def setUp(self):
        fixture=SignedResourceOwnerGrantTests(
            "test_resource_owner_not_signed_contract_admin_must_approve_individually",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.base=fixture.base
        self.broker=fixture.broker
        self.auth=fixture.auth
        self.scoped=fixture.scoped
        self.selection=RESOURCES
        self.generation=1
        self.available_resources=frozenset({
            "contact_1","contact_2","linkedin_api",
        })
        self.resource_lookup_available=True
        self.inventory=self.new_inventory()
        fixture.flow=self.new_owner_flow()
        self.admin_session=fixture.browser.fixture.session

    def new_inventory(self,*,seal_key=b"I"*32):
        def selection(caller,verified):
            if caller!=A or verified is not self.base.verified:
                raise RuntimeError("unapproved host admin resource selector")
            return HostSelectedWitResourcePlan(
                generation=self.generation,
                selected_resources=self.selection,
            )
        def exists(tenant,capability,resource):
            if not self.resource_lookup_available:
                raise RuntimeError("authoritative Core resource catalog unavailable")
            return (
                tenant=="tenant-a"
                and capability in {
                    "contacts.list_full","contacts.priority_view",
                    "contacts.list_masked","provider.read_scalar",
                }
                and resource in self.available_resources
                and (
                    resource=="linkedin_api"
                    if capability=="provider.read_scalar"
                    else resource!="linkedin_api"
                )
            )
        return CoreSignedWitHostResourceInventory(
            authority=self.auth,scoped=self.scoped,
            admin_flow=self.fixture.browser.fixture.flow,
            reviewer=self.fixture.flow._reviewer,
            trusted_verified_inventory=lambda:(self.base.verified,),
            trusted_resource_selection=selection,
            resource_may_be_selected=exists,
            host_seal_key=seal_key,
        )

    def new_owner_flow(self):
        return CoreSignedWitOwnerGrantFlow(
            authority=self.auth,scoped=self.scoped,
            reviewer=self.fixture.flow._reviewer,
            review_key=b"O"*32,ttl_seconds=60,
            grant_ttl_seconds=900,selected_inventory=self.inventory,
            monotonic_clock=lambda:self.fixture.clock[0],
        )

    def preview(self):
        return self.inventory.host_preview_by_host(
            caller=A,session_id=self.admin_session,
            verified=self.base.verified,
        )

    def commit(self,*,plan=None,digest=None,confirmed=True,caller=A,
               session=None):
        if digest is None:
            digest=(plan or self.preview()).review_digest
        return self.inventory.commit_by_host(
            caller=caller,session_id=self.admin_session
                if session is None else session,
            verified=self.base.verified,
            displayed_review_digest=digest,
            user_confirmed=confirmed,
        )

    def test_signed_plugin_and_active_install_still_have_no_owner_permissions_without_resource_selection(self):
        self.fixture.give_owner()
        self.assertEqual(self.base.policy.reviewed_count_by_host(),1)
        self.assertTrue(self.auth.is_active_installation(
            self.base.verified.artifact,tenant_id="tenant-a",
            generation=1,
        ))
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.fixture.stage(0)
        self.assertEqual(self.inventory.plans_for_tenant_by_host("tenant-a"),())
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a")["selection_events"],
            0,
        )
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(self.fixture.identity,self.fixture.request(0))

    def test_explicit_admin_selection_then_five_independent_owner_permissions(self):
        plan=self.preview()
        self.assertEqual(plan.review_digest,self.fixture.plan.review_digest)
        self.assertEqual(len(plan.requirements),5)
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.commit(plan=plan,confirmed=False)
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.commit(plan=plan,digest="0"*64)
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a")["selection_events"],
            0,
        )
        receipt=self.commit(plan=plan)
        self.assertIsInstance(receipt,CoreHostWitSelectedReceipt)
        self.assertEqual(
            (receipt.revision,receipt.generation,
             receipt.selected_requirement_count),
            (1,1,5),
        )
        self.assertEqual(self.commit(plan=plan).revision,1)
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a"),
            {
                "tenant_id":"tenant-a","selected_installations":1,
                "selection_events":1,
            },
        )
        reloaded=self.inventory.plans_for_tenant_by_host("tenant-a")
        self.assertEqual(len(reloaded),1)
        self.assertEqual(reloaded[0].review_digest,plan.review_digest)
        self.inventory.assert_current_by_host(reloaded[0])
        self.fixture.plan=reloaded[0]
        self.fixture.give_owner()
        grants=[]
        for index in range(5):
            staged=self.fixture.stage(index)
            self.assertEqual(
                self.fixture.preview(staged)["capability"],
                self.fixture.plan.requirements[index].capability,
            )
            grant=self.fixture.approve(staged)
            self.assertEqual(
                self.scoped.authorize(
                    self.fixture.identity,self.fixture.request(index),
                ).grant_id,grant,
            )
            grants.append(grant)
        self.assertEqual(len(set(grants)),5)
        with self.broker._connect() as db:
            seals=db.execute(
                "SELECT row_mac,selected_json,admin_principal "
                "FROM v10_signed_wit_selected_plan"
            ).fetchall()
            self.assertEqual(len(seals),1)
            self.assertRegex(seals[0]["row_mac"],r"^[a-f0-9]{64}$")
            self.assertEqual(seals[0]["admin_principal"],"alice")
            self.assertNotIn("api.linkedin.com",str(seals))
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM v10_scoped_owner_consent"
                ).fetchone()[0],5,
            )
        self.assertEqual(self.base.policy.audit_status_by_host()["events"],1)

    def test_reselect_scope_retires_old_grants_and_stale_owner_approval_in_same_transaction(self):
        first=self.preview()
        self.commit(plan=first)
        self.fixture.give_owner()
        old_id=self.fixture.approve(self.fixture.stage(0))
        staged=self.fixture.stage(1)
        pending_digest=self.fixture.preview(staged)["review_digest"]
        self.selection=(
            "contact_2","contact_2","linkedin_api","contact_2",
        )
        second=self.preview()
        self.assertNotEqual(second.review_digest,first.review_digest)
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.commit(plan=second,digest=first.review_digest)
        receipt=self.commit(plan=second)
        self.assertEqual(receipt.revision,2)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                self.fixture.identity,self.fixture.request(0),
            )
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.fixture.flow.approve_by_host(
                owner=OWNER,session_id=self.fixture.owner_session,
                request_id=staged,displayed_review_digest=pending_digest,
                user_confirmed=True,
            )
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.fixture.flow.stage_by_host(
                owner=OWNER,session_id=self.fixture.owner_session,
                plan=first,requirement_index=0,
            )
        with self.broker._connect() as db:
            self.assertIsNotNone(db.execute(
                "SELECT revoked_at FROM v10_scoped_plugin_grants WHERE id=?",
                (old_id,),
            ).fetchone()["revoked_at"])
            history=db.execute(
                "SELECT event FROM v10_scoped_permission_audit WHERE grant_id=?",
                (old_id,),
            ).fetchall()
            self.assertIn("revoked",[r["event"] for r in history])
        current=self.inventory.plans_for_tenant_by_host("tenant-a")
        self.assertEqual(len(current),1)
        self.assertEqual(current[0].review_digest,second.review_digest)
        self.fixture.plan=current[0]
        self.fixture.give_owner(resources=("contact_2",))
        new_grant=self.fixture.approve(self.fixture.stage(0))
        self.assertNotEqual(new_grant,old_id)
        self.assertEqual(
            self.scoped.authorize(
                self.fixture.identity,
                PermissionRequest("contacts","list_full","contact_2"),
            ).grant_id,new_grant,
        )
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a")["selection_events"],
            2,
        )

    def test_generation_change_invalidates_selection_and_old_owner_consents(self):
        plan=self.preview()
        self.commit(plan=plan)
        self.fixture.give_owner()
        original=self.fixture.approve(self.fixture.stage(0))
        self.auth.activate_installation_by_host(
            self.base.verified.artifact,tenant_id="tenant-a",
            generation=2,authorized_actor="alice",
            user_confirmed=True,
        )
        self.assertEqual(self.inventory.plans_for_tenant_by_host("tenant-a"),())
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.fixture.stage(0)
        with self.assertRaises(PluginPermissionDenied):
            self.scoped.authorize(
                self.fixture.identity,self.fixture.request(0),
            )
        self.generation=2
        second=self.preview()
        self.assertEqual(second.generation,2)
        receipt=self.commit(plan=second)
        self.assertEqual(receipt.revision,2)
        self.assertEqual(
            self.inventory.plans_for_tenant_by_host("tenant-a")[0].generation,
            2,
        )
        # No direct copying old generation grants, even if signed SHA and
        # exact selected resources have not changed.
        with self.broker._connect() as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_scoped_plugin_grants "
                "WHERE generation=2 AND revoked_at IS NULL"
            ).fetchone()[0],0)
            self.assertIsNotNone(db.execute(
                "SELECT revoked_at FROM v10_scoped_plugin_grants WHERE id=?",
                (original,),
            ).fetchone()["revoked_at"])

    def test_tampered_HMAC_row_and_row_history_are_both_rejected(self):
        plan=self.preview()
        self.commit(plan=plan)
        with self.broker._connect() as db:
            db.execute(
                "UPDATE v10_signed_wit_selected_plan "
                "SET selected_json=?",
                ('["contact_2","contact_2","linkedin_api","contact_2"]',),
            )
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.inventory.plans_for_tenant_by_host("tenant-a")
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.fixture.stage(0)

    def test_audit_history_HMAC_tamper_and_missing_tail_denied(self):
        self.commit()
        with self.broker._connect() as db:
            db.execute(
                "UPDATE v10_signed_wit_selected_plan_audit "
                "SET event=?",
                ("unapproved",),
            )
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.inventory.audit_status_by_host("tenant-a")

    def test_another_core_instance_with_same_seal_accepts_current_row_but_wrong_key_does_not(self):
        self.commit()
        other=self.new_inventory()
        self.assertEqual(
            len(other.plans_for_tenant_by_host("tenant-a")),1,
        )
        forged=self.new_inventory(seal_key=b"F"*32)
        with self.assertRaises(CoreHostWitInventoryDenied):
            forged.plans_for_tenant_by_host("tenant-a")
        self.assertEqual(forged.audit_status_by_host("tenant-b")["selection_events"],0)

    def test_admin_session_logout_blocks_new_or_replaced_scope(self):
        plan=self.preview()
        self.auth.revoke_session_by_host(
            self.admin_session,authorized_actor="alice",
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.commit(plan=plan,digest=plan.review_digest)
        self.assertEqual(self.inventory.plans_for_tenant_by_host("tenant-a"),())

    def test_host_cannot_select_missing_resource_or_arbitrary_remote_provider(self):
        for selected in (
            ("contact_404","contact_1","linkedin_api","contact_1"),
            ("contact_1","contact_1","evil_url","contact_1"),
            ("contact_1","contact_1","contact_2","contact_1"),
        ):
            with self.subTest(selected=selected):
                self.selection=selected
                with self.assertRaises(SurfaceDenied):
                    self.preview()
        self.selection=RESOURCES
        self.resource_lookup_available=False
        with self.assertRaises(CoreHostWitInventoryDenied):
            self.preview()
        self.assertEqual(self.inventory.audit_status_by_host("tenant-a")["selection_events"],0)

    def test_valid_different_tenant_never_sees_selected_scope_and_cannot_commit(self):
        self.commit()
        self.assertEqual(
            self.inventory.plans_for_tenant_by_host("tenant-b"),(),
        )
        with self.assertRaises(SurfaceDenied):
            self.commit(
                caller=TrustedCaller("bob","tenant-b"),
                digest=self.preview().review_digest,
            )
        self.assertEqual(
            self.inventory.audit_status_by_host("tenant-a")["selection_events"],
            1,
        )

    def test_blocked_original_publisher_retires_future_host_scope_authority(self):
        self.commit()
        self.base.policy.block_publisher_key_for_tenant_by_host(
            caller=A,verified=self.base.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        with self.assertRaises(SurfaceDenied):
            self.inventory.plans_for_tenant_by_host("tenant-a")
        with self.assertRaises(SurfaceDenied):
            self.fixture.stage(0)


if __name__=="__main__":
    unittest.main()
