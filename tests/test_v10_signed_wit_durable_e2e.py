"""End-to-end opt-in signed Wasmtime WIT with authenticated shared policy.

Actual four-slot Ed25519-signed Component Model, nonroot Rust Runner,
authenticated UDS callbacks, Core SQLite contacts, selected grants and
typed synthetic HTTPS provider. The Core WIT review is durable HMAC SQLite;
a second Core PROCESS retires it while the WASM worker is still alive.

No live internet or production MCP/mail/WebGUI/Portainer integration.
"""
from __future__ import annotations

import multiprocessing
import os
import unittest

from postmaster.plugin_core_sqlite_reviewed_wit_v10 import (
    CoreSqliteReviewedWitPolicy,
)
from postmaster.plugin_signed_wit_admin_flow_v10 import (
    CoreSignedWitAdminReviewFlow,
)
from postmaster.plugin_reviewed_wit_progressive_tools_v10 import (
    CoreReviewedWitProgressiveTools,
)
from postmaster.plugin_wit_permission_review_v10 import (
    CoreSignedWitPermissionReviewer,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_tool_catalog_v10 import CatalogDenied
from test_v10_core_pinned_https import FakeConnection
from test_v10_core_sqlite_reviewed_wit import (
    HOST_KEY,build_inventory,
)
from test_v10_core_reviewed_wit_policy import (
    four_slot_reviewed_manifest,
)
from test_v10_core_reviewed_wit_dispatch import (
    RealSignedFourSlotWitTests,
)
from test_v10_signed_external_wasm_installer import REAL_RUNNER
from test_v10_wit_typed_multiservice import A


def _retire_from_a_second_process(policy,verified,queue):
    try:
        witness=policy.resume_by_host(
            caller=A,tenant_id="tenant-a",
            verified=verified,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )
        result=policy.retire_by_host(
            witness,caller=A,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )
        queue.put(("retired" if result else "not_current",
                   policy.audit_status_by_host()["events"]))
    except Exception as exc:
        queue.put(("error",type(exc).__name__))


@unittest.skipUnless(
    REAL_RUNNER,"actual signed nonroot Linux Rust/Wasmtime Runner required",
)
class DurableSignedWitEndToEndTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        owner=RealSignedFourSlotWitTests(
            "test_real_ed25519_four_WIT_imports_and_proposal_with_host_policy",
        )
        await owner.asyncSetUp()
        self.owner=owner
        self.addAsyncCleanup(owner.asyncTearDown)
        self.addCleanup(owner.doCleanups)
        base=owner.base
        self.base=base
        self.path=base.folder/"durable-review.sqlite"
        self.inventory=build_inventory(four_slot_reviewed_manifest())
        base.policy=self.new_policy()
        # The previous fixture's in-memory review does not become authority
        # for the new authenticated shared ledger. This exact signed WASM
        # must be *re-reviewed* through a real active Core admin session.
        base.adapter.policy=base.policy
        base.launcher._reviewed_policy=base.policy
        base.installer._reviewed_policy=base.policy
        base.session=base.authority.start_session_by_host(
            A,ttl_seconds=1200,authenticated_actor="alice",
            verified_login=True,
        )
        self.admin_session=base.session
        self.admin=CoreSignedWitAdminReviewFlow(
            authority=base.authority,policy=base.policy,
            allowed_admin_principals=frozenset({("tenant-a","alice")}),
        )
        stage=self.admin.stage_by_host(
            caller=A,session_id=self.admin_session,
            verified=base.verified,
        )
        proposal=self.admin.preview_by_host(
            caller=A,session_id=self.admin_session,request_id=stage,
        )
        self.assertEqual(proposal["slot_count"],4)
        self.assertEqual(
            proposal["additional_permissions"],("network.http.request",),
        )
        base.reviewed=self.admin.approve_by_host(
            caller=A,session_id=self.admin_session,
            request_id=stage,
            displayed_review_digest=proposal["review_digest"],
            user_confirmed=True,
        )

    def new_policy(self,*,inventory=None):
        base=self.base
        return CoreSqliteReviewedWitPolicy(
            db_path=self.path,host_key=HOST_KEY,
            service_build_fingerprints=self.inventory
                if inventory is None else inventory,
            verifier=base.verifier,catalog=base.catalog,
        )

    def install_and_approve(self):
        return self.owner.install_and_approve()

    async def evaluate(self):
        return await self.owner.evaluate()

    def attach_progressive(self):
        base=self.base
        progressive=CoreReviewedWitProgressiveTools(
            wit_catalog=base.catalog,
            surfaces=base.registry,
            may_discover=lambda actor,art:actor==A and art==base.artifact,
            may_invoke=lambda actor,art:actor==A and art==base.artifact,
        )
        tool_id=progressive.bind_signed_by_host(
            tenant_id="tenant-a",identity=base.artifact,
            generation=1,adapter=base.adapter,
            authorized_actor="alice",user_confirmed=True,
        )
        return progressive,tool_id

    async def test_real_signed_Wasm_four_callbacks_shared_review_and_protected_tool(self):
        base=self.base
        # Persistent signed host review does NOT activate the plugin.
        self.assertEqual(base.policy.reviewed_count_by_host(),1)
        self.assertFalse(base.authority.is_active_installation(
            base.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.install_and_approve()
        progressive,tool_id=self.attach_progressive()
        desc=progressive.catalog.describe(A,tool_id)
        self.assertEqual(len(desc["required_capabilities"]),5)
        self.assertNotIn("contact_1",str(desc))
        self.assertNotIn("linkedin_api",str(desc))
        result=await progressive.catalog.invoke(
            A,tool_id,{"contact_id":"contact_1"},
            desc["schema_digest"],
        )
        self.assertEqual((result["score"],result["plugin_generation"]),(2297,1))
        self.assertEqual(
            result["signed_contract_sha256"],base.verified.wit_contract.digest,
        )
        self.assertNotIn("RAW_PROVIDER_TOKEN",str(result))
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(base.services._leases,{})
        self.assertEqual(base.quota.status_by_host().in_flight,0)
        self.assertEqual(base.policy.audit_status_by_host()["events"],1)

    async def test_other_Core_process_revokes_review_for_live_Rust_guest_and_MCP_tool(self):
        self.install_and_approve()
        progressive,tool_id=self.attach_progressive()
        desc=progressive.catalog.describe(A,tool_id)
        initial=await self.evaluate()
        self.assertEqual(initial.proposed_scalar,2297)
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)

        other=self.new_policy()
        if not hasattr(os,"fork"):
            self.skipTest("nonroot POSIX forked Core review revocation required")
        process_ctx=multiprocessing.get_context("fork")
        queue=process_ctx.Queue()
        process=process_ctx.Process(
            target=_retire_from_a_second_process,
            args=(other,self.base.verified,queue),
        )
        process.start()
        process.join(timeout=8)
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
            self.fail("cross-Core policy revocation bounded process timeout")
        self.assertEqual(process.exitcode,0)
        self.assertEqual(queue.get(timeout=2),("retired",2))
        # Live Rust worker, old WIT snapshot and cached ToolCatalog descriptor
        # MUST all reject without another external HTTP request.
        self.assertEqual(progressive.catalog.search(A,query="contact")["results"],[])
        with self.assertRaises(CatalogDenied):
            await progressive.catalog.invoke(
                A,tool_id,{"contact_id":"contact_1"},
                desc["schema_digest"],
            )
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(self.base.services._leases,{})
        self.assertEqual(self.base.quota.status_by_host().in_flight,0)
        self.assertEqual(self.base.policy.audit_status_by_host()["active_reviews"],0)

    async def test_review_retired_after_four_real_guest_imports_before_finalization(self):
        self.install_and_approve()
        base=self.base
        other=self.new_policy()
        adopted=other.resume_by_host(
            caller=A,tenant_id="tenant-a",verified=base.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        original=base.adapter._runner.invoke_signed
        def retire_after_real_wasm_guest(*args,**kwargs):
            scalar=original(*args,**kwargs)
            # Actual signed WASM has performed all 4 UDS callbacks, and the
            # Core-owned HTTPS GET may already have returned. Revoke BEFORE
            # Core final service receipts accept the proposal.
            other.retire_by_host(
                adopted,caller=A,host_authenticated=True,
                host_is_administrator=True,user_confirmed=True,
            )
            return scalar
        base.adapter._runner.invoke_signed=retire_after_real_wasm_guest
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertEqual(len([v for v in FakeConnection.events if v[0]=="send"]),1)
        self.assertEqual(base.services._leases,{})
        self.assertEqual(base.quota.status_by_host().in_flight,0)

    async def test_restart_requires_explicit_attestation_and_does_not_restore_user_grants(self):
        base=self.base
        other=self.new_policy()
        with self.assertRaises(SurfaceDenied):
            other.match_signed_package_by_host(
                tenant_id="tenant-a",verified=base.verified,
            )
        resume=CoreSignedWitAdminReviewFlow(
            authority=base.authority,policy=other,
            allowed_admin_principals=frozenset({("tenant-a","alice")}),
        )
        adopted=resume.resume_by_host(
            caller=A,session_id=self.admin_session,
            verified=base.verified,user_confirmed=True,
        )
        self.assertEqual(adopted.review_id,base.reviewed.review_id)
        self.assertFalse(base.authority.is_active_installation(
            base.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(base.services._leases,{})
        self.assertEqual(base.policy.audit_status_by_host()["events"],1)


if __name__=="__main__":
    unittest.main()
