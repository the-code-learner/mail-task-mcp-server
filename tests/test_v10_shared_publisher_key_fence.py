"""Cross-Core durable HMAC publisher signing-key block and WSGI review tests.

A compromised or locally stale trusted Ed25519 key cannot restore signed
WIT contract authority once a tenant-level publisher tombstone is committed.
No user grants or plugin activations are created by key retirement.
"""
from __future__ import annotations

import multiprocessing
import os
import sqlite3
import unittest

from postmaster.plugin_core_sqlite_reviewed_wit_v10 import (
    DurableWitReviewDenied,
)
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_core_sqlite_reviewed_wit import (
    SqliteReviewedWitPolicyTests,A,
)
from test_v10_signed_wit_admin_console import (
    CoreSignedWitAdminConsoleTests,
)


def block_from_child(policy,verified,queue):
    try:
        # Distinct process, using the existing trusted signing keyring.
        result=policy.block_publisher_key_for_tenant_by_host(
            caller=A,verified=verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        queue.put((
            "blocked" if result else "duplicate",
            policy.audit_status_by_host()["events"],
        ))
    except Exception as exc:
        queue.put(("error",type(exc).__name__))


class SharedPublisherFenceTests(unittest.TestCase):
    def setUp(self):
        fixture=SqliteReviewedWitPolicyTests(
            "test_owner_only_directory_file_and_nonroot_host_key",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.policy=fixture.policy
        self.verified=fixture.verified

    def approve(self,*,policy=None,caller=A,tenant_id="tenant-a"):
        return (policy or self.policy).review_by_host(
            caller=caller,tenant_id=tenant_id,
            verified=self.verified,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )

    def block(self,*,policy=None,caller=A,user_confirmed=True):
        return (policy or self.policy).block_publisher_key_for_tenant_by_host(
            caller=caller,verified=self.verified,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=user_confirmed,
        )

    def test_publisher_key_block_invalidates_all_contracts_and_never_resurrects(self):
        original=self.approve()
        other=self.fixture.new_policy()
        adopted=self.fixture.resume(other)
        self.assertEqual(self.policy.reviewed_count_by_host(),1)
        self.assertTrue(self.block())
        self.assertEqual(self.policy.reviewed_count_by_host(),0)
        self.assertEqual(self.policy.audit_status_by_host()["events"],2)
        with self.assertRaises(SurfaceDenied):
            other.assert_current_by_host(
                adopted,tenant_id="tenant-a",verified=self.verified,
            )
        with self.assertRaises(SurfaceDenied):
            self.policy.assert_current_by_host(
                original,tenant_id="tenant-a",verified=self.verified,
            )
        with self.assertRaises(DurableWitReviewDenied):
            self.approve()
        with self.assertRaises(DurableWitReviewDenied):
            self.fixture.resume(other)
        self.assertFalse(self.block())
        self.assertEqual(self.policy.audit_status_by_host()["events"],2)
        self.assertEqual(
            len(self.policy.blocked_publisher_keys_for_tenant_by_host(
                "tenant-a",
            )),1,
        )
        self.assertEqual(self.fixture.fixture.services._leases,{})

    def test_real_child_Core_process_signing_key_block_reaches_original_worker(self):
        if not hasattr(os,"fork"):
            self.skipTest("nonroot Linux shared Core publisher fence needs fork")
        original=self.approve()
        other=self.fixture.new_policy()
        ctx=multiprocessing.get_context("fork")
        queue=ctx.Queue()
        process=ctx.Process(
            target=block_from_child,
            args=(other,self.verified,queue),
        )
        process.start()
        process.join(timeout=8)
        if process.is_alive():
            process.terminate()
            process.join(timeout=4)
            self.fail("forked signing key retirement exceeded timeout")
        self.assertEqual(process.exitcode,0)
        self.assertEqual(queue.get(timeout=2),("blocked",2))
        # Original publisher trust object is still live in the parent!
        self.fixture.verifier.assert_verified_current(self.verified)
        with self.assertRaises(DurableWitReviewDenied):
            self.policy.assert_current_by_host(
                original,tenant_id="tenant-a",verified=self.verified,
            )
        # A newly started Core with no local in-memory review still cannot
        # approve the key: the shared publisher tombstone is authoritative.
        with self.assertRaises(DurableWitReviewDenied):
            self.approve(policy=other)
        self.assertEqual(self.policy.audit_status_by_host()["active_reviews"],0)

    def test_tenant_scoped_key_block_does_not_spill_into_other_project_group(self):
        self.approve()
        self.block()
        other_caller=TrustedCaller("bob","tenant-b")
        other=self.fixture.new_policy()
        approved=self.approve(
            policy=other,caller=other_caller,tenant_id="tenant-b",
        )
        other.assert_current_by_host(
            approved,tenant_id="tenant-b",verified=self.verified,
        )
        self.assertEqual(
            len(self.policy.blocked_publisher_keys_for_tenant_by_host("tenant-b")),
            0,
        )
        self.assertEqual(self.policy.reviewed_count_by_host(),1)

    def test_never_trust_plugin_actor_or_unconfirmed_tenant_block(self):
        self.approve()
        for caller,confirmed in (
            (TrustedCaller("plugin:attacker","tenant-a"),True),
            (A,False),
        ):
            with self.subTest(caller=caller),self.assertRaises(DurableWitReviewDenied):
                self.block(caller=caller,user_confirmed=confirmed)
        self.assertEqual(self.policy.audit_status_by_host()["events"],1)

    def test_audit_chain_denies_publisher_tombstone_erasure_and_mac_tampering(self):
        self.approve()
        self.block()
        with sqlite3.connect(self.fixture.path) as db:
            db.execute("DELETE FROM v10_wit_publisher_tombstone")
        with self.assertRaises(DurableWitReviewDenied):
            self.fixture.new_policy()
        with self.assertRaises(DurableWitReviewDenied):
            self.policy.reviewed_count_by_host()

    def test_tombstone_row_MAC_must_match_original_signing_key_scope(self):
        self.approve()
        self.block()
        with sqlite3.connect(self.fixture.path) as db:
            db.execute(
                "UPDATE v10_wit_publisher_tombstone SET publisher_id=?",
                ("untrusted",),
            )
        with self.assertRaises(DurableWitReviewDenied):
            self.policy.audit_status_by_host()

    def test_signing_key_retirement_does_not_activate_guest_or_issue_grants(self):
        self.block()
        self.assertFalse(self.fixture.fixture.auth.is_active_installation(
            self.verified.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.fixture.fixture.services._leases,{})
        self.assertEqual(self.policy.reviewed_count_by_host(),0)


class SignedWitPublisherKeyConsoleTests(unittest.TestCase):
    def setUp(self):
        fixture=CoreSignedWitAdminConsoleTests(
            "test_real_render_and_end_to_end_signed_approval_revocation",
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture

    def test_browser_requires_checkbox_CSRF_and_live_admin_session_for_block(self):
        browser=self.fixture
        verified=browser.base.verified
        csrf=browser.csrf()
        fields={
            "csrf":csrf,
            "installation_id":verified.artifact.installation_id,
            "artifact_sha256":verified.artifact.artifact_sha256,
            "confirm":"yes",
        }
        status,html,_=browser.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("Permanently block this publisher key in this tenant",html)
        for override in (
            {"csrf":"0"*64},
            {"confirm":"no"},
        ):
            status,_,_=browser.request(
                "POST","/block-publisher",fields={**fields,**override},
            )
            self.assertEqual(status,"403 Forbidden")
        status,body,_=browser.request(
            "POST","/block-publisher",fields=fields,
        )
        self.assertEqual(status,"200 OK")
        self.assertIn("Publisher key permanently blocked",body)
        self.assertEqual(browser.base.policy.audit_status_by_host()["events"],1)
        status,html,_=browser.request()
        self.assertEqual(status,"200 OK")
        self.assertIn("Irreversibly blocked",html)
        self.assertNotIn("Review requested capabilities",html)
        status,_,_=browser.stage(csrf=csrf)
        self.assertEqual(status,"403 Forbidden")
        status,_,_=browser.request(
            "POST","/block-publisher",fields=fields,
        )
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(browser.base.policy.audit_status_by_host()["events"],1)

    def test_existing_unconsumed_stage_fails_after_another_admin_blocks_key(self):
        browser=self.fixture
        staged,_=browser.staged()
        verified=browser.base.verified
        csrf=browser.csrf()
        status,_,_=browser.request(
            "POST","/block-publisher",fields={
                "csrf":csrf,
                "installation_id":verified.artifact.installation_id,
                "artifact_sha256":verified.artifact.artifact_sha256,
                "confirm":"yes",
            },
        )
        self.assertEqual(status,"200 OK")
        status,_,_=browser.approve(staged,csrf=csrf)
        self.assertEqual(status,"403 Forbidden")
        self.assertEqual(browser.base.policy.audit_status_by_host()["events"],1)
        self.assertEqual(browser.base.policy.reviewed_count_by_host(),0)


if __name__=="__main__":
    unittest.main()
