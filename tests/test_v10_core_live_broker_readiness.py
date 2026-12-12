"""Actual PermissionBroker + AuthorityLedger + signed JWT joined to real SDK.

No user data or network. A disposable authenticated Core staging fixture
creates its actual original Core broker; a separately pinned policy digest is
taken before request admission, then authoritative original SQL grants and
session bindings are tampered to verify fail-closed routing.
"""
from __future__ import annotations

import asyncio
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from postmaster.core_v10_live_broker_readiness import (
    BrokerPolicySnapshotV10, CoreV10BrokerReadinessDenied,
    CoreV10LiveBrokerReadiness,snapshot_actual_broker_policy_v10,
)
from postmaster.core_v10_live_readiness import (
    CoreV10LiveReadinessDenied,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
import test_v10_core_live_readiness as real_core_fixtures


class RealCoreBrokerServiceReadinessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        real_core_fixtures.RealCoreReadOnlyAdmissionTests.setUpClass()

    def setUp(self):
        actual=real_core_fixtures.RealCoreReadOnlyAdmissionTests(
            "test_startup_is_real_three_service_receipt_not_promotion"
        )
        actual.setUp()
        self.original=actual
        self.addCleanup(actual.doCleanups)
        self.bridge=actual.fixture.bridge
        self.authority=actual.fixture.fixture.auth
        self.broker=actual.fixture.fixture.broker
        self.db_path=Path(self.broker._path)
        self.host_baseline=snapshot_actual_broker_policy_v10(
            database=self.db_path,
        )
        self.broker_policy=self.make_broker_policy()
        self.policy=actual.new_policy(
            verified_broker_by_host=self.broker_policy,
        )
        self.original.policy=self.policy
        self.original.app=actual.app_with(self.policy)
        self.app=self.original.app
        self.headers=actual.headers

    def make_broker_policy(self,**changes):
        args={
            "access_bridge":self.bridge,
            "original_authority":self.authority,
            "original_broker":self.broker,
            "signed_access_assertion_by_host":self.original.fixture.token,
            "expected_policy_sha256":self.host_baseline.policy_sha256,
            "expected_policy_rows":self.host_baseline.policy_rows,
            "explicit_development_opt_in":True,
        }
        args.update(changes)
        return CoreV10LiveBrokerReadiness(**args)

    def visit(self,fn,*,start=True):
        return self.original.run_http(fn,start=start)

    def test_exact_four_actual_services_mcp_sdk_and_source_file(self):
        async def exercise(client):
            receipt=self.app.state.v10_core_live_readiness_receipt
            self.assertTrue(self.policy.active)
            self.assertEqual(receipt.service_count,4)
            self.assertTrue(receipt.real_core_broker_verified)
            self.assertEqual(
                receipt.original_broker_policy_sha256,
                self.host_baseline.policy_sha256,
            )
            self.assertEqual(len(receipt.original_broker_session_binding_sha256),64)
            self.assertFalse(receipt.production_ready)
            self.assertFalse(receipt.smtp_or_plugin_execution_verified)
            self.assertNotIn(self.original.fixture.token,repr(receipt))
            home=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(home.status_code,200)
            listing=await client.post(
                "/mcp",headers=self.headers,json={
                    "jsonrpc":"2.0","id":22,"method":"tools/call",
                    "params":{"name":"v10_core_files","arguments":{"action":"list"}},
                },
            )
            self.assertEqual(listing.status_code,200,listing.text[:400])
            self.assertIn("read-only-original.bin",listing.text)
        self.visit(exercise)
        self.assertFalse(self.policy.active)

    def test_signed_core_session_and_full_original_policy_snapshot_stable(self):
        async def exercise(client):
            identity=self.bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":self.original.fixture.token,
            })
            seen=self.broker_policy.verify_by_host(identity)
            self.assertEqual(
                seen.original_policy_rows,self.host_baseline.policy_rows
            )
            self.assertEqual(seen.verified_access_session_revision,1)
            self.assertEqual(seen.broker_policy_sha256,self.host_baseline.policy_sha256)
            result=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(result.status_code,200)
            self.assertEqual(
                snapshot_actual_broker_policy_v10(database=self.db_path),
                self.host_baseline,
            )
        self.visit(exercise)

    def test_new_unrelated_legitimate_session_does_not_change_original_policy(self):
        async def exercise(client):
            # Session rows are explicitly EPHEMERAL, whereas their schema/FK
            # and the currently authenticated exact session are mandatory.
            session=self.authority.start_session_by_host(
                TrustedCaller("another-person","tenant-a"),
                ttl_seconds=3600,authenticated_actor="host-admin",
                verified_login=True,
            )
            self.assertIsInstance(session,str)
            after=snapshot_actual_broker_policy_v10(database=self.db_path)
            self.assertEqual(after,self.host_baseline)
            reply=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(reply.status_code,200)
        self.visit(exercise)

    def test_legitimate_acl_revocation_changes_policy_and_closes_mcp(self):
        async def exercise(client):
            before=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(before.status_code,200)
            self.authority.set_actor_access_by_host(
                self.original.fixture.caller,
                resource_id="contact_1",capability="contacts.list_full",
                allowed=False,authorized_actor="host-admin",user_confirmed=True,
            )
            after=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(after.status_code,503)
            self.assertFalse(self.policy.active)
            mcp=await client.post("/mcp",headers=self.headers,json={
                "jsonrpc":"2.0","id":10,"method":"tools/list",
            })
            self.assertEqual(mcp.status_code,503)
        self.visit(exercise)

    def test_raw_sql_grant_tampering_is_not_hidden_by_valid_jwt(self):
        async def exercise(client):
            first=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(first.status_code,200)
            with self.broker._lock, self.broker._connect() as db:
                db.execute(
                    "INSERT INTO plugin_permission_audit"
                    "(plugin_id,event,actor,created_at) VALUES (?,?,?,?)",
                    ("host.fake","fake-grant","malicious",123),
                )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
        self.visit(exercise)

    def test_raw_sql_scope_revision_change_denied_even_if_allowed(self):
        async def exercise(client):
            with self.broker._lock,self.broker._connect() as db:
                db.execute(
                    "UPDATE v10_actor_resource_acl SET revision=revision+1"
                )
            no=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(no.status_code,503)
        self.visit(exercise)

    def test_sqlite_schema_change_detected_independent_of_policy_rows(self):
        async def exercise(client):
            with self.broker._lock,self.broker._connect() as db:
                db.execute("CREATE TABLE unexpected_permission_shadow(id INTEGER)")
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
        self.visit(exercise)

    def test_core_external_access_binding_reassigned_fails_session_check(self):
        async def exercise(client):
            ready=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(ready.status_code,200)
            # Original JWT/session identity is now inconsistent, even
            # though all pinned policy tables are byte-for-byte unchanged.
            with self.broker._lock,self.broker._connect() as db:
                db.execute(
                    "UPDATE v10_external_access_sessions SET principal_id=?",
                    ("other-principal",),
                )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
        self.visit(exercise)

    def test_invalid_fingerprint_in_original_session_denied(self):
        async def exercise(client):
            with self.broker._lock,self.broker._connect() as db:
                db.execute(
                    "UPDATE v10_external_access_sessions"
                    " SET token_fingerprint=?",
                    ("c"*64,),
                )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
        self.visit(exercise)

    def test_authority_session_revision_is_pinned_to_lifespan(self):
        async def exercise(client):
            ok=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(ok.status_code,200)
            with self.broker._lock,self.broker._connect() as db:
                db.execute(
                    "UPDATE v10_core_sessions SET revision=revision+1"
                    " WHERE session_id=(SELECT session_id "
                    "FROM v10_external_access_sessions LIMIT 1)"
                )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
        self.visit(exercise)

    def test_original_core_session_revocation_fails_closed(self):
        async def exercise(client):
            identity=self.bridge.authenticate_headers({
                "Cf-Access-Jwt-Assertion":self.original.fixture.token,
            })
            self.authority.revoke_session_by_host(
                identity.host_session_id,
                authorized_actor="host-admin",user_confirmed=True,
            )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
            self.assertFalse(self.policy.active)
        self.visit(exercise)

    def test_broker_token_replay_cannot_be_substituted_by_attacker(self):
        async def exercise(client):
            with self.broker._lock,self.broker._connect() as db:
                db.execute(
                    "UPDATE v10_external_access_sessions "
                    "SET jwt_expires_at=jwt_expires_at+3600"
                )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
        self.visit(exercise)

    def test_missing_original_core_policy_table_refused_at_startup(self):
        with self.broker._lock,self.broker._connect() as db:
            db.execute("DROP TABLE plugin_permission_audit")
        async def fail():
            with self.assertRaises((CoreV10LiveReadinessDenied,
                                    CoreV10BrokerReadinessDenied)):
                async with self.app.router.lifespan_context(self.app):
                    self.fail("missing original policy must not go ready")
        asyncio.run(fail())
        self.assertFalse(self.policy.active)

    def test_broker_foreign_key_orphan_denied_despite_session_schema(self):
        async def exercise(client):
            # SQLite does not enforce foreign keys by default in v9 broker
            # _connect(); the readonly health audit explicitly DOES.
            with self.broker._lock,self.broker._connect() as db:
                db.execute("PRAGMA foreign_keys=OFF")
                db.execute(
                    "INSERT INTO v10_external_access_sessions"
                    "(token_fingerprint,session_id,principal_id,tenant_id,jwt_expires_at)"
                    " VALUES (?,?,?,?,?)",
                    ("f"*64,"missing_original_session","x","y",9999999999),
                )
            refused=await client.get("/admin/v10/files",headers=self.headers)
            self.assertEqual(refused.status_code,503)
        self.visit(exercise)

    def test_host_root_mismatch_denies_before_any_http(self):
        self.broker_policy=self.make_broker_policy(
            expected_policy_sha256="0"*64,
        )
        self.policy=self.original.new_policy(
            verified_broker_by_host=self.broker_policy,
        )
        self.original.policy=self.policy
        self.original.app=self.original.app_with(self.policy)
        self.app=self.original.app
        async def fail():
            with self.assertRaises(CoreV10BrokerReadinessDenied):
                async with self.app.router.lifespan_context(self.app):
                    self.fail("unauthenticated broker source cannot start")
        asyncio.run(fail())
        self.assertFalse(self.policy.active)

    def test_host_row_count_mismatch_denied(self):
        policy=self.make_broker_policy(
            expected_policy_rows=self.host_baseline.policy_rows+1,
        )
        self.original.policy=self.original.new_policy(
            verified_broker_by_host=policy,
        )
        self.original.app=self.original.app_with(self.original.policy)
        self.app=self.original.app
        async def fail():
            with self.assertRaises(CoreV10BrokerReadinessDenied):
                async with self.app.router.lifespan_context(self.app):
                    self.fail("reduced manifest cannot be treated as zero grants")
        asyncio.run(fail())

    def test_explicit_development_opt_in_and_matching_instances_mandatory(self):
        with self.assertRaises(CoreV10BrokerReadinessDenied):
            self.make_broker_policy(explicit_development_opt_in=False)
        other=real_core_fixtures.RealCoreReadOnlyAdmissionTests(
            "test_startup_is_real_three_service_receipt_not_promotion"
        )
        other.setUp()
        self.addCleanup(other.doCleanups)
        with self.assertRaises(CoreV10BrokerReadinessDenied):
            CoreV10LiveBrokerReadiness(
                access_bridge=self.bridge,
                original_authority=other.fixture.fixture.auth,
                original_broker=other.fixture.fixture.broker,
                signed_access_assertion_by_host=self.original.fixture.token,
                expected_policy_sha256=self.host_baseline.policy_sha256,
                expected_policy_rows=self.host_baseline.policy_rows,
                explicit_development_opt_in=True,
            )
        with self.assertRaises(CoreV10LiveReadinessDenied):
            self.original.new_policy(
                verified_broker_by_host=self.make_broker_policy(
                    # Test fixtures may mint byte-identical JWTs in the
                    # same second under shared test keys. Supply an
                    # *unambiguously different* token for this rejection.
                    signed_access_assertion_by_host=self.original.fixture.token+".invalid",
                )
            )

    def test_source_path_must_be_disposable_and_unlinked(self):
        with self.assertRaises(CoreV10BrokerReadinessDenied):
            snapshot_actual_broker_policy_v10(database=Path("/etc/passwd"))
        with self.assertRaises(CoreV10BrokerReadinessDenied):
            snapshot_actual_broker_policy_v10(
                database=self.db_path.parent/"nonexistent.db"
            )
        link=self.db_path.parent/"original-broker-alias.db"
        link.symlink_to(self.db_path)
        with self.assertRaises(CoreV10BrokerReadinessDenied):
            snapshot_actual_broker_policy_v10(database=link)

    def test_original_broker_resource_budget_prevents_partial_proof(self):
        with self.assertRaises(CoreV10BrokerReadinessDenied):
            snapshot_actual_broker_policy_v10(
                database=self.db_path,max_rows=1,
            )
        with self.assertRaises(CoreV10BrokerReadinessDenied):
            snapshot_actual_broker_policy_v10(
                database=self.db_path,max_rows=0,
            )

    def test_parent_read_only_assembly_without_broker_remains_three_service(self):
        plain=self.original.new_policy()
        app=self.original.app_with(plain)
        async def run():
            async with app.router.lifespan_context(app):
                receipt=app.state.v10_core_live_readiness_receipt
                self.assertEqual(receipt.service_count,3)
                self.assertFalse(receipt.real_core_broker_verified)
                self.assertIsNone(receipt.original_broker_policy_sha256)
                self.assertFalse(receipt.production_ready)
        asyncio.run(run())

    def test_denied_guest_http_cannot_forge_broker_readiness(self):
        async def run(client):
            bad=await client.post(
                "/mcp",headers=self.headers,json={
                    "jsonrpc":"2.0","id":8,"method":"tools/call",
                    "params":{
                        "name":"v10_core_files",
                        "arguments":{
                            "action":"delete",
                            "file_id":self.original.file["id"],
                            "expected_policy_sha256":"0"*64,
                        },
                    },
                },
            )
            self.assertEqual(bad.status_code,403)
            self.assertTrue(self.policy.active)
            self.assertEqual(
                self.app.state.v10_core_live_readiness_receipt.service_count,4
            )
        self.visit(run)


if __name__=="__main__":
    unittest.main()
