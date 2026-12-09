"""Independent static CI fail-closed admission for ONE real MCP JWT -> Rust/WASM vertical.

Earlier #337 ran the genuine SDK and genuine Wasmtime in *different* tests.
This new source-pinned gate requires their actual combined path in the same
verified original Core authority, with original five independently browser-
consented selected resources, real four-slot guest and MCP JSON response.
"""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_TEST=(_ROOT/"tests/test_v10_core_actual_mcp_signed_wasmtime_e2e.py").read_text()
_SOURCE=(_ROOT/"ci/v10_container_actual_mcp_signed_wasmtime_probe.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_WORKFLOW=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_BRIDGE=(_ROOT/"src/postmaster/core_mcp_signed_catalog_sdk_v10.py").read_text()
_FOUR=(_ROOT/"tests/test_v10_core_reviewed_wit_dispatch.py").read_text()
_THREE=(_ROOT/"tests/test_v10_signed_bounded_wit.py").read_text()


class ActualOriginalMCPToWasmtimeV10CIAdmission(unittest.TestCase):
    def test_exact_six_independent_original_async_mcp_wasmtime_tests(self):
        self.assertEqual(_TEST.count("    async def test_"),6)
        self.assertIn("OriginalMCPJWTToRealSignedWasmtimeTests",_TEST)
        self.assertIn("unittest.IsolatedAsyncioTestCase",_TEST)

    def test_original_rust_runner_is_real_nonroot_and_fresh_signed_component(self):
        for needle in (
            "SignedJwtOwnerRealWasmtimeFullChainTests(",
            "await original.asyncSetUp()",
            "REAL_RUNNER",
            'if REAL_RUNNER is not True:',
            'self.base.catalog._authority,self.base.authority',
            'self.base.adapter._authority,self.base.authority',
            'self.base.scoped._broker,self.base.authority._broker',
        ):
            self.assertIn(needle,_TEST)

    def test_mcp_sdk_json_rpc_not_test_only_broker_direct_call(self):
        for needle in (
            "httpx.ASGITransport(app=self.app)",
            "self.app.router.lifespan_context(self.app)",
            '"method":"tools/call"',
            'postmaster_tool_invoke',
            'create_v10_core_files_app(',
            'reviewed_plugin_tools=self.progressive',
        ):
            self.assertIn(needle,_TEST)
        self.assertNotIn("FakeMCP",_TEST)
        # MCP SDK's original session manager is deliberately single use.
        # Full multi-step browser consent/MCP revoke acceptance requires
        # one lifespan for the WHOLE test, not one per JSON-RPC call.
        self.assertIn("self._mcp_server_task=asyncio.create_task(",_TEST)
        self.assertIn("async def _run_mcp_lifespan(self):",_TEST)
        self.assertIn("async with self.app.router.lifespan_context(self.app):",_TEST)
        self.assertIn("self.addAsyncCleanup(self._stop_mcp_lifespan)",_TEST)
        self.assertIn("await asyncio.wait_for(self._mcp_server_task,timeout=15)",_TEST)
        self.assertEqual(_TEST.count("self.app.router.lifespan_context(self.app)"),1)

    def test_original_browser_publisher_and_owner_independent_five_grants(self):
        for needle in (
            "self.original.grant_owner_management()",
            "self.original.grant_all_five()",
            "self.assertEqual(len(grants),5)",
            "self.assertEqual(len(set(grants.values())),5)",
            'self.progressive.bind_signed_by_host(',
            'user_confirmed=True',
        ):
            self.assertIn(needle,_TEST)

    def test_signed_access_jwt_actor_not_v9_test_alice_across_four_callbacks(self):
        for needle in (
            'self.assertTrue(self.caller.principal_id.startswith("cf_"))',
            'self.assertNotEqual(self.caller.principal_id,"alice")',
            "self.base._host_caller_ref[0]=self.caller",
            "self.base.session=original.admin_identity.host_session_id",
            'self.base.registry._view=lambda caller,surface:caller==self.caller',
            "self.base.authority.set_actor_access_by_host(",
        ):
            self.assertIn(needle,_TEST)

    def test_original_four_slot_source_fixture_uses_same_late_verified_actor(self):
        for needle in (
            "stack._host_caller_ref=[approved_caller]",
            "stack._host_caller_ref[0] and resource",
            "context.caller!=stack._host_caller_ref[0]",
        ):
            self.assertIn(needle,_FOUR)
        self.assertIn("host_caller=None",_FOUR)
        self.assertIn(")->dict[str,Any]:",_BRIDGE)
        self.assertIn('set(result)!={"contact_id","score","contact_revision",',_BRIDGE)
        self.assertIn('"signed_contract_sha256","plugin_generation","note"}',_BRIDGE)
        self.assertIn("original reviewed signed WIT result schema unavailable",_BRIDGE)
        self.assertIn("host_caller=None",_THREE)

    def test_positive_original_verified_guest_score_and_no_secrets(self):
        for needle in (
            'self.assertEqual(score["score"],2297)',
            'self.assertEqual(score["contact_revision"],1)',
            'self.assertEqual(score["plugin_generation"],1)',
            'self.assertEqual(score["signed_contract_sha256"],self.base.verified.wit_contract.digest)',
            'self.assertNotIn("RAW_PROVIDER_TOKEN",str(accepted))',
            'self.assertEqual(self.base.services._leases,{})',
        ):
            self.assertIn(needle,_TEST)

    def test_fail_closed_missing_grant_wrong_schema_other_jwt_and_owner_revoke(self):
        for needle in (
            "test_real_mcp_invocation_cannot_execute_original_guest_before_owner_consents",
            "test_wrong_schema_and_wrong_contact_block_original_rust_before_provider",
            "test_mcp_signed_guest_denied_after_actual_browser_owner_acl_revocation",
            "test_signed_other_user_and_client_supplied_actor_never_invoke_real_guest",
            "test_mcp_admin_jwt_logout_cannot_resurrect_signed_wit_cached_catalog",
            'self.original.revoke_original_owner("contact_1")',
            'self.base.authority.revoke_session_by_host(',
            'self.assertEqual(wire.status_code,403)',
        ):
            self.assertIn(needle,_TEST)

    def test_new_container_source_probe_accepts_only_exact_mode_and_six_cases(self):
        for needle in (
            '_EXPECTED_CASES=6',
            'sys.argv[1:]!=["--ci-actual-mcp-signed-wasmtime"]',
            'os.geteuid()!=65532',
            'socket.if_nameindex()',
            'Path("/data").exists()',
            'not result.wasSuccessful()',
            'result.testsRun!=_EXPECTED_CASES',
            'result.skipped or result.expectedFailures',
            'actual_original_ed25519_signed_four_import_component_wasmtime',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(needle,_SOURCE)

    def test_actual_signed_real_wasm_source_file_copied_and_explicit_boot_mode(self):
        self.assertIn("COPY --chown=65532:65532 tests/",_DOCKER)
        self.assertIn("v10_container_actual_mcp_signed_wasmtime_probe.py",_DOCKER)
        self.assertIn('["--ci-actual-mcp-signed-wasmtime"]',_BOOT)
        self.assertIn("run_original_signed_mcp_through_real_wasmtime()",_BOOT)
        self.assertIn('result["actual_original_signed_mcp_rust_wasmtime_sdk_test_cases"]==6',_BOOT)

    def test_actual_same_container_no_network_mount_privilege_or_prod_upgrade(self):
        for needle in (
            "--ci-actual-mcp-signed-wasmtime",
            "network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "HostConfig.Binds",
            "HostConfig.ReadonlyRootfs",
            'row["actual_original_signed_mcp_rust_wasmtime_sdk_test_cases"]==6',
        ):
            self.assertIn(needle,_WORKFLOW)

    def test_125_original_runner_12_auth_catalog_70_migration_tls_retained(self):
        for needle in (
            "--ci-signed-plugin-full-chain",
            "--ci-signed-catalog-mcp-sdk",
            "--ci-real-loopback-https",
            '--ci-persistent-v9-seed',
            '--ci-persistent-v10-stage',
            '--ci-persistent-v9-reopen',
            '--ci-persistent-stage-tamper',
            '--ci-persistent-fresh',
            "run_synthetic_original_v9_migration_rehearsal",
        ):
            self.assertTrue(needle in (_WORKFLOW+_BOOT),needle)


if __name__=="__main__":
    unittest.main()
