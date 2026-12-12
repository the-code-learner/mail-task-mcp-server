"""Static CI security admission for original JWT/owner Core MCP progressive catalog.

The 12 original real MCP SDK tests must ALSO run in the locked Python OCI
and keep the genuine signed Wasmtime 125-case separate CI gate.
"""
from __future__ import annotations

from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_BRIDGE=(_ROOT/"src/postmaster/core_mcp_signed_catalog_sdk_v10.py").read_text()
_FACTORY=(_ROOT/"src/postmaster/core_v10_file_app_factory.py").read_text()
_PROBE=(_ROOT/"ci/v10_container_signed_catalog_sdk_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_WORKFLOW=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalSignedCatalogSDKGuard(unittest.TestCase):
    def test_exact_three_stable_tools_one_first_party(self):
        for needle in (
            '"postmaster_tool_search"',
            '"postmaster_tool_describe"',
            '"postmaster_tool_invoke"',
            '"v10_core_files" not in existing',
            'len(existing)!=1',
            'mcp.add_tool(func,name=func.__name__)',
        ):
            self.assertIn(needle,_BRIDGE)

    def test_sdk_context_never_resolved_from_global_or_agent_parameters(self):
        for needle in (
            "from mcp.server.mcpserver import Context",
            "if not isinstance(ctx,Context)",
            "headers=ctx.headers",
            "identity=bridge.authenticate_headers(headers)",
            "not isinstance(identity.caller,TrustedCaller)",
        ):
            self.assertIn(needle,_BRIDGE)
        for forbidden in (
            "ContextVar(", "request.json(", "X-User", "X-Tenant",
            "os.getenv(\"CF_ACCESS_CLIENT_SECRET\"", "trusted_caller_provider",
        ):
            self.assertNotIn(forbidden,_BRIDGE)

    def test_original_core_wit_and_access_share_EXACT_authority(self):
        self.assertIn('reviewed._wit._authority is not bridge._authority',_BRIDGE)
        self.assertIn('reviewed._wit._services._authority is not bridge._authority',_BRIDGE)
        self.assertIn('not isinstance(reviewed,CoreReviewedWitProgressiveTools)',_BRIDGE)

    def test_host_verified_only_developer_opt_in_no_guest_requested_grants(self):
        self.assertIn('explicit_development_opt_in is not True',_BRIDGE)
        self.assertIn('not isinstance(mcp,MCPServer)',_BRIDGE)
        self.assertNotIn("grant_by_host(",_BRIDGE)
        self.assertNotIn("activate_installation_by_host(",_BRIDGE)
        self.assertNotIn("install_by_host(",_BRIDGE)

    def test_signed_search_describe_and_invoke_all_revalidate_revoked_session(self):
        self.assertEqual(_BRIDGE.count("original=require_current(ctx)"),3)
        self.assertEqual(_BRIDGE.count("recheck_same(ctx,original)"),3)
        self.assertIn("result=await catalog.invoke(",_BRIDGE)
        self.assertIn('if current!=original:',_BRIDGE)
        self.assertIn('identity.expires_at<=__import__("time").time()',_BRIDGE)

    def test_original_sdk_tools_cannot_be_injected_into_strict_one_tool_readiness(self):
        self.assertIn("reviewed_plugin_tools:CoreReviewedWitProgressiveTools|None=None",_FACTORY)
        self.assertIn("or verified_readiness_by_host is not None",_FACTORY)
        self.assertIn("attach_original_signed_wit_to_sdk_v10(",_FACTORY)
        self.assertIn("mcp,reviewed=reviewed_plugin_tools",_FACTORY)
        self.assertIn("app.state.v10_reviewed_plugin_tools=reviewed_plugin_tools",_FACTORY)

    def test_no_v9_server_or_process_use_in_new_bridge(self):
        for value in ("postmaster.server","postmaster.runtime","uvicorn.run",
                      "SMTP(","IMAP4(","socket.create_connection("):
            self.assertNotIn(value,_BRIDGE)

    def test_real_sdk_source_fixture_has_twelve_independent_actual_http_cases(self):
        source=(_ROOT/"tests/test_v10_core_signed_catalog_real_sdk.py").read_text()
        self.assertEqual(source.count("    def test_"),12)
        self.assertIn("RealSDKCoreFileASGIAssemblyTests",source)
        self.assertIn("self.base.run_http",source)
        self.assertIn("self.base.rpc(",source)
        self.assertIn("revoke_session_by_host(",source)

    def test_oci_probe_enforces_twelve_test_cases_zero_skips_and_nonroot(self):
        for required in (
            "_EXPECTED_CASES=12",
            "result.testsRun!=_EXPECTED_CASES",
            "result.skipped or result.expectedFailures",
            "not result.wasSuccessful()",
            "os.geteuid()!=65532",
            'socket.if_nameindex()',
            "actual_original_rust_wasmtime_signed_guest_invocations_in_this_gate",
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(required,_PROBE)

    def test_exact_source_image_stages_new_bridge_and_real_mcp_sdk_tests(self):
        self.assertIn("COPY --chown=65532:65532 src/postmaster/",_DOCKER)
        self.assertIn("COPY --chown=65532:65532 tests/",_DOCKER)
        self.assertIn("v10_container_signed_catalog_sdk_probe.py",_DOCKER)
        self.assertIn("USER 65532:65532",_DOCKER)

    def test_ci_separate_dedicated_nonroot_source_sdk_gate_no_live_network(self):
        for required in (
            "--ci-signed-catalog-mcp-sdk",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "HostConfig.Binds",
            "HostConfig.NetworkMode",
            "HostConfig.ReadonlyRootfs",
            "actual_original_rust_wasmtime_signed_guest_invocations_in_this_gate",
        ):
            self.assertIn(required,_WORKFLOW)

    def test_pre_sdk_json_wrapper_rejects_silently_ignored_identity_fields_and_framing(self):
        for text in (
            "class CoreSignedCatalogSDKArgsGuard:",
            "_MAX_SDK_JSON=65_536",
            "_MAX_FRAMES=64",
            "_unique_rpc_pairs",
            'object_pairs_hook=_unique_rpc_pairs',
            '_check_exact_original_catalog_rpc(body)',
            "or set(args)-_SDK_CATALOG_ALLOWED[tool]",
            'len(sizes)>1',
            '"type":"http.response.start","status":403',
            'original_sdk_receive',
        ):
            self.assertIn(text,_BRIDGE)
        self.assertIn("CoreSignedCatalogSDKArgsGuard(",_FACTORY)
        self.assertIn("mcp_subapp,explicit_development_opt_in=True",_FACTORY)
        source=(_ROOT/"tests/test_v10_core_signed_catalog_real_sdk.py").read_text()
        self.assertIn("test_duplicate_json_keys_are_rejected_before_upstream_sdk_decoder",source)
        self.assertIn("test_oversized_plugin_mcp_rpc_is_rejected_before_sdk_dispatch",source)
        self.assertIn("test_spoofed_principal_actor_tenant_arguments_rejected_by_real_sdk_schema",source)
        self.assertIn("self.assertEqual(request.status_code,403)",source)

    def test_existing_real_wasmtime_guest_and_tls_migration_gates_not_dropped(self):
        for required in (
            "--ci-signed-plugin-full-chain",
            "--ci-real-loopback-https",
            "run_phase v9-seed",
            "run_phase v10-stage",
            "run_phase v9-reopen",
            "run_phase stage-tamper",
            "run_phase fresh",
        ):
            self.assertIn(required,_WORKFLOW)


if __name__=="__main__":
    unittest.main()
