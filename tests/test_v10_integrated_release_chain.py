"""Integrated original v9 feed + exact YAML + v10 Runner safety contract.

An individual PR's CI cannot prove another PR's source commits were
merged simply because GitHub displays it as the base. This tests the
actual combined tree, with no Docker access or release publication.
GitHub workflow separately proves the genuine Git ancestry.
"""
from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]


def source(path:str)->str:
    return (ROOT/path).read_text(encoding="utf-8")


class IntegratedV10ReleaseChainTests(unittest.TestCase):
    def test_exact_unmodified_v9_main_and_legacy_copy_always_coexist(self):
        main=source("postmaster-mcp.yml")
        legacy=source("postmaster-mcp-v9-legacy.yml")
        self.assertIn("DEPRECATED",legacy.splitlines()[0])
        self.assertIn("v9.x",legacy.splitlines()[0])
        # Only the TWO leading comments may differ; no normalized YAML
        # comparison which could miss changed shell text/quoting/whitespace.
        lines=legacy.splitlines(keepends=True)
        self.assertEqual(len(lines[0:2]),2)
        self.assertTrue(all(x.startswith("#") for x in lines[:2]))
        self.assertEqual("".join(lines[2:]),main)
        self.assertIn("POSTMASTER_VERSION: latest",main)
        self.assertIn("mcp_data:",main)
        self.assertIn("mcp_code:",main)

    def test_v10_candidate_cannot_be_deployed_or_use_old_volume(self):
        candidate=source("postmaster-mcp-v10.candidate.yml")
        self.assertIn("# NOT DEPLOYABLE",candidate.splitlines()[0])
        self.assertIn("schema: 2",candidate)
        self.assertIn("architecture-draft-not-for-production",candidate)
        self.assertIn("REPLACE_WITH_VERIFIED_IMAGE_DIGEST",candidate)
        self.assertIn("REPLACE_WITH_INSPECTED_ACTUAL_MCP_DATA_VOLUME_NAME",candidate)
        self.assertIn("REPLACE_WITH_INSPECTED_ACTUAL_MCP_CODE_VOLUME_NAME",candidate)
        self.assertIn("source_must_be_offline_and_read_only: true",candidate)
        self.assertIn("no_scheduled_mail_replay: true",candidate)
        self.assertIn("default_network_denied: true",candidate)
        self.assertIn("arbitrary_unsigned_zip_execution: false",candidate)
        self.assertIn("publish_to_legacy_github_releases: false",candidate)
        self.assertNotIn("\nservices:",candidate)
        self.assertNotIn("\n  services:",candidate)
        self.assertNotIn("\nvolumes:",candidate)
        self.assertNotIn("\n  image: python:",candidate)

    def test_actual_v9_stable_and_beta_publish_workflows_only_allow_v9(self):
        stable=source(".github/workflows/stable-release.yml")
        beta=source(".github/workflows/beta-release.yml")
        quarantine=source("tests/test_v10_legacy_release_feed_quarantine.py")
        self.assertIn('if [[ "$version" != 9.* ]]; then',stable)
        self.assertIn("is_stable=false",stable)
        self.assertIn('if not requested.startswith("9."):',beta)
        self.assertIn("separate v10 distribution feed",beta)
        self.assertIn("v10.0.0",quarantine)
        self.assertIn("latest",quarantine)
        workflow=source(".github/workflows/v10-legacy-release-feed-ci.yml")
        self.assertIn("contents: read",workflow)
        self.assertIn("test_v10_legacy_release_feed_quarantine.py",workflow)
        # Regression: a source check must not contain forbidden literals
        # matching itself and permanently fail for an unrelated reason.
        self.assertNotIn("assert 'gh release create' not in code",workflow)
        self.assertNotIn("assert 'git push origin' not in code",workflow)

    def test_native_signed_runner_kernel_and_old_data_invariants_retained(self):
        runner=source("plugin-runner/src/main.rs")
        seccomp=source("plugin-runner/src/seccomp_v10.rs")
        launcher=source("src/postmaster/plugin_signed_wasm_installer_v10.py")
        host=source("scripts/v10_core_supervised_runner_oci_smoke.py")
        migration=source("scripts/v10_discover_volumes.py")
        native=source("src/postmaster/v10_core_standalone.py")
        for syscall in (
            "SYS_kill","SYS_tkill","SYS_tgkill",
            "SYS_rt_sigqueueinfo","SYS_rt_tgsigqueueinfo",
            "SYS_pidfd_send_signal",
        ):
            self.assertIn(syscall,seccomp)
        self.assertIn('SO_PEERCRED',launcher)
        self.assertIn('POSTMASTER_V10_CORE_PARENT_PID',launcher)
        self.assertIn('PR_SET_NO_NEW_PRIVS',runner)
        self.assertIn('"--init"',host)
        self.assertIn('host.get("Init") is True',host)
        self.assertIn('data["RW"] is not True',migration)
        self.assertIn('_VOLUME_NAME.fullmatch(candidate_name)',migration)
        self.assertIn('"live_cutover_authorized": False',migration)
        self.assertIn('"untrusted_plugin_execution_enabled":False',native)
        self.assertIn('def _can_invoke(',native)
        self.assertIn('"mcp_network_listener":False',native)
        self.assertIn('"new_smtp_transport_disabled":True',native)

    def test_compose_transition_ci_tests_actual_yaml_not_only_metadata(self):
        wf=source(".github/workflows/v10-compose-transition-safety-ci.yml")
        self.assertIn('contents: read',wf)
        self.assertIn('test_v10_compose_transition_contract.py',wf)
        self.assertIn('postmaster-mcp-v9-legacy.yml',wf)
        self.assertIn('postmaster-mcp-v10.candidate.yml',wf)
        self.assertIn("assert strip_comment_banner(old)==primary",wf)
        self.assertIn("assert 'services' not in doc",wf)
        self.assertIn("publish_to_legacy_github_releases",wf)


if __name__=="__main__":
    unittest.main()
