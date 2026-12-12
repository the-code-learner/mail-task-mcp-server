"""Offline positive/negative contract tests for consolidated v10 source audit."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from v10_consolidated_release_readiness import (
    V10ConsolidationDenied, audit_checkout, _MAIN_BLOBS, _MANDATORY_SOURCE,
    _REQUIRED_RELEASE_SENTINELS, _blob_sha,
)


class V10ConsolidationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-consolidation-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.expected={}
        for path in _MAIN_BLOBS:
            raw=(b"9.8.11-beta.2\n" if path=="VERSION" else
                 ("synthetic "+path+"\n").encode())
            self.write(path,raw)
            self.expected[path]=_blob_sha(raw)
        for path, marker in _REQUIRED_RELEASE_SENTINELS.items():
            self.write(path, (marker+"\nrefs/heads/main\n").encode())
        for path in _MANDATORY_SOURCE:
            self.write(path,b"# synthetic first party source\n")
        for i in range(30):
            self.write(f".github/workflows/v10-{i:02d}.yml",b"name: synthetic\n")
        self.write("src/postmaster/placeholder.py",b"# synthetic\n")

    def write(self,path:str,raw:bytes)->None:
        target=self.root/path
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw)

    def verify(self):
        return audit_checkout(self.root,expected_blobs=self.expected)

    def deny(self):
        with self.assertRaises(V10ConsolidationDenied) as cm:
            self.verify()
        self.assertNotIn(str(self.root),str(cm.exception))

    def test_complete_source_is_not_a_production_approval(self):
        receipt=self.verify()
        self.assertEqual(receipt["legacy_main_baseline_blobs_verified"],5)
        self.assertEqual(receipt["mandatory_original_runtime_sources_verified"],len(_MANDATORY_SOURCE))
        self.assertEqual(receipt["open_blocker_issues"],[130,133,136,381,394,405])
        for name in ("production_ready","cutover_authorized",
                     "all_release_blockers_resolved",
                     "automatic_mail_or_plugin_execution","main_modified"):
            self.assertIs(receipt[name],False)

    def test_legacy_compose_contract_cannot_change(self):
        self.write("postmaster-mcp.yml",b"services: unexpected\n")
        self.deny()

    def test_legacy_requirements_contract_cannot_change(self):
        self.write("requirements.txt",b"new-trusted-dependency==1\n")
        self.deny()

    def test_legacy_version_must_match_main_even_if_still_v9(self):
        self.write("VERSION",b"9.8.12\n")
        self.deny()

    def test_main_only_docs_must_be_present_and_exact(self):
        (self.root/"docs/compute-mcp-multi-repo.md").unlink()
        self.deny()

    def test_main_only_docs_cannot_be_replaced(self):
        self.write("ci/cloudflare/kaggle-autolaunch/MCP_MULTI_REPO.md",b"rewritten")
        self.deny()

    def test_legacy_stable_feed_must_enforce_major9(self):
        self.write(".github/workflows/stable-release.yml",b"release v10\n")
        self.deny()

    def test_legacy_beta_feed_requires_single_trunk(self):
        self.write(".github/workflows/beta-release.yml",
                   b"Legacy v9 beta feed may publish major 9 only\n")
        self.deny()

    def test_original_migrator_cannot_be_missing(self):
        (self.root/"scripts/v10_original_complete_offline_install_workflow.py").unlink()
        self.deny()

    def test_missing_source_watcher_denied(self):
        (self.root/"ci/v10_original_v9_inotify_source_guard.py").unlink()
        self.deny()

    def test_provider_owned_whatsapp_cannot_appear_in_core(self):
        self.write("src/postmaster/whatsapp_client.py",b"legacy\n")
        self.deny()

    def test_missing_v10_workflow_inventory_denied(self):
        for file in list((self.root/".github"/"workflows").glob("v10-*.yml"))[:2]:
            file.unlink()
        self.deny()

    def test_legacy_main_file_symlink_refused(self):
        (self.root/"VERSION").unlink()
        (self.root/"VERSION").symlink_to(self.root/"requirements.txt")
        self.deny()

    def test_nonabsolute_or_invalid_checkout_root_denied(self):
        with self.assertRaises(V10ConsolidationDenied):
            audit_checkout(Path("."),expected_blobs=self.expected)

    def test_wrong_expected_baseline_shape_refused(self):
        with self.assertRaises(V10ConsolidationDenied):
            audit_checkout(self.root,expected_blobs={})

    def test_synthetic_main_version_10_even_with_matched_blob_refused(self):
        self.write("VERSION",b"10.0.0\n")
        self.expected["VERSION"]=_blob_sha(b"10.0.0\n")
        self.deny()


if __name__=="__main__":
    unittest.main()
