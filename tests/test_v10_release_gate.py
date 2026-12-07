"""Static v10 OCI release controller must NEVER mistake candidate for prod."""
from __future__ import annotations
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT=Path(__file__).parents[1]
SCRIPT=ROOT/"scripts/v10_release_safety_check.py"


class V10ReleaseGateTests(unittest.TestCase):
    def execute_gate(self,*args):
        return subprocess.run(
            [sys.executable,str(SCRIPT),*args],cwd=ROOT,
            capture_output=True,text=True,timeout=15,check=False,
        )

    def test_candidate_remains_nonreleaseable_with_real_security_blockers(self):
        result=self.execute_gate()
        self.assertEqual(result.returncode,0,result.stderr)
        report=json.loads(result.stdout)
        self.assertTrue(report["candidate_source_safety"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["stage"],"NOT_RELEASABLE")
        self.assertTrue(report["checks"]["development_candidate"][
            "legacy_v9_primary_unchanged"])
        for mandatory in (
            "actual_portainer_hostile_plugin_isolation_verified",
            "v9_data_migration_copy_and_rollback_proven",
            "independent_v9_release_feed_compatibility_verified",
            "published_signed_separate_v10_oci_feed",
        ):
            self.assertIs(report["checks"]["production_release"][mandatory],False)

    def test_require_release_refuses_publish(self):
        result=self.execute_gate("--require-release")
        self.assertEqual(result.returncode,2,result.stdout)
        self.assertFalse(json.loads(result.stdout)["release_ready"])

    def test_missing_legacy_yaml_fails_even_for_development(self):
        import tempfile
        with tempfile.TemporaryDirectory() as dirname:
            result=self.execute_gate("--root",dirname)
        self.assertEqual(result.returncode,1)
        self.assertFalse(json.loads(result.stdout)["candidate_source_safety"])


if __name__=="__main__":
    unittest.main()
