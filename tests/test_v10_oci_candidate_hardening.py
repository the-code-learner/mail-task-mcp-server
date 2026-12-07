"""v10 candidate OCI must be opt-in, synthetic, nonroot and never v9 updater.

This is static safety inspection, not proof the Docker image actually builds
or a released v10 plugin isolation deployment is fully secured.
"""
from pathlib import Path
import unittest


class V10CandidateDeploymentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=Path(__file__).parents[1]
        cls.compose=(cls.root/"docker/v10-candidate.compose.yaml").read_text()
        cls.docker=(cls.root/"docker/Dockerfile.v10.candidate").read_text()
        cls.smoke=(cls.root/"scripts/v10_container_mcp_smoke.py").read_text()

    def test_requires_explicit_development_profile_and_no_legacy_volume(self):
        for phrase in (
            "schema_version: 2","status: development-only-not-releasable",
            "profiles: [v10-candidate-only]","pull_policy: never",
            "migration_performed: false","public_registry_publish: false",
        ):
            self.assertIn(phrase,self.compose)
        for forbidden in ("mcp_data:", "mcp_code:","/var/run/docker.sock",
                          "POSTMASTER_VERSION", "latest", "ghcr.io/"):
            self.assertNotIn(forbidden,self.compose)

    def test_only_disposable_nonroot_runtime_no_real_mail(self):
        for expected in (
            "read_only: true","user: '10001:10001'",
            "cap_drop: [ALL]","no-new-privileges:true",
            "pids_limit: 64", "mem_limit: 1024m",
            "tmpfs:", "127.0.0.1:18887:8000",
            "ENABLE_SEND: 'false'","v10-ci@example.invalid",
            "imap.example.invalid","smtp.example.invalid",
        ):
            self.assertIn(expected,self.compose,expected)
        self.assertNotIn("POSTMASTER_V10_RUNNER_BIN",self.compose)
        self.assertNotIn("privileged: true",self.compose)

    def test_development_image_embeds_source_without_runtime_github_download(self):
        for expected in (
            "FROM python:3.12-slim-bookworm",
            "COPY src/ ./src/","COPY VERSION ./VERSION",
            "USER 10001:10001", "python -m compileall",
        ):
            self.assertIn(expected,self.docker)
        self.assertNotIn("git clone",self.docker)
        self.assertNotIn("curl",self.docker)
        self.assertIn("security blocker #136",self.docker)

    def test_mcp_smoke_has_read_only_build_status_only(self):
        for expected in ('"initialize"','"tools/list"','"tools/call"',
                         '"build_status"', "127.0.0.1:18887"):
            self.assertIn(expected,self.smoke)
        self.assertNotIn('"send_email"',self.smoke)
        self.assertNotIn('"execute_task"',self.smoke)


if __name__=="__main__":
    unittest.main()
