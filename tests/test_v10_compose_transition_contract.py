"""Version-gated v9 legacy and v10 primary Compose contracts.

The actual deployment switch is a single explicit v10 release operation.
Before v10, the primary YAML MUST remain byte-for-byte identical to the
legacy v9 bootstrap after removing only the legacy deprecation banner.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRIMARY = ROOT / "postmaster-mcp.yml"
LEGACY = ROOT / "postmaster-mcp-v9-legacy.yml"
CANDIDATE = ROOT / "postmaster-mcp-v10.candidate.yml"


def _v9_payload(text: str) -> str:
    lines = text.splitlines(keepends=True)
    index = 0
    while index < len(lines) and (lines[index].startswith("#") or not lines[index].strip()):
        index += 1
    return "".join(lines[index:])


class ComposeTransitionTests(unittest.TestCase):
    def test_exact_v9_bootstrap_preserved(self):
        old = LEGACY.read_text(encoding="utf-8")
        self.assertIn("DEPRECATED", old.splitlines()[0])
        self.assertIn("v9.x", old.splitlines()[0])
        if self._major() < 10:
            self.assertEqual(_v9_payload(old), PRIMARY.read_text(encoding="utf-8"))
        self.assertIn("POSTMASTER_VERSION: latest", old)
        self.assertIn("mcp_data:", old)
        self.assertIn("mcp_code:", old)
        self.assertNotIn("REPLACE_WITH_VERIFIED_IMAGE_DIGEST", old)

    @staticmethod
    def _major() -> int:
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        match = re.fullmatch(r"(\d+)\.\d+\.\d+(?:-beta\.\d+)?", version)
        if not match:
            raise AssertionError("Invalid version string")
        return int(match.group(1))

    def test_primary_yaml_is_v9_until_v10_is_really_released(self):
        text = PRIMARY.read_text(encoding="utf-8")
        if self._major() < 10:
            self.assertEqual(text, _v9_payload(LEGACY.read_text(encoding="utf-8")))
            self.assertIn("image: python:3.12-slim-bookworm", text)
        else:
            self.assertIn("x-postmaster-deployment:", text)
            self.assertIn("schema: 2", text)
            self.assertNotIn("python:3.12-slim-bookworm", text)
            self.assertNotIn("REPLACE_WITH", text)
            self.assertNotIn("OWNER/postmaster-mcp", text)
            self.assertNotIn("architecture-draft-not-for-production", text)

    def test_v9_publishers_must_not_release_v10_to_old_github_feed(self):
        stable = (ROOT / ".github/workflows/stable-release.yml").read_text(
            encoding="utf-8"
        )
        beta = (ROOT / ".github/workflows/beta-release.yml").read_text(
            encoding="utf-8"
        )
        # Real publisher uses fail-closed major-9 checks INSIDE both
        # release preparation and pre-publication policy. Do not retain
        # obsolete Bash/startwith assertions which silently stop testing.
        self.assertIn("version.split('.',1)[0] != '9'", stable)
        self.assertIn("Legacy v9 feed may publish major 9 only", stable)
        self.assertIn("is_stable=false", stable)
        self.assertIn('requested.split(".",1)[0] != "9"', beta)
        self.assertIn("Legacy v9 beta feed may publish major 9 only", beta)
        self.assertIn('test "$GITHUB_REF" = "refs/heads/main"', beta)

    def test_non_deployable_v10_candidate_cannot_be_mistaken_for_release(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        self.assertIn("NOT DEPLOYABLE", text)
        self.assertIn("x-postmaster-deployment:", text)
        self.assertIn("REPLACE_WITH_VERIFIED_IMAGE_DIGEST", text)
        self.assertIn("REPLACE_WITH_INSPECTED_ACTUAL_MCP_DATA_VOLUME_NAME", text)
        if self._major() >= 10:
            self.assertNotEqual(text, PRIMARY.read_text(encoding="utf-8"))


    def test_candidate_has_inert_default_profile_and_missing_entrypoints(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        self.assertEqual(text.count("profiles:"), 2)
        self.assertEqual(text.count("- v10-unreleased"), 1)
        self.assertEqual(text.count(
            "/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN"
        ), 2)
        self.assertEqual(text.count('restart: "no"'), 2)
        self.assertNotIn("restart: unless-stopped", text)

    def test_candidate_never_autocreates_original_or_destination_volumes(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        self.assertEqual(text.count("external: true"), 4)
        self.assertIn("REPLACE_WITH_INSPECTED_ACTUAL_MCP_CODE_VOLUME_NAME", text)
        self.assertIn("REPLACE_WITH_DISTINCT_NEW_V10_DATA_VOLUME_NAME", text)
        self.assertIn("REPLACE_WITH_DISTINCT_NEW_PLUGIN_VOLUME_NAME", text)
        self.assertIn("original-v9-data:", text)
        self.assertIn("original-v9-code:", text)
        self.assertIn("new-v10-data:", text)
        self.assertIn("plugin-private:", text)

    def test_original_data_and_code_are_ro_and_disjoint_from_new_data(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        for target in ("/original-v9-data", "/original-v9-code"):
            self.assertRegex(
                text,
                re.escape("target: " + target) + r"\n\s+read_only: true"
            )
        self.assertIn("target: /v10-data", text)
        self.assertIn("target: /plugin-private", text)
        self.assertNotIn("target: /data", text)

    def test_candidate_is_not_legacy_bootstrap_or_external_mail_service(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        for forbidden in (
            "POSTMASTER_VERSION", "python:3.12-slim-bookworm",
            "/var/run/docker.sock", "privileged: true", "ports:",
            "docker build", "smtp.example.com", "MAIL_PASSWORD",
            "whatsapp", "POSTMASTER_CHECK_UPDATES_ON_START",
        ):
            self.assertNotIn(forbidden, text.lower()
                if forbidden == "whatsapp" else text)
        self.assertNotIn("mcp_data:/data", text)
        self.assertNotIn("mcp_code:/opt/postmaster", text)

    def test_core_parent_owns_runner_child_and_brokered_plugin_storage(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        core = text.split("  core:\n", 1)[1].split("\n  offline-migration:", 1)[0]
        self.assertNotIn("  plugin-runner:\n", text)
        self.assertIn("runner_topology: core-owned-exact-kernel-child", text)
        self.assertIn("runner_exact_parent_pid_required_before_ingress: true", text)
        self.assertIn("separate_runner_docker_service_forbidden: true", text)
        self.assertIn("plugin_runner_sandbox_production_verified: false", text)
        for required in ("source: new-v10-data","source: plugin-private"):
            self.assertIn(required, core)
        for forbidden in (
            "source: original-v9-data", "source: original-v9-code",
            "/var/run/docker.sock",
        ):
            self.assertNotIn(forbidden, core)

    def test_candidate_explicitly_fences_readiness_and_release_channel(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        for marker in (
            "schema: 2", "production_ready: false",
            "live_cutover_authorized: false",
            "original_v9_must_remain_operational: true",
            "requires_operator_reviewed_backup_and_rollback: true",
            "core_release_channel: independently-signed-v10-only",
        ):
            self.assertIn(marker, text)

    def test_candidate_defaults_no_network_or_published_ports(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        self.assertEqual(text.count("network_mode: none"), 2)
        self.assertEqual(text.count("read_only: true"), 4)
        self.assertEqual(text.count("cap_drop: [ALL]"), 2)
        self.assertEqual(text.count("no-new-privileges:true"), 2)
        self.assertEqual(text.count("pull_policy: never"), 2)
        self.assertNotIn("ports:", text)
        self.assertNotIn("network_mode: host", text)


    def test_fresh_core_never_sees_original_v9_data_code_or_venv(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        core = text.split("  core:\n", 1)[1].split(
            "\n  offline-migration:", 1
        )[0]
        self.assertIn("source: new-v10-data", core)
        self.assertIn("source: plugin-private", core)
        self.assertNotIn("source: original-v9-data", core)
        self.assertNotIn("source: original-v9-code", core)
        self.assertNotIn("source: mcp_venv", core)
        self.assertNotIn("target: /original-v9-", core)

    def test_original_volumes_only_enter_explicit_one_shot_migration(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        migrator = text.split("  offline-migration:\n", 1)[1].split(
            "\nvolumes:", 1
        )[0]
        self.assertIn("- v10-offline-migration-unreleased", migrator)
        self.assertNotIn("- v10-unreleased\n", migrator)
        for old in ("original-v9-data","original-v9-code"):
            self.assertRegex(migrator,
                "source: "+old+r"\n\s+target: /"+old+r"\n\s+read_only: true")
        self.assertIn("source: new-v10-data", migrator)
        self.assertIn("restart: \"no\"", migrator)
        self.assertIn("/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN", migrator)

    def test_single_compose_supports_fresh_without_old_volume_mounts(self):
        text = CANDIDATE.read_text(encoding="utf-8")
        self.assertIn("fresh_install_requires_legacy_volumes: false", text)
        self.assertIn("legacy_migration_is_separate_one_shot_process: true", text)
        self.assertEqual(text.count("  offline-migration:"), 1)
        self.assertIn("x-postmaster-deployment:", text)


if __name__ == "__main__":
    unittest.main()
