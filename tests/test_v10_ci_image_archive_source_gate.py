"""Independent static CI fail-closed image portability/never-v9-latest gate."""
from pathlib import Path
import re
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_SOURCE=(_ROOT/"ci/v10_offline_image_archive_gate.py").read_text()
_TEST=(_ROOT/"tests/test_v10_ci_offline_image_archive_gate.py").read_text()
_IMAGE=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalOfflineImageArchivePortabilityGate(unittest.TestCase):
    def test_exact_37_host_archive_tests_mandatory(self):
        self.assertEqual(_TEST.count("    def test_"),37)
        self.assertIn("test_v10_ci_offline_image_archive_gate.py -v",_CI)

    def test_original_git_source_sha_bound_in_docker_config(self):
        self.assertIn("ARG SOURCE_SHA",_IMAGE)
        self.assertIn('org.opencontainers.image.revision="'+'$'+'{SOURCE_SHA}"',_IMAGE)
        self.assertIn('--build-arg "SOURCE_SHA=$(git rev-parse --verify HEAD)"',_CI)
        self.assertIn('labels.get("org.opencontainers.image.revision")',_SOURCE)
        self.assertIn("ARG CANDIDATE_VERSION",_IMAGE)
        self.assertIn('--build-arg "CANDIDATE_VERSION=$(cat V10_CANDIDATE_VERSION)"',_CI)
        self.assertIn('--expected-candidate-version "$(cat V10_CANDIDATE_VERSION)"',_CI)
        self.assertEqual((_ROOT/"V10_CANDIDATE_VERSION").read_bytes(),b"10.0.0-beta.1\n")
        self.assertEqual((_ROOT/"VERSION").read_text().split(".")[0],"9")

    def test_archive_sha_external_to_docker_and_nonexecutable_precheck(self):
        self.assertIn("expected_archive_sha256",_SOURCE)
        self.assertIn('with path.open("rb") as stream:',_SOURCE)
        self.assertIn('tarfile.open(archive,mode="r:")',_SOURCE)
        self.assertNotIn("tar.extract(",_SOURCE)
        self.assertNotIn("tar.extractall(",_SOURCE)
        self.assertNotIn("subprocess.",_SOURCE)
        self.assertNotIn("socket.",_SOURCE)

    def test_real_image_is_removed_then_reloaded_before_existing_ci_suite(self):
        self.assertIn('docker save --output "$ARCHIVE" "$IMAGE"',_CI)
        self.assertIn('docker image rm "$IMAGE"',_CI)
        self.assertIn('docker load --input "$ARCHIVE"',_CI)
        self.assertIn('test "$BEFORE" = "$AFTER"',_CI)
        self.assertLess(_CI.index('docker load --input "$ARCHIVE"'),
                        _CI.index('name: Deny implicit startup'))

    def test_never_advertise_v9_latest_or_v10_production(self):
        self.assertIn('com.postmaster.runtime.distribution="NO-AUTO-UPDATE"',_IMAGE)
        self.assertIn('com.postmaster.runtime.cutover="DENIED"',_IMAGE)
        self.assertIn('"release_feed_isolated_from_v9":False',_SOURCE)
        self.assertIn('"upstream_publisher_signature_verified":False',_SOURCE)
        self.assertIn('"live_cutover_authorized":False',_SOURCE)
        self.assertIsNone(re.search(r"(?m)^[ \t]*docker[ \t]+push\b",_CI))
        self.assertIsNone(re.search(r"(?m)^[ \t]*docker[ \t]+login\b",_CI))

    def test_baked_credentials_and_ambient_optin_deny(self):
        for phrase in (
            "MAIL_PASSWORD","CF_ACCESS_CLIENT_SECRET","SMTP_HOST",
            "POSTMASTER_V10_DEV_ONLY","DOCKER_HOST",
            'runtime.get("ExposedPorts")',
            'runtime.get("Volumes")',
        ):
            self.assertIn(phrase,_SOURCE)
        self.assertIn("test_dev_only_opt_in_baked_into_image_denied",_TEST)

    def test_archive_paths_layers_duplicates_and_single_tag_checked(self):
        for phrase in (
            "_member_name(member.name)",
            "if name in names:",
            "member.isfile() or member.isdir()",
            'item.get("RepoTags")!=[expected_tag]',
            'len(set(item["Layers"]))',
            'type(rootfs.get("diff_ids")) is not list',
        ):
            self.assertIn(phrase,_SOURCE)

    def test_reimport_cannot_publish_or_mount_any_v9_volume(self):
        self.assertIn("Original v10 source-pinned Docker-save image verified",_CI)
        self.assertIn('rm -f "$ARCHIVE"',_CI)
        self.assertIsNone(re.search(r"(?m)^[ \t]*docker[ \t]+push\b",_CI))
        self.assertNotIn("docker run --privileged",_CI)
        self.assertNotIn("--network=host",_CI)


if __name__=="__main__":
    unittest.main()
