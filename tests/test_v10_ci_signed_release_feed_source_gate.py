"""Independent static CI requirement: real cryptography and source-locked OCI."""
from pathlib import Path
import re
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_SOURCE=(_ROOT/"src/postmaster/core_v10_signed_release_feed.py").read_text()
_TEST=(_ROOT/"tests/test_v10_core_signed_release_feed.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_WORKFLOW=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()


class V10IndependentRealSignedFeedSourceGate(unittest.TestCase):
    def test_exact_41_real_ed25519_crypto_cases_in_oci(self):
        self.assertEqual(_TEST.count("    def test_"),41)
        self.assertIn('"test_v10_core_signed_release_feed."',_BOOT)
        self.assertIn('"RealIndependentV10SignedDistributionFeedTests"',_BOOT)

    def test_real_original_source_locked_cryptography_verifier_not_hash_mock(self):
        self.assertIn("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey",_SOURCE)
        self.assertIn("public.verify(detached_signature,manifest_bytes)",_SOURCE)
        self.assertIn('metadata.version("cryptography")=="50.0.2"',_BOOT)
        self.assertIn("Ed25519PrivateKey.generate()",_TEST)

    def test_no_network_or_docker_or_installer_side_effects_in_verifier(self):
        for forbidden in (
            "urllib.","requests.","socket.","subprocess.","os.system(",
            "docker ","gh release create","git tag ","pip install",
        ):
            self.assertNotIn(forbidden,_SOURCE)

    def test_never_trust_self_certified_feed_or_private_key_from_manifest(self):
        self.assertIn("public_ed25519_key: bytes",_SOURCE)
        self.assertIn("set(payload)!=_REQUIRED",_SOURCE)
        self.assertNotIn("private_key",_SOURCE.lower())
        self.assertIn("test_extra_signing_key_embedded_in_manifest_denied",_TEST)

    def test_exact_separate_v10_feed_and_immutable_repo_digests(self):
        for token in (
            '_FEED_ID="postmaster-v10-oss-independent"',
            "image_repository.startswith",
            'stem=owner_policy.image_repository+"@sha256:"',
            'type(payload.get("sequence")) is not int',
            "hmac.compare_digest(manifest_bytes,canonical)",
        ):
            self.assertIn(token,_SOURCE)

    def test_live_deploy_and_signer_provenance_never_claimed(self):
        for token in (
            '"real_v10_feed_published":False',
            '"upstream_oci_publisher_attestation_verified":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(token,_SOURCE)
        self.assertIn("NO-AUTO-UPDATE",_DOCKER)

    def test_oci_boot_flag_explicit_development_only(self):
        self.assertIn('["--ci-signed-v10-distribution-feed"]',_BOOT)
        self.assertIn('os.getenv("POSTMASTER_V10_DEV_ONLY")=="1"',_BOOT)
        self.assertIn('--network=none --read-only --cap-drop=ALL',_WORKFLOW.replace("\\\n"," "))

    def test_mandatory_full_ci_runs_crypto_suite_after_reimported_image(self):
        self.assertIn("--ci-signed-v10-distribution-feed",_WORKFLOW)
        self.assertIn("real_ephemeral_ed25519_signed_feed_cases",_WORKFLOW)
        self.assertLess(_WORKFLOW.index('docker load --input "$ARCHIVE"'),
                        _WORKFLOW.index('name: VERIFY independent signed v10 feed'))

    def test_never_share_v9_live_release_feed_or_publish_from_ci(self):
        self.assertIn('"v9_legacy_github_releases_not_queried":True',_SOURCE)
        self.assertIn('"real_v10_feed_published":False',_SOURCE)
        self.assertNotIn("docker push postmaster",_WORKFLOW)
        self.assertIsNone(re.search(r"(?m)^[ \\t]*gh[ \\t]+release[ \\t]+create\\b",_WORKFLOW))


if __name__=="__main__":
    unittest.main()
