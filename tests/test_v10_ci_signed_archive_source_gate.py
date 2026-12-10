"""Independent stdlib source guard for signed original OCI byte pairing.

No Docker, cryptography, network, user machine, release or live migration.
"""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


class OriginalSignedArchivePairWiringSourceGate(unittest.TestCase):
    def read(self,path):
        return (ROOT/path).read_text(encoding="utf-8")

    def test_real_archive_primary_leaf_digest_is_exported_from_audited_bytes(self):
        src=self.read("ci/v10_offline_image_archive_gate.py")
        self.assertIn('"actual_oci_image_manifest_sha256":(',src)
        self.assertIn('located[0].rsplit("/",1)[1] if is_modern else None',src)

    def test_attestation_requires_actual_archive_audit_and_ed25519_verifier(self):
        src=self.read("ci/v10_signed_image_archive_binding.py")
        self.assertIn("verify_original_v10_independent_signed_release(",src)
        self.assertIn("audit_original_offline_image_archive(",src)
        self.assertIn('expected_archive_sha256=signed["archive_sha256"]',src)
        self.assertIn('expected_source_sha=expected_original_source_sha',src)
        self.assertIn('signed["image_ref"].split("@sha256:",1)[1]',src)
        self.assertIn("hmac.compare_digest(",src)

    def test_no_docker_or_network_in_pair_verification(self):
        src=self.read("ci/v10_signed_image_archive_binding.py")
        for forbidden in ("subprocess.","docker run","docker load","requests.",
                          "urllib.request","smtplib.","socket.connect("):
            self.assertNotIn(forbidden,src)

    def test_actual_compiled_docker_save_tar_is_signed_and_verified_before_import(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        paired=ci.index('PYTHONPATH=ci:src python - "$ARCHIVE" "$DIGEST" "$SOURCE" "$RECEIPT"')
        imported=ci.index('docker load --input "$ARCHIVE"')
        self.assertLess(paired,imported)
        self.assertIn("grep -E '^(cryptography|cffi|pycparser)==' ci/v10-python-linux-cp312.lock",ci)
        self.assertIn('test "$(wc -l < /tmp/v10-oci-ephemeral-cryptography.lock)" -eq 3',ci)
        self.assertIn('Ed25519PrivateKey.generate()',ci)
        self.assertIn('oci_sha256=oci_leaf,archive_sha256=digest',ci)
        self.assertIn('verify_original_v10_signed_archive_pair(',ci)
        self.assertIn('archive=archive,manifest_bytes=body',ci)
        self.assertIn('expected_original_source_sha=source,explicit_ci_only=True',ci)
        self.assertIn('"publisher_release_key_present":False',ci)

    def test_no_explicit_real_deployment_authorization(self):
        src=self.read("ci/v10_signed_image_archive_binding.py")
        self.assertIn('"production_ready":False',src)
        self.assertIn('"live_cutover_authorized":False',src)
        self.assertIn('"publisher_registry_provenance_verified":False',src)
        self.assertNotIn('"production_ready":True',src)

    def test_source_pinned_candidate_copies_original_audit_instead_of_mock(self):
        docker=self.read("ci/v10-python-runtime-candidate.Dockerfile")
        self.assertIn("ci/v10_offline_image_archive_gate.py",docker)
        self.assertIn("ci/v10_signed_image_archive_binding.py",docker)
        self.assertIn("USER 65532:65532",docker)

    def test_real_nonroot_boot_entrypoint_can_only_run_explicit_pair_suite(self):
        src=self.read("ci/v10_container_boot_probe.py")
        self.assertIn('["--ci-signed-oci-archive-pair"]',src)
        self.assertIn('"RealSignedImageArchivePairTests"',src)
        self.assertIn('run.testsRun==14',src)

    def test_original_oci_workflow_mandates_new_nonroot_pair_test(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn("v10_signed_image_archive_binding.py",ci)
        self.assertIn("test_v10_signed_image_archive_binding.py",ci)
        self.assertIn("--ci-signed-oci-archive-pair",ci)
        self.assertIn("real_ephemeral_signed_oci_archive_pair_cases",ci)
        self.assertIn("docker create --init",ci)
        self.assertIn(
            'install -m 0644 ci/v10_offline_image_archive_gate.py "$CTX/ci/v10_offline_image_archive_gate.py"',
            ci,
        )
        self.assertIn(
            'install -m 0644 ci/v10_signed_image_archive_binding.py "$CTX/ci/v10_signed_image_archive_binding.py"',
            ci,
        )
        self.assertIn(
            'cmp -s ci/v10_signed_image_archive_binding.py "$CTX/ci/v10_signed_image_archive_binding.py"',
            ci,
        )


if __name__=="__main__":
    unittest.main()
