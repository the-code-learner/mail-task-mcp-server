"""Host-source-only gate: original signed OCI FULL WAL persisted floor CI."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


class OriginalSignedOCIMonotonicLedgerSourceGate(unittest.TestCase):
    def read(self,name):
        return (ROOT/name).read_text(encoding="utf-8")

    def test_exact_original_full_oci_verification_before_state_mutation(self):
        src=self.read("ci/v10_monotonic_signed_oci_ledger.py")
        self.assertIn("verify_original_v10_signed_archive_pair(",src)
        self.assertLess(
            src.index("verify_original_v10_signed_archive_pair("),
            src.index("conn=sqlite3.connect("),
        )
        self.assertIn("expected_original_source_sha=expected_original_source_sha",src)

    def test_nonroot_root_path_and_database_file_mode_are_mandatory(self):
        src=self.read("ci/v10_monotonic_signed_oci_ledger.py")
        for marker in ('root.parent!=Path("/tmp")','stat.S_IMODE(mode.st_mode)!=0o700',
                       'os.O_NOFOLLOW,0o600','stat.S_IMODE(info.st_mode)!=0o600',
                       'allow_initialize_new_ledger is not True'):
            self.assertIn(marker,src)

    def test_original_sqlite_full_wal_immediate_transaction(self):
        src=self.read("ci/v10_monotonic_signed_oci_ledger.py")
        for marker in ('PRAGMA journal_mode=WAL','PRAGMA synchronous=FULL',
                       'PRAGMA integrity_check','BEGIN IMMEDIATE',
                       'conn.commit()','conn.rollback()'):
            self.assertIn(marker,src)

    def test_host_only_hmac_binding_version_sequence_and_signer(self):
        src=self.read("ci/v10_monotonic_signed_oci_ledger.py")
        for marker in ('hmac.new(','owner_policy.public_ed25519_key',
                       'row[1]<=historical[1]','_ordered_version(row[2])',
                       'host_seal_key','type(host_seal_key) is not bytes'):
            self.assertIn(marker,src)
        self.assertNotIn('private_signing_key',src)

    def test_real_ephemeral_durable_os_process_suite_has_16_cases(self):
        src=self.read("tests/test_v10_ci_monotonic_signed_oci_ledger.py")
        self.assertEqual(src.count("    def test_"),16)
        for marker in ('os.fork()','os.waitpid(pid,os.WNOHANG)',
                       'Ed25519PrivateKey.generate()',
                       'RealOfflineImageArchiveAdmissibilityTests',
                       'test_two_real_os_processes_same_signed_sequence_one_wins',
                       'test_real_child_exit_after_full_commit_is_durable_for_next_process'):
            self.assertIn(marker,src)

    def test_new_mode_copied_into_exact_minimal_original_docker_context(self):
        docker=self.read("ci/v10-python-runtime-candidate.Dockerfile")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn("ci/v10_monotonic_signed_oci_ledger.py",docker)
        self.assertIn(
            'install -m 0644 ci/v10_monotonic_signed_oci_ledger.py "$CTX/ci/v10_monotonic_signed_oci_ledger.py"',
            ci,
        )
        self.assertIn(
            'cmp -s ci/v10_monotonic_signed_oci_ledger.py "$CTX/ci/v10_monotonic_signed_oci_ledger.py"',
            ci,
        )
        self.assertIn("USER 65532:65532",docker)

    def test_real_reimported_oci_ci_requires_original_durable_floor_suite(self):
        boot=self.read("ci/v10_container_boot_probe.py")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('["--ci-signed-oci-monotonic-floor"]',boot)
        self.assertIn('"RealOriginalV10DurableMonotonicAdmissionTests"',boot)
        self.assertIn("run.testsRun==16",boot)
        self.assertIn("--ci-signed-oci-monotonic-floor",ci)
        self.assertIn("real_monotonic_signed_oci_cases",ci)
        self.assertIn('docker load --input "$ARCHIVE"',ci)
        self.assertIn('docker create --init',ci)


if __name__=="__main__":
    unittest.main()
