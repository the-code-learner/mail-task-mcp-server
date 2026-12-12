"""Host-only source contract for real original v9 migration OS crash CI."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


class OriginalMigrationSIGKILLWiringContract(unittest.TestCase):
    def read(self,name):
        return (ROOT/name).read_text(encoding="utf-8")

    def test_existing_original_upgrade_and_rollback_are_invoked_not_mocks(self):
        src=self.read("tests/test_v10_actual_migration_crash_no_loss.py")
        for marker in (
            "InstallPathsPreserveAllState",
            "transition.stage_verified_upgrade(",
            "transition.verify_upgrade_stage(",
            "restore.rehearse_v9_restore(",
            "restore.verify_v9_restore_rehearsal(",
            "verify_backup(self.backup)",
            "inventory({",
        ):
            self.assertIn(marker,src)

    def test_real_os_sigkill_and_fork_not_simulated(self):
        src=self.read("tests/test_v10_actual_migration_crash_no_loss.py")
        self.assertIn("pid=os.fork()",src)
        self.assertIn("signal.SIGKILL",src)
        self.assertIn("os.waitpid(pid,os.WNOHANG)",src)
        self.assertIn("os.WIFSIGNALED(state)",src)
        self.assertIn("os.WTERMSIG(state)",src)
        self.assertIn("self.assertEqual(sorted(outcomes)",src)
        self.assertIn("test_fresh_mkdir_claim_race_denies",src)
        self.assertIn("test_upgrade_mkdir_claim_race_denies",src)
        self.assertIn("test_rollback_mkdir_claim_race_denies",src)
        self.assertIn('if Path(args[1])==dest/"data"/transition.CODE_ARCHIVE:',src)
        self.assertIn('if Path(args[1])==dest/"data":',src)

    def test_real_kill_tests_cannot_be_skipped(self):
        src=self.read("tests/test_v10_actual_migration_crash_no_loss.py")
        self.assertIn('self.fail("real Linux fork is mandatory, never skip")',src)
        self.assertNotIn("self.skipTest(",src)
        self.assertEqual(src.count("    def test_"),8)

    def test_crashed_fresh_and_upgrade_markers_fail_closed(self):
        src=self.read("scripts/v10_state_transition.py")
        self.assertIn("def _read_private_stage_intent(",src)
        self.assertIn('values = _read_private_stage_intent(data / MARKER)',src)
        self.assertIn('record = _read_private_stage_intent(data / MARKER)',src)
        self.assertIn('preferences = _read_private_stage_intent(data / PREFERENCES)',src)
        self.assertIn("not 1 <= meta.st_size <= 8192",src)
        self.assertIn("stat.S_IMODE(meta.st_mode) != 0o600",src)
        self.assertIn("meta.st_nlink != 1",src)
        # New marker reader uses a pinned nofollow FD. A source rewrite
        # must preserve the older fail-closed crash behavior and the
        # stronger inode/mtime/ctime checks, rather than a string-only
        # public-mode bitmask test.
        self.assertIn("os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW",src)
        self.assertIn("identity(opened) != identity(meta)",src)
        self.assertIn("identity(path.lstat()) != identity(opened)",src)
        self.assertIn('fresh destination already claimed',src)
        self.assertIn('upgrade destination already claimed',src)
        restored=self.read("scripts/v10_v9_restore_rehearsal.py")
        self.assertIn('v9 rollback rehearsal target already claimed',restored)

    def test_ci_runner_guard_mandates_exact_original_five_test_execution(self):
        src=self.read("ci/v10_container_boot_probe.py")
        self.assertIn('["--ci-migration-os-kill-fence"]',src)
        self.assertIn('"RealOriginalMigrationSIGKILLRecoveryTests"',src)
        self.assertIn("run.testsRun==8",src)
        self.assertIn('"live_cutover_authorized":False',src)

    def test_main_original_full_oci_image_workflow_mandates_kernel_crash_suite(self):
        src=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn("test_v10_actual_migration_crash_no_loss.py",src)
        self.assertIn("--ci-migration-os-kill-fence",src)
        self.assertIn("real_linux_kill_and_race_cases",src)
        self.assertIn('docker create --init',src)
        self.assertIn('docker load --input "$ARCHIVE"',src)

    def test_no_operator_or_production_install_call_in_crash_suite(self):
        src=self.read("tests/test_v10_actual_migration_crash_no_loss.py")
        for forbidden in (
            "subprocess.Popen(", "docker run", "docker compose",
            "portainer.", "smtplib.SMTP(", "requests.post(",
            "live_cutover_authorized=True", "shutil.rmtree(",
        ):
            self.assertNotIn(forbidden,src)


if __name__=="__main__":
    unittest.main()
