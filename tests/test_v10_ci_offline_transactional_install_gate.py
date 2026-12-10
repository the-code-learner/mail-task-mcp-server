"""Source contract: original v10 one-use offline install/restore controller."""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OfflineTransactionalOriginalSourceGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_controller_reuses_real_original_staging_and_restore_sources(self):
        src=self.read("scripts/v10_offline_transactional_candidate_controller.py")
        for marker in ("_validate_backup",
                       "prepare_fresh", "stage_verified_upgrade",
                       "verify_fresh", "verify_upgrade_stage",
                       "rehearse_v9_restore", "verify_v9_restore_rehearsal"):
            self.assertIn(marker,src)

    def test_host_preflight_rejects_live_provider_and_root_docker_v9_volume(self):
        src=self.read("scripts/v10_offline_transactional_candidate_controller.py")
        for marker in ('os.geteuid() == 0',
                       'os.getenv("POSTMASTER_V10_DEV_ONLY") != "1"',
                       'os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"',
                       'Path("/data").exists()',
                       'Path("/var/run/docker.sock").exists()',
                       '"SMTP_HOST", "IMAP_HOST", "MAIL_PASSWORD", "MAIL_EMAIL"',
                       'socket.if_nameindex()} != {"lo"}'):
            self.assertIn(marker,src)

    def test_one_winner_original_kernel_mkdir_with_no_resume_or_delete(self):
        src=self.read("scripts/v10_offline_transactional_candidate_controller.py")
        self.assertIn("job.mkdir(mode=0o700)",src)
        self.assertIn("except FileExistsError:",src)
        self.assertNotIn("shutil.rmtree(",src)
        self.assertNotIn("os.replace(",src)
        self.assertNotIn("docker ",src)
        self.assertNotIn("Portainer",src.split("def begin_offline_transaction",1)[1])

    def test_fsynced_exclusive_journal_and_no_symlink_trust(self):
        src=self.read("scripts/v10_offline_transactional_candidate_controller.py")
        for marker in (
            "os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW",
            "os.O_RDONLY | os.O_NOFOLLOW",
            "os.fsync(stream.fileno())",
            "_sync_directory(path.parent)",
            "stat.S_IMODE(meta.st_mode) != 0o600",
            "if key in obj:",
        ):
            self.assertIn(marker,src)

    def test_restore_completed_before_immutable_verified_receipt_and_source_readback(self):
        src=self.read("scripts/v10_offline_transactional_candidate_controller.py")
        section=src.split("def begin_offline_transaction(",1)[1].split(
            "def verify_offline_transaction(",1
        )[0]
        self.assertLess(section.index("stage = _fresh_or_upgrade_stage("),
                        section.index("result = rehearse_v9_restore("))
        self.assertLess(section.index("result = rehearse_v9_restore("),
                        section.index("receipt = _verified_receipt("))
        self.assertLess(section.index("receipt = _verified_receipt("),
                        section.index("_write_once(job / _DONE, receipt)"))
        self.assertIn('_read_once(job / _DONE) != receipt',src)

    def test_never_authorizes_live_upgrade_or_smtp(self):
        src=self.read("scripts/v10_offline_transactional_candidate_controller.py")
        for marker in (
            '"live_v9_volume_or_portainer_modified": False',
            '"original_smtp_or_scheduler_workers_launched": False',
            '"full_v10_daemon_operational": False',
            '"production_ready": False',
            '"live_cutover_authorized": False',
        ):
            self.assertIn(marker,src)

    def test_fifteen_original_integrations_include_real_sigkill_and_two_os_writers(self):
        src=self.read("tests/test_v10_actual_original_offline_transactional_install.py")
        self.assertEqual(src.count("    def test_"),15)
        for marker in (
            "InstallPathsPreserveAllState",
            "begin_offline_transaction(",
            "verify_offline_transaction(",
            "os.kill(os.getpid(),signal.SIGKILL)",
            "self.assertEqual(proc.wait(timeout=15),-signal.SIGKILL)",
            "a=subprocess.Popen(params",
            "b=subprocess.Popen(params",
            '["CLAIMED","DENIED"]',
            'self.verify_original_untouched()',
        ):
            self.assertIn(marker,src)

    def test_original_reimported_oci_requires_15_zero_skip_original_data_cases(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        boot=self.read("ci/v10_container_boot_probe.py")
        self.assertIn('["--ci-original-offline-transaction"]',boot)
        self.assertIn("RealOriginalOfflineTransactionalInstallTests",boot)
        self.assertIn("run.testsRun==15",boot)
        self.assertIn("and not run.skipped and not run.expectedFailures",boot)
        self.assertIn('--ci-original-offline-transaction',ci)
        self.assertIn('original_offline_transaction_cases',ci)
        self.assertIn('docker load --input "$ARCHIVE"',ci)

    def test_docker_mandates_nonroot_readonly_no_network_or_mount_or_host_ports(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        start=ci.index("      - name: REAL original offline transactional first-install")
        end=ci.index("      - name:",start+12)
        segment=ci[start:end]
        for marker in (
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs /tmp:rw,nosuid,nodev",
            "HostConfig.NetworkMode",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Privileged",
            "HostConfig.Binds",
            "json .Mounts",
            "HostConfig.PortBindings",
            'production_ready"] is False',
            'live_cutover_authorized"] is False',
        ):
            self.assertIn(marker,segment)


if __name__=="__main__":
    unittest.main()
