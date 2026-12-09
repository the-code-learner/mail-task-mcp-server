"""Dev-only source CI contractual gate: original v9 preservation across 5 OCI containers.

Does NOT run Docker or access any real operator data from static unit job;
the second GitHub job must execute 5 real original separate containers sharing
only a newly created and immediately destroyed test-only Docker named volume.
"""
from __future__ import annotations

from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_PROBE=(_ROOT/"ci/v10_container_cross_restart_rehearsal.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class OriginalRealStoreCrossContainerContract(unittest.TestCase):
    def test_exact_five_original_disposable_persistent_phases(self):
        for phase in ("v9-seed","v10-stage","v9-reopen","stage-tamper","fresh"):
            self.assertIn('"'+phase+'"',_PROBE)
            self.assertIn("--ci-persistent-"+phase,_BOOT)
            self.assertIn("run_phase "+phase,_CI)

    def test_private_docker_volume_requires_mount_and_nonroot_owner(self):
        for required in (
            'Path("/mnt/postmaster-v10-fixture-state")',
            'Path("/proc/self/mountinfo")',
            'stat.S_IMODE(_STATE.stat().st_mode)!=0o700',
            'st.st_uid!=65532',
            'os.access(_STATE,os.W_OK)',
            'os.geteuid()!=65532',
            'socket.if_nameindex()',
            'Path("/data").exists()',
            'Path("/var/run/docker.sock").exists()',
        ):
            self.assertIn(required,_PROBE)

    def test_real_v9_store_fixture_not_synthetic_mock_backend(self):
        for required in (
            "CompleteOriginalStateToCandidateUpgrade",
            "fixture.setUp()",
            'original.data,_STATE/"source-data"',
            'original.code,_STATE/"source-code"',
            'original.backup,_STATE/"backup"',
            "original.account_key_hash",
            "original.delivery_token",
            "original.delivery_id",
            "original.pin",
        ):
            self.assertIn(required,_PROBE)

    def test_original_backup_pin_comes_from_outside_mutable_volume(self):
        for required in (
            'os.getenv("POSTMASTER_V10_CI_BACKUP_PIN","")',
            "hmac.compare_digest",
            "backup_manifest_sha256",
            'not _SHA.fullmatch(pin)',
            '_hash_file(_STATE/"backup/postmaster-v9-backup-manifest.json")',
            'verify_backup(_STATE/"backup")',
        ):
            self.assertIn(required,_PROBE)
        self.assertIn("PIN=",_CI)
        self.assertIn("--env POSTMASTER_V10_CI_BACKUP_PIN=",_CI)

    def test_full_original_code_data_key_directory_and_modes_rehashed(self):
        for text in (
            "os.walk(root,followlinks=False)",
            "stat.S_ISLNK(st.st_mode)",
            "stat.S_IMODE(st.st_mode)",
            '"source_data_sha256"',
            '"source_code_sha256"',
            '"original_account_key_sha256"',
            'customer original file',
            "original_tracking_token",
        ):
            self.assertIn(text,_PROBE)

    def test_upgrade_calls_actual_original_complete_preflight_and_rollback(self):
        for text in (
            "stage_verified_upgrade(",
            "rehearse_v9_restore(",
            "preflight_upgrade(",
            "verify_upgrade_stage(",
            "verify_v9_restore_rehearsal(",
            'result.get("sqlite_databases")!=4',
            'result.get("decrypted_account_tokens")!=2',
            'result.get("preserved_pending_scheduled_mail_count")!=1',
            'result.get("offline_v9_rollback_rehearsal_verified") is not True',
        ):
            self.assertIn(text,_PROBE)

    def test_separate_new_container_reopens_actual_original_app_stores(self):
        for text in (
            "from test_v10_real_v9_services_roundtrip import _no_network,_build_stores",
            "with _no_network():",
            "accounts.get_account(",
            "files.get_info(",
            "files.read_base64(",
            "analytics.get_delivery(",
            "analytics.get_campaign(",
            "scheduler.get_job(",
            'job["status"]!="scheduled"',
            'scheduler.status()["autonomous_execution"]',
        ):
            self.assertIn(text,_PROBE)

    def test_changed_staged_blob_must_fail_entire_upgrade_and_keep_restore(self):
        for text in (
            'blob.write_bytes(b"test-only-corruption-not-a-real-file")',
            "except (V10StageDenied,V10DataAuditDenied,MigrationSafetyError)",
            'if not rejected:',
            "verify_v9_restore_rehearsal(",
            "original_source_data_and_backup_unchanged_after_tamper",
        ):
            self.assertIn(text,_PROBE)

    def test_fresh_install_is_real_and_denies_phantom_legacy_mail(self):
        for text in (
            "prepared=prepare_fresh(",
            "checked=preflight_fresh(",
            'checked.get("installation_origin")!="fresh"',
            '(fresh/"data/mail_accounts.key").exists()',
            "no_phantom_legacy_crypto_keys_or_mail_accounts",
        ):
            self.assertIn(text,_PROBE)

    def test_image_stages_original_source_and_rootless_mountpoint(self):
        for text in (
            "v10_container_cross_restart_rehearsal.py",
            "install -d -o 65532 -g 65532 -m 0700 /mnt/postmaster-v10-fixture-state",
            "USER 65532:65532",
        ):
            self.assertIn(text,_DOCKER)

    def test_workflow_creates_once_and_removes_only_its_ephemeral_named_volume(self):
        for text in (
            "docker volume create",
            "docker volume rm",
            '--mount "type=volume',
            "HostConfig.Binds",
            "Mounts",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1",
        ):
            self.assertIn(text,_CI)

    def test_production_and_customer_v9_cannot_be_authorized_by_synthetic_fixture(self):
        for field in (
            '"actual_customer_v9_data_loaded":False',
            '"external_portainer_secrets_verified":False',
            '"full_v10_daemon_operational":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
            '"read_only_original_v9_installation_untouched":True',
        ):
            self.assertIn(field,_PROBE)
        for forbidden in (
            "docker run ","docker exec ","docker push ",
            "uvicorn.run(","smtplib.SMTP(","imaplib.IMAP4(",
            "subprocess.Popen(","os.system(","/var/lib/docker/volumes/",
        ):
            self.assertNotIn(forbidden,_PROBE)


if __name__=="__main__":
    unittest.main()
