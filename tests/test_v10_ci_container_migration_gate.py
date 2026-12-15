"""Security contract for offline fresh-v10 and original v9 upgrade OCI rehearsal."""
from __future__ import annotations

from pathlib import Path
import ast
import unittest

from v10_container_migration_probe import (
    _ORIGINAL_V9_TO_V10_MODULES,_MIN_CASES,_MODULE_CASES,
)
from v10_ci_python_base_pin import audit_original_python_base_pin

_ROOT=Path(__file__).resolve().parents[1]
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_MIGRATION=(_ROOT/"ci/v10_container_migration_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_WORKFLOW=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()


class ImmutableOCISyntheticMigrationContract(unittest.TestCase):
    def test_existing_original_application_test_implementations_exist(self):
        for module in _ORIGINAL_V9_TO_V10_MODULES:
            with self.subTest(module=module):
                self.assertTrue((_ROOT/"tests"/(module+".py")).is_file())

    def test_eight_first_party_unittest_modules_cover_actual_original_state(self):
        self.assertEqual(len(_ORIGINAL_V9_TO_V10_MODULES),8)
        self.assertEqual(_MIN_CASES,74)
        self.assertEqual(set(_MODULE_CASES),set(_ORIGINAL_V9_TO_V10_MODULES))
        self.assertEqual(_MODULE_CASES["test_v10_original_db_secret_inventory_gate"],27)
        self.assertEqual(sum(_MODULE_CASES.values()),_MIN_CASES)
        # Catch stale counts before the long OCI build without importing
        # legacy runtime modules. The real container still verifies class
        # ownership, actual unittest counts, execution and absence of skips.
        for module,expected_count in _MODULE_CASES.items():
            with self.subTest(module=module):
                tree=ast.parse((_ROOT/"tests"/(module+".py")).read_text())
                methods=[method.name for cls in tree.body if isinstance(cls,ast.ClassDef)
                    for method in cls.body if isinstance(method,(ast.FunctionDef,ast.AsyncFunctionDef))
                    and method.name.startswith("test_")]
                self.assertEqual(len(methods),expected_count)
                self.assertEqual(len(set(methods)),expected_count)
        for expected in (
            "test_v10_full_real_app_upgrade_pipeline",
            "test_v10_real_v9_services_roundtrip",
            "test_v10_state_transition",
            "test_v10_v9_restore_rehearsal",
            "test_v10_legacy_v7_v8_app_migrations",
            "test_v10_scheduled_mail_cutover_audit",
            "test_v10_install_preflight",
            "test_v10_original_db_secret_inventory_gate",
        ):
            self.assertIn(expected,_ORIGINAL_V9_TO_V10_MODULES)

    def test_original_migration_runner_cannot_select_unreviewed_tests(self):
        self.assertIn('module=importlib.import_module(name)',_MIGRATION)
        self.assertIn("loader.loadTestsFromTestCase(local_classes[0])",_MIGRATION)
        self.assertIn("obj.__module__==name",_MIGRATION)
        self.assertIn("len(local_classes)!=1",_MIGRATION)
        self.assertIn("total != sum(counts.values())",_MIGRATION)
        self.assertIn("result.testsRun!=total",_MIGRATION)
        self.assertIn("or result.skipped",_MIGRATION)
        self.assertIn("failfast=True",_MIGRATION)
        self.assertNotIn("eval(",_MIGRATION)
        self.assertNotIn("subprocess.Popen(",_MIGRATION)

    def test_test_only_entrypoint_rejects_all_unreviewed_runtime_modes(self):
        self.assertIn('["--ci-synthetic-smoke"],["--ci-synthetic-migration"],["--ci-supervised-services"],["--ci-supervised-kernel"]',_BOOT)
        self.assertIn('os.getenv("POSTMASTER_V10_DEV_ONLY")=="1"',_BOOT)
        self.assertIn('"postmaster.runtime" not in sys.modules',_BOOT)
        self.assertIn('not Path("/data").exists()',_BOOT)
        self.assertIn('socket.if_nameindex()',_BOOT)
        self.assertNotIn('uvicorn.run(',_BOOT)
        self.assertNotIn('smtplib.SMTP(',_BOOT)
        self.assertNotIn('imaplib.IMAP4(',_BOOT)

    def test_runtime_dockerfile_contains_source_pinned_offline_stage_code(self):
        self.assertIn("COPY --chown=65532:65532 scripts/",_DOCKER)
        self.assertIn("v10_container_migration_probe.py",_DOCKER)
        self.assertIn("PYTHONPATH=/opt/postmaster/operator:/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci",_DOCKER)
        self.assertIn("COPY --chown=65532:65532 operator/ /opt/postmaster/operator/",_DOCKER)
        self.assertIn("PACKAGED_OWNER_MODULES",_WORKFLOW)
        self.assertIn("USER 65532:65532",_DOCKER)
        self.assertNotIn("scripts/start.sh",_DOCKER)
        self.assertNotIn("EXPOSE",_DOCKER)
        self.assertNotIn("apt-get",_DOCKER)

    def test_fresh_migration_gate_reports_explicitly_unproven_live_state(self):
        for denied in (
            '"legacy_upgrade_includes_real_operator_volume":False',
            '"external_portainer_secrets_verified":False',
            '"full_v10_daemon_operational":False',
            '"real_user_v9_data_migrated":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(denied,_MIGRATION)

    def test_migration_must_run_in_separate_nonroot_networkless_readonly_container(self):
        for required in (
            "--ci-synthetic-migration",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs /tmp:rw,nosuid,nodev",
            "--env POSTMASTER_V10_DEV_ONLY=1",
            "docker create --init",
            "HostConfig.NetworkMode",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Init",
        ):
            self.assertIn(required,_WORKFLOW)
        for forbidden in ("docker push postmaster", "docker login --username",
                          "docker run --privileged", "--network=host"):
            self.assertNotIn(forbidden,_WORKFLOW)

    def test_original_base_digest_remains_pinned_and_prod_forbidden(self):
        original=audit_original_python_base_pin(
            (_ROOT/"ci/v10-python312-trixie-amd64-base.pin.json").read_bytes(),
            explicit_development_opt_in=True)
        self.assertTrue(original["base_digest_pinned"])
        self.assertFalse(original["production_ready"])
        self.assertFalse(original["live_cutover_authorized"])


if __name__=="__main__":
    unittest.main()
