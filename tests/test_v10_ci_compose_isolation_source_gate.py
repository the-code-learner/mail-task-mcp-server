"""Independent static source guard for first real disposable Compose OCI boot."""
from pathlib import Path
import re
import unittest

_ROOT=Path(__file__).resolve().parents[1]
_COMPOSE=(_ROOT/"ci/v10-offline-operator-compose-smoke.yml").read_text()
_AUDIT=(_ROOT/"scripts/v10_ci_compose_isolation_audit.py").read_text()
_TEST=(_ROOT/"tests/test_v10_ci_compose_isolation_audit.py").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()


class OriginalRealIsolatedComposeFirstBootSourceGate(unittest.TestCase):
    def test_exact_35_adversarial_source_independent_compose_cases(self):
        self.assertEqual(_TEST.count("    def test_"),35)
        self.assertIn("test_v10_ci_compose_isolation_audit.py -v",_CI)

    def test_actual_compose_source_selects_only_reimported_local_ci_image(self):
        self.assertIn("image: postmaster-v10-local-ci-only:smoke",_COMPOSE)
        self.assertIn("pull_policy: never",_COMPOSE)
        self.assertIn("--ci-supervised-services",_COMPOSE)
        self.assertNotIn("image: postmaster-mcp:latest",_COMPOSE)

    def test_actual_compose_network_and_linux_privilege_fences(self):
        for val in (
            'user: "65532:65532"',
            "read_only: true",
            'network_mode: "none"',
            "- ALL","- no-new-privileges:true",
            "restart: \"no\"",
            "init: true",
        ):
            self.assertIn(val,_COMPOSE)
        self.assertIsNone(re.search(r"(?m)^\s+ports:",_COMPOSE))
        self.assertIsNone(re.search(r"(?m)^\s+volumes:",_COMPOSE))

    def test_audit_denies_all_host_volumes_and_ports_after_real_compose_parsing(self):
        self.assertIn('"ports","expose","volumes","volumes_from","mounts"',_AUDIT)
        self.assertIn('"build","entrypoint","privileged"',_AUDIT)
        self.assertIn('"network_mode")!="none"',_AUDIT)
        self.assertIn('"environment")!={"POSTMASTER_V10_DEV_ONLY":"1"}',_AUDIT)
        self.assertIn('if forbidden in svc:',_AUDIT)

    def test_real_compose_service_created_only_after_explicit_source_audit(self):
        self.assertIn('config --format json >"$CONFIG"',_CI)
        self.assertIn("python scripts/v10_ci_compose_isolation_audit.py",_CI)
        self.assertIn('create --no-build original-offline-core',_CI)
        self.assertLess(_CI.index("python scripts/v10_ci_compose_isolation_audit.py"),
                        _CI.index("create --no-build original-offline-core"))
        self.assertLess(_CI.index('docker load --input "$ARCHIVE"'),
                        _CI.index('name: REAL Docker Compose isolated v10 first boot'))

    def test_real_docker_inspect_before_launch_and_deterministic_teardown(self):
        for val in (
            "HostConfig.NetworkMode","HostConfig.ReadonlyRootfs",
            "HostConfig.PortBindings","HostConfig.Binds",
            "docker wait", "docker logs",
            "down --remove-orphans",
        ):
            self.assertIn(val,_CI)
        self.assertLess(_CI.index("HostConfig.PortBindings"),
                        _CI.index('start original-offline-core'))

    def test_original_supervised_eight_service_process_not_dummy_server(self):
        self.assertIn('["--ci-supervised-services"]',_BOOT)
        self.assertIn("run_original_eight_service_supervision()",_BOOT)
        self.assertIn('row["original_service_count"]==8',_CI)
        self.assertIn('row["isolated_child_processes"]==3',_CI)

    def test_auditor_never_runs_docker_or_touches_original_user_machine(self):
        for forbidden in ("subprocess.","os.system(", "docker run ",
                          "docker pull ","gh release create"):
            self.assertNotIn(forbidden,_AUDIT)
        self.assertIn('"fresh_install_operational":False',_AUDIT)
        self.assertIn('"live_cutover_authorized":False',_AUDIT)
        self.assertIn('"production_ready":False',_AUDIT)


if __name__=="__main__":
    unittest.main()
