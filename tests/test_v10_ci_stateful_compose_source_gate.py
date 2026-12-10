"""Source contract: real Docker Compose parse/5 process durable stage invocation."""
from pathlib import Path
import unittest

_ROOT=Path(__file__).resolve().parents[1]


class OriginalStatefulComposeWorkflowGate(unittest.TestCase):
    def read(self,name):
        return (_ROOT/name).read_text(encoding="utf-8")

    def test_exact_five_original_disposable_cross_container_modes(self):
        y=self.read("ci/v10-offline-stateful-operator-compose-rehearsal.yml")
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn("--ci-persistent-${POSTMASTER_V10_CI_PHASE",y)
        self.assertIn("run_phase v9-seed",ci)
        self.assertIn("run_phase v10-stage",ci)
        self.assertIn("run_phase v9-reopen",ci)
        self.assertIn("run_phase stage-tamper",ci)
        self.assertIn("run_phase fresh",ci)

    def test_volume_is_external_and_state_sole_mount(self):
        y=self.read("ci/v10-offline-stateful-operator-compose-rehearsal.yml")
        self.assertIn("external: true",y)
        self.assertIn("POSTMASTER_V10_CI_VOLUME",y)
        self.assertIn("target: /mnt/postmaster-v10-fixture-state",y)
        self.assertNotIn("type: bind",y)
        self.assertIn('network_mode: "none"',y)
        self.assertIn("read_only: true",y)
        self.assertIn("pull_policy: never",y)

    def test_normalized_compose_is_independently_audited_before_container_creation(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        start=ci.index("      - name: REAL Docker Compose original synthetic v9 durable backup")
        end=ci.index("      - name: Deny implicit startup when explicit developer opt-in is missing",start)
        ci=ci[start:end]
        phrase="docker compose -f \"$COMPOSE\" -p \"$PROJECT\" config --format json"
        audit="python scripts/v10_ci_stateful_compose_isolation_audit.py"
        create="docker compose -f \"$COMPOSE\" -p \"$PROJECT\" create --no-build"
        self.assertIn(phrase,ci)
        self.assertIn(audit,ci)
        self.assertIn(create,ci)
        self.assertLess(ci.index(phrase),ci.index(audit))
        self.assertLess(ci.index(audit),ci.index(create))

    def test_source_pinned_host_backup_digest_crosses_all_oci_compose_phases(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        for marker in ('POSTMASTER_V10_CI_BACKUP_PIN="$PIN"',
                       '--expected-original-backup-sha256 "$PIN"',
                       'original_backup_manifest_sha256'):
            self.assertIn(marker,ci)
        src=self.read("scripts/v10_ci_stateful_compose_isolation_audit.py")
        self.assertIn('source_manifest_pin_independently_rechecked',src)

    def test_normalized_volume_claim_immutable_exact_and_malicious_host_mount_denied(self):
        src=self.read("scripts/v10_ci_stateful_compose_isolation_audit.py")
        for marker in ('set(doc)!={"name","services","volumes"}',
                       'set(doc["volumes"])!={"fixture-state"}',
                       'vol.get("external") is not True',
                       'mount.get("type")!="volume"',
                       'mount.get("target")!=_VOL_TARGET',
                       '_PIN.fullmatch(expected_original_backup_sha256)'):
            self.assertIn(marker,src)

    def test_every_real_compose_container_inspected_and_rolled_back(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        for marker in ("HostConfig.Binds","HostConfig.PortBindings",
                       "HostConfig.NetworkMode","HostConfig.ReadonlyRootfs",
                       "HostConfig.Privileged","HostConfig.Init",
                       "docker volume rm \"$VOLUME\"",
                       "docker compose -f \"$COMPOSE\" -p \"$PROJECT\" down",
                       "docker inspect -f '{{json .Mounts}}'"):
            self.assertIn(marker,ci)
        # Compose may encode its named volume under Binds. The OCI host
        # only tolerates exactly its own generated volume and exact target,
        # and must separately validate Mounts[].Type == volume.
        for marker in ('actual_binds="$(docker inspect',
                       'allowed=sys.argv[2]+":/mnt/postmaster-v10-fixture-state"',
                       'len(binds)==1',
                       'binds[0] in (allowed,allowed+":rw")',
                       'assert mount["Type"]=="volume"',
                       'assert mount["Name"]==sys.argv[2]'):
            self.assertIn(marker,ci)

    def test_host_volume_is_new_unique_labelled_and_no_existing_v9_volume_used(self):
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('VOLUME="postmaster-v10-ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"',ci)
        self.assertIn('docker volume inspect "$VOLUME" >/dev/null 2>&1',ci)
        self.assertIn('com.postmaster.v10.ci_only=true',ci)
        self.assertIn('com.postmaster.v10.run=$GITHUB_RUN_ID',ci)
        self.assertNotIn('docker compose -f "$COMPOSE" -p "$PROJECT" up -d',ci)

    def test_no_operator_or_production_permissions_are_granted(self):
        s=self.read("scripts/v10_ci_stateful_compose_isolation_audit.py")
        for marker in ('"production_ready":False',
                       '"live_cutover_authorized":False',
                       '"complete_deployable_v10_installer":False',
                       '"real_user_v9_data_loaded":False'):
            self.assertIn(marker,s)
        self.assertNotIn('"live_cutover_authorized":True',s)

    def test_42_source_independent_compose_negative_tests_mandatory(self):
        tests=self.read("tests/test_v10_ci_stateful_compose_isolation_audit.py")
        self.assertEqual(tests.count("    def test_"),42)
        ci=self.read(".github/workflows/v10-candidate-python-offline-container-ci.yml")
        self.assertIn('test_v10_ci_stateful_compose_isolation_audit.py -v',ci)


if __name__=="__main__":
    unittest.main()
