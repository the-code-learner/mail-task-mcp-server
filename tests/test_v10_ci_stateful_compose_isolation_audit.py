"""Source-independent negative/positive tests for stateful Compose admission."""
from __future__ import annotations

import copy
import json
import unittest

from v10_ci_stateful_compose_isolation_audit import (
    V10OriginalStatefulComposeDenied,
    audit_original_v10_stateful_compose_config,
)

_VOL="postmaster-v10-ci-1234567-1"
_PIN="d"*64
_PHASES=("v9-seed","v10-stage","v9-reopen","stage-tamper","fresh")


class OriginalStatefulComposeBoundVolumeAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.body={
            "name":"v10-ci-1234567",
            "volumes":{"fixture-state":{"name":_VOL,"external":True}},
            "services":{
                "original-offline-migration":{
                    "image":"postmaster-v10-local-ci-only:smoke",
                    "pull_policy":"never",
                    "init":True,
                    "user":"65532:65532",
                    "working_dir":"/opt/postmaster",
                    "read_only":True,
                    "network_mode":"none",
                    "cap_drop":["ALL"],
                    "security_opt":["no-new-privileges:true"],
                    "tmpfs":["/tmp:rw,nosuid,nodev,size=805306368,mode=1777"],
                    "pids_limit":256,
                    "mem_limit":"3221225472",
                    "cpus":2.0,
                    "restart":"no",
                    "environment":{
                        "POSTMASTER_V10_DEV_ONLY":"1",
                        "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
                        "POSTMASTER_V10_CI_BACKUP_PIN":_PIN,
                    },
                    "command":["--ci-persistent-v10-stage"],
                    "volumes":[{
                        "type":"volume","source":"fixture-state",
                        "target":"/mnt/postmaster-v10-fixture-state",
                        "read_only":False,
                    }],
                },
            },
        }

    def raw(self,doc=None):
        return json.dumps(
            self.body if doc is None else doc,sort_keys=True,
            separators=(",",":"),
        ).encode()

    def svc(self):
        return self.body["services"]["original-offline-migration"]

    def audit(self,*,phase="v10-stage",pin=_PIN,volume=_VOL,optin=True,data=None):
        return audit_original_v10_stateful_compose_config(
            config_bytes=self.raw() if data is None else data,
            expected_phase=phase,
            expected_original_backup_sha256=pin,
            expected_external_ci_volume=volume,
            explicit_ci_only=optin,
        )

    def denied(self,**kwargs):
        with self.assertRaises(V10OriginalStatefulComposeDenied):
            self.audit(**kwargs)

    def test_strict_real_first_party_v9_staged_backup_volume_is_admitted(self):
        row=self.audit()
        self.assertTrue(row["only_external_host_approved_ci_volume"])
        self.assertTrue(row["source_manifest_pin_independently_rechecked"])
        self.assertFalse(row["complete_deployable_v10_installer"])
        self.assertFalse(row["live_cutover_authorized"])

    def test_original_five_staged_installer_phases_exactly_matched(self):
        for phase in _PHASES:
            with self.subTest(phase=phase):
                pin="" if phase=="v9-seed" else _PIN
                self.svc()["command"]=["--ci-persistent-"+phase]
                self.svc()["environment"]["POSTMASTER_V10_CI_BACKUP_PIN"]=pin
                self.assertEqual(self.audit(phase=phase,pin=pin)["phase"],phase)

    def test_missing_explicit_ci_optin_denied(self):
        self.denied(optin=False)

    def test_source_manifest_seed_requires_independent_empty_pin(self):
        self.svc()["command"]=["--ci-persistent-v9-seed"]
        self.denied(phase="v9-seed")

    def test_stage_after_seed_must_have_real_externally_pinned_sha(self):
        self.svc()["environment"]["POSTMASTER_V10_CI_BACKUP_PIN"]=""
        self.denied(pin="")

    def test_pin_changed_from_independent_host_value_denied(self):
        self.svc()["environment"]["POSTMASTER_V10_CI_BACKUP_PIN"]="f"*64
        self.denied()

    def test_phase_not_same_as_checked_original_command_denied(self):
        self.svc()["command"]=["--ci-persistent-v9-reopen"]
        self.denied()

    def test_unauthorized_other_phase_denied(self):
        self.svc()["command"]=["--production"]
        self.denied()

    def test_new_unexpected_service_denied(self):
        self.body["services"]["legacy-v9"]={"image":"postmaster-mcp:latest"}
        self.denied()

    def test_missing_external_volume_declared_denied(self):
        del self.body["volumes"]["fixture-state"]
        self.denied()

    def test_nonexternal_volume_can_reuse_live_named_volume_denied(self):
        self.body["volumes"]["fixture-state"]["external"]=False
        self.denied()

    def test_wrong_approved_external_volume_name_denied(self):
        self.body["volumes"]["fixture-state"]["name"]="postmaster-mcp-data"
        self.denied()

    def test_wrong_expected_external_volume_source_rejected(self):
        self.denied(volume="postmaster-mcp-data")

    def test_mounted_source_v9_host_bind_denied(self):
        self.svc()["volumes"][0]={"type":"bind",
            "source":"/data","target":"/mnt/postmaster-v10-fixture-state"}
        self.denied()

    def test_wrong_volume_target_root_denied(self):
        self.svc()["volumes"][0]["target"]="/data"
        self.denied()

    def test_double_mount_could_escape_ci_only_volume_denied(self):
        self.svc()["volumes"].append({"type":"volume","source":"bad","target":"/data"})
        self.denied()

    def test_read_only_fixture_volume_breaks_original_upgrade_denied(self):
        self.svc()["volumes"][0]["read_only"]=True
        self.denied()

    def test_extra_unreviewed_compose_volume_fields_denied(self):
        self.svc()["volumes"][0]["bind"]={"create_host_path":True}
        self.denied()

    def test_docker_volume_repoints_to_extra_mount_denied(self):
        self.body["volumes"]["other"]={"name":"bad","external":True}
        self.denied()

    def test_missing_network_isolation_denied(self):
        self.svc()["network_mode"]="bridge"
        self.denied()

    def test_host_port_exposure_denied(self):
        self.svc()["ports"]=["8080:8080"]
        self.denied()

    def test_network_default_service_denied(self):
        self.body["networks"]={"default":{}}
        self.denied()

    def test_operator_or_smtp_secret_environment_denied(self):
        self.svc()["environment"]["MAIL_PASSWORD"]="unsafe"
        self.denied()

    def test_missing_persistence_explicit_ci_guard_denied(self):
        del self.svc()["environment"]["POSTMASTER_V10_PERSISTENCE_DEV_ONLY"]
        self.denied()

    def test_mutated_guarded_original_entrypoint_denied(self):
        self.svc()["entrypoint"]=["python","-m","postmaster.server"]
        self.denied()

    def test_inherited_null_entrypoint_allowed(self):
        self.svc()["entrypoint"]=None
        self.assertTrue(self.audit()["image_preimported_never_pulled"])

    def test_pull_policy_always_denied(self):
        self.svc()["pull_policy"]="always"
        self.denied()

    def test_untrusted_image_tag_denied(self):
        self.svc()["image"]="postmaster-mcp:stable"
        self.denied()

    def test_user_uid_zero_denied(self):
        self.svc()["user"]="0:0"
        self.denied()

    def test_world_writable_container_fs_denied(self):
        self.svc()["read_only"]=False
        self.denied()

    def test_privileged_unbounded_fork_denied(self):
        self.svc()["privileged"]=True
        self.denied()

    def test_advertised_network_capability_denied(self):
        self.svc()["cap_drop"]=["NET_RAW"]
        self.denied()

    def test_offline_network_socket_configuration_denied(self):
        self.svc()["extra_hosts"]=["smtp.example.test:127.0.0.1"]
        self.denied()

    def test_new_networks_key_denied(self):
        self.svc()["networks"]=["default"]
        self.denied()

    def test_restart_policy_unattended_denied(self):
        self.svc()["restart"]="always"
        self.denied()

    def test_new_project_matches_expected_private_namespace(self):
        self.body["name"]="postmaster-mcp"
        self.denied()

    def test_invalid_noncanonical_volume_name_denied(self):
        self.denied(volume="postmaster-v10-ci-0-0")

    def test_duplicate_json_keys_denied(self):
        original=self.raw()
        forged=original.replace(
            b'"name":"v10-ci-1234567"',
            b'"name":"v10-ci-1234567","name":"postmaster-mcp"',
        )
        self.assertNotEqual(forged,original)
        self.denied(data=forged)

    def test_oversized_normalized_project_denied(self):
        self.denied(data=b" "*32769)

    def test_malformed_json_denied(self):
        self.denied(data=b"not a compose json")

    def test_top_level_injected_secrets_denied(self):
        self.body["secrets"]={"mail":{}}
        self.denied()

    def test_missing_tmpfs_no_private_v9_recovery_denied(self):
        self.svc()["tmpfs"]=[]
        self.denied()


if __name__=="__main__":
    unittest.main()
