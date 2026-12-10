"""Strict source-independent parsed Compose project isolation regression."""
import json
import unittest

from v10_ci_compose_isolation_audit import (
    V10OriginalIsolatedComposeDenied,
    audit_original_v10_disposable_compose_config,
)


def raw(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()


class OriginalIsolatedFirstBootComposeAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.body={
            "name":"v10-ci-1234567",
            "services":{
                "original-offline-core":{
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
                    "environment":{"POSTMASTER_V10_DEV_ONLY":"1"},
                    "command":["--ci-supervised-services"],
                },
            },
        }

    def svc(self):
        return self.body["services"]["original-offline-core"]

    def audit(self,*,optin=True,content=None):
        return audit_original_v10_disposable_compose_config(
            config_bytes=raw(self.body) if content is None else content,
            explicit_ci_only=optin,
        )

    def assert_denied(self):
        with self.assertRaises(V10OriginalIsolatedComposeDenied):
            self.audit()

    def test_exact_disposable_core_isolated_compose_accepted_without_promotion(self):
        receipt=self.audit()
        self.assertTrue(receipt["no_network_interfaces_or_host_ports"])
        self.assertTrue(receipt["zero_volumes_mounts_and_operator_secrets"])
        self.assertTrue(receipt["offline_preimported_sha_audited_image_only"])
        self.assertFalse(receipt["fresh_install_operational"])
        self.assertFalse(receipt["production_ready"])
        self.assertFalse(receipt["live_cutover_authorized"])

    def test_original_declared_project_name_without_cli_override_allowed(self):
        self.body["name"]="postmaster-v10-ci-only-isolated-first-boot"
        self.assertTrue(self.audit()["single_original_eight_service_supervision"])

    def test_missing_explicit_ci_optin_denied(self):
        with self.assertRaises(V10OriginalIsolatedComposeDenied):
            self.audit(optin=False)

    def test_multiple_containers_as_accidental_new_service_denied(self):
        self.body["services"]["other"]={"image":"other:latest"}
        self.assert_denied()

    def test_external_ip_bridge_network_not_allowed(self):
        self.svc()["network_mode"]="bridge"
        self.assert_denied()

    def test_host_network_denied(self):
        self.svc()["network_mode"]="host"
        self.assert_denied()

    def test_port_publication_denied(self):
        self.svc()["ports"]=["8000:8000"]
        self.assert_denied()

    def test_expose_unpublished_ports_still_denied(self):
        self.svc()["expose"]=["8000"]
        self.assert_denied()

    def test_v9_volume_data_mount_denied(self):
        self.svc()["volumes"]=["mcp_data:/data"]
        self.assert_denied()

    def test_host_bind_of_live_v9_config_denied(self):
        self.svc()["volumes"]=["/opt/postmaster:/opt/postmaster"]
        self.assert_denied()

    def test_shared_extra_env_file_secrets_denied(self):
        self.svc()["env_file"]=[".env"]
        self.assert_denied()

    def test_smtp_secret_environment_denied(self):
        self.svc()["environment"]["MAIL_PASSWORD"]="unsafe"
        self.assert_denied()

    def test_no_developer_optin_denied(self):
        self.svc()["environment"]={}
        self.assert_denied()

    def test_compose_v5_inherited_null_entrypoint_keeps_pinned_image_default(self):
        self.svc()["entrypoint"]=None
        self.assertTrue(self.audit()["offline_preimported_sha_audited_image_only"])

    def test_empty_entrypoint_override_cannot_skip_original_ci_guard(self):
        self.svc()["entrypoint"]=[]
        self.assert_denied()

    def test_overridden_entrypoint_legacy_v9_denied(self):
        self.svc()["entrypoint"]=["python","-m","postmaster.server"]
        self.assert_denied()

    def test_alternate_command_may_not_enable_live_server(self):
        self.svc()["command"]=["--production"]
        self.assert_denied()

    def test_other_image_or_registry_tag_denied(self):
        self.svc()["image"]="postmaster-mcp:latest"
        self.assert_denied()

    def test_image_pull_even_from_default_registry_denied(self):
        self.svc()["pull_policy"]="always"
        self.assert_denied()

    def test_root_user_denied(self):
        self.svc()["user"]="0:0"
        self.assert_denied()

    def test_privileged_enabled_denied(self):
        self.svc()["privileged"]=True
        self.assert_denied()

    def test_kernel_capability_added_denied(self):
        self.svc()["cap_add"]=["SYS_ADMIN"]
        self.assert_denied()

    def test_cap_all_not_dropped_denied(self):
        self.svc()["cap_drop"]=["NET_RAW"]
        self.assert_denied()

    def test_no_new_privileges_removed_denied(self):
        self.svc()["security_opt"]=[]
        self.assert_denied()

    def test_rootfs_writable_denied(self):
        self.svc()["read_only"]=False
        self.assert_denied()

    def test_private_tmpfs_weakening_denied(self):
        self.svc()["tmpfs"]=["/tmp"]
        self.assert_denied()

    def test_unbounded_pids_denied(self):
        self.svc()["pids_limit"]=-1
        self.assert_denied()

    def test_docker_socket_device_denied(self):
        self.svc()["devices"]=["/var/run/docker.sock:/var/run/docker.sock"]
        self.assert_denied()

    def test_restart_policy_unattended_denied(self):
        self.svc()["restart"]="unless-stopped"
        self.assert_denied()

    def test_extra_top_level_default_network_denied(self):
        self.body["networks"]={"default":{}}
        self.assert_denied()

    def test_ambiguous_duplicate_json_project_denied(self):
        payload=raw(self.body)
        duplicate=payload.replace(
            b'"name":"v10-ci-1234567",',
            b'"name":"v10-ci-1234567","name":"attacker",',
        )
        self.assertNotEqual(payload,duplicate)
        with self.assertRaises(V10OriginalIsolatedComposeDenied):
            self.audit(content=duplicate)

    def test_non_numeric_resource_limits_denied(self):
        self.svc()["cpus"]="unbounded"
        self.assert_denied()

    def test_changed_memory_limit_denied(self):
        self.svc()["mem_limit"]="99g"
        self.assert_denied()

    def test_malformed_nonjson_document_denied(self):
        with self.assertRaises(V10OriginalIsolatedComposeDenied):
            self.audit(content=b"not json")

    def test_wrong_project_namespace_denied(self):
        self.body["name"]="postmaster-mcp"
        self.assert_denied()


if __name__=="__main__":
    unittest.main()
