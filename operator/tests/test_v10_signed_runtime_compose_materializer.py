"""Actual ephemeral Ed25519 signed OCI archive -> one inert Compose YAML.

No mocked archive verification. Reuses ORIGINAL source-compiled CI's audited
OCI TAR fixture and its real pinned Ed25519 signer, plus actual owner/labels
of three distinct mocked Docker volume *paths* (never Docker itself).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_v10_signed_image_archive_binding as archive_fixtures
from v10_operator_signed_staging_preview import (
    _MOUNTS,_NAMES,_IMAGE,_ENTRY,
)
from v10_signed_runtime_compose_materializer import (
    materialize_v10_signed_single_yaml_runtime_preview as render,
    V10SignedRuntimeComposeDenied,
)

_SOURCE="a"*40
_PROJECT="v9-source-reviewed-ci"


def _inert_template()->bytes:
    services={}
    for name,mounts in _MOUNTS.items():
        services[name]={
            "image":_IMAGE,"pull_policy":"never",
            "entrypoint":[_ENTRY],
            "profiles":[
                "v10-unreleased" if name=="core"
                else "v10-offline-migration-unreleased"
            ],
            "network_mode":"none","read_only":True,"init":True,
            "user":"65532:65532","restart":"no",
            "cap_drop":["ALL"],
            "security_opt":["no-new-privileges:true"],
            "ports":[],"networks":[],"environment":{},
            "secrets":[],"devices":[],"extra_hosts":[],
            "privileged":False,"working_dir":"/opt/postmaster",
            "tmpfs":["/tmp:rw,nosuid,nodev,size=805306368,mode=1777"],
            "pids_limit":256,"mem_limit":"3g","cpus":2.0,
            "volumes":[
                {"type":"volume","source":key,"target":target,
                 "read_only":ro}
                for key,(target,ro) in mounts.items()
            ],
        }
    value={
        "name":"postmaster-v10-unreleased-candidate",
        "services":services,
        "volumes":{
            key:{"external":True,"name":value}
            for key,value in _NAMES.items()
        },
        "networks":{},"configs":{},"secrets":{},
    }
    return json.dumps(value,sort_keys=True,separators=(",",":")).encode()


class SignedRuntimeComposeMaterializerTests(unittest.TestCase):
    def setUp(self):
        if os.name!="posix" or os.geteuid()!=65532:
            self.fail("real Linux UID65532 signed OCI-to-Compose acceptance required")
        suite=archive_fixtures.RealSignedImageArchivePairTests(
            "test_real_signed_oci_manifest_and_whole_tar_both_bound"
        )
        self.addCleanup(suite.doCleanups)
        suite.setUp()
        self.signed=suite
        self.private=tempfile.TemporaryDirectory(
            prefix="v10-one-verified-oci-compose-",dir="/tmp",
        )
        self.addCleanup(self.private.cleanup)
        self.root=Path(self.private.name)
        os.chmod(self.root,0o700)
        # sudo/setpriv in GitHub CI inherits HOME=/root, which prevents
        # UID65532 Docker CLI from loading its plugin and returns 125.
        # Set an *independent owner-only* CLI HOME/config; do not broaden
        # /root permissions, enter Docker daemon, or weaken YAML ownership.
        self.docker_config=self.root/"docker-cli-config"
        self.docker_config.mkdir(mode=0o700)
        self.docker_env={**os.environ,
                         "HOME":str(self.root),
                         "DOCKER_CONFIG":str(self.docker_config),
                         "XDG_CONFIG_HOME":str(self.root)}
        self.output=self.root/"preproduction-signed-runtime.yml"
        self.template=_inert_template()
        self.new={
            "v10_data":"isolated_new_v10_data",
            "plugin_private":"isolated_v10_plugins",
        }
        self.sources={
            "mcp_data":"original_v9_mcp_data",
            "mcp_code":"original_v9_mcp_code",
            "mcp_venv":"original_v9_mcp_venv",
        }
        self.inspected=[]
        for role,name in self.sources.items():
            parent=self.root/name
            parent.mkdir(mode=0o700)
            target=parent/"_data"
            target.mkdir(mode=0o700)
            self.inspected.append({
                "Name":name,
                "Driver":"local",
                "Scope":"local",
                "Options":{},
                "Labels":{
                    "com.docker.compose.project":_PROJECT,
                    "com.docker.compose.volume":role,
                },
                "Mountpoint":str(target),
            })

    def inputs(self,*,mode="fresh",template=None,**changes):
        value={
            "mode":mode,
            "output":self.output,
            "expected_source_commit":_SOURCE,
            "source_built_image_archive":self.signed.archive,
            "signed_release_manifest":self.signed.manifest,
            "detached_release_signature":self.signed.signature,
            "operator_owner_policy":self.signed.policy,
            "inert_normalized_compose_json":(
                self.template if template is None else template
            ),
            "planned_new_volume_names":self.new,
            "explicit_offline_preproduction_only":True,
        }
        if mode=="upgrade":
            value.update({
                "original_v9_compose_project":_PROJECT,
                "original_v9_volume_names":self.sources,
                "original_v9_docker_volume_inspection":self.inspected,
            })
        value.update(changes)
        return value

    def deny(self,**changes):
        with self.assertRaises(V10SignedRuntimeComposeDenied):
            render(**self.inputs(**changes))
        self.assertFalse(self.output.exists())

    def test_exact_signed_fresh_OCI_leaf_to_single_non_deployable_yaml(self):
        report=render(**self.inputs())
        self.assertTrue(report[
            "whole_source_built_image_ED25519_SHA256_and_OCI_leaf_verified"
        ])
        self.assertFalse(report["live_cutover_authorized"])
        self.assertFalse(report["full_v10_daemon_operational"])
        self.assertFalse(report["docker_compose_create_or_start_called"])
        raw=self.output.read_bytes()
        plan=json.loads(raw)
        self.assertEqual(report["candidate_yaml_sha256"],
                         hashlib.sha256(raw).hexdigest())
        self.assertEqual(set(plan["services"]),{"core"})
        self.assertEqual(set(plan["volumes"]),{
            "new-v10-data","plugin-private",
        })
        core=plan["services"]["core"]
        self.assertEqual(core["image"],
                         self.signed.policy.image_repository+"@sha256:"+
                         self.signed.oci_digest)
        self.assertEqual(core["entrypoint"],[
            "/opt/venv/bin/python",
            "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
            "--core",
        ])
        self.assertEqual(core["command"],[])
        self.assertEqual(core["network_mode"],"none")
        self.assertEqual(core["restart"],"no")
        self.assertEqual(core["cap_drop"],["ALL"])
        self.assertEqual(core["ports"],[])
        self.assertFalse(plan["x-postmaster-deployment"]["production_ready"])
        self.assertFalse(plan["x-postmaster-deployment"]["live_cutover_authorized"])
        self.assertEqual(oct(self.output.stat().st_mode & 0o777),"0o600")

    def test_verified_upgrade_three_original_volume_IDs_preserved_and_RO_only(self):
        report=render(**self.inputs(mode="upgrade"))
        self.assertTrue(report["original_v9_volumes_physically_verified"])
        plan=json.loads(self.output.read_bytes())
        self.assertEqual(set(plan["services"]),{"core","offline-migration"})
        self.assertEqual(plan["volumes"]["original-v9-data"]["name"],
                         self.sources["mcp_data"])
        self.assertEqual(plan["volumes"]["original-v9-code"]["name"],
                         self.sources["mcp_code"])
        self.assertNotIn(self.sources["mcp_venv"],
                         {v["name"] for v in plan["volumes"].values()})
        self.assertEqual(
            plan["services"]["offline-migration"]["entrypoint"][-1],
            "--offline-migration",
        )
        self.assertEqual(
            {v["source"]:v["read_only"]
             for v in plan["services"]["offline-migration"]["volumes"]},
            {
                "original-v9-data":True,
                "original-v9-code":True,
                "new-v10-data":False,
            },
        )
        self.assertFalse(report["original_v9_writer_and_Portainer_restart_fence_proved"])

    def test_actual_docker_compose_cli_normalizes_exact_signed_fresh_YAML(self):
        if shutil.which("docker") is None:
            self.fail("GitHub Actions Docker Compose v2 executable required")
        render(**self.inputs())
        # Docker Compose ONLY reads and parses this byte-verified review
        # artifact. No daemon call, image pull, create/start or Portainer.
        done=subprocess.run(
            ["docker","compose","--profile","*","-f",str(self.output),
             "config","--format","json"],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            text=True,timeout=12,check=False,
            env=self.docker_env,
        )
        self.assertEqual(done.returncode,0,
                         "exact signed fresh YAML rejected by Docker Compose: "+
                         repr(done.stderr[:512]))
        normalized=json.loads(done.stdout)
        self.assertEqual(set(normalized["services"]),{"core"})
        self.assertEqual(normalized["services"]["core"]["network_mode"],"none")
        self.assertEqual(
            normalized["services"]["core"]["image"],
            self.signed.policy.image_repository+"@sha256:"+self.signed.oci_digest,
        )
        self.assertEqual(normalized["services"]["core"]["entrypoint"][-1],
                         "--core")
        self.assertEqual(normalized["services"]["core"]["command"],[])

    def test_actual_docker_compose_cli_keeps_v9_upgrade_source_mounts_readonly(self):
        if shutil.which("docker") is None:
            self.fail("GitHub Actions Docker Compose v2 executable required")
        render(**self.inputs(mode="upgrade"))
        done=subprocess.run(
            ["docker","compose","--profile","*","-f",str(self.output),
             "config","--format","json"],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            text=True,timeout=12,check=False,
            env=self.docker_env,
        )
        self.assertEqual(done.returncode,0,
                         "exact signed upgrade YAML rejected by Docker Compose: "+
                         repr(done.stderr[:512]))
        normalized=json.loads(done.stdout)
        self.assertEqual(
            set(normalized["services"]),{"core","offline-migration"},
        )
        mounts=normalized["services"]["offline-migration"]["volumes"]
        by_source={v["source"]:v for v in mounts}
        self.assertEqual(normalized["volumes"]["original-v9-data"]["name"],
                         self.sources["mcp_data"])
        self.assertEqual(normalized["volumes"]["original-v9-code"]["name"],
                         self.sources["mcp_code"])
        self.assertTrue(by_source["original-v9-data"]["read_only"])
        self.assertTrue(by_source["original-v9-code"]["read_only"])
        self.assertNotIn("mcp_venv",by_source)
        self.assertEqual(
            normalized["services"]["offline-migration"]["entrypoint"][-1],
            "--offline-migration",
        )

    def test_signing_private_key_or_manifest_revision_cannot_be_substituted(self):
        wrong=Ed25519PrivateKey.generate().sign(self.signed.manifest)
        self.deny(detached_release_signature=wrong)
        self.deny(expected_source_commit="b"*40)

    def test_validly_signed_wrong_oci_leaf_or_archive_is_rejected(self):
        changed=self.signed.make_manifest(oci="e"*64)
        self.deny(
            signed_release_manifest=changed,
            detached_release_signature=self.signed.signer.sign(changed),
        )
        changed=self.signed.make_manifest(archive="d"*64)
        self.deny(
            signed_release_manifest=changed,
            detached_release_signature=self.signed.signer.sign(changed),
        )

    def test_replay_at_policy_release_floor_cannot_generate_yaml(self):
        changed=self.signed.make_manifest(sequence=5)
        self.deny(
            signed_release_manifest=changed,
            detached_release_signature=self.signed.signer.sign(changed),
        )

    def test_unknown_service_volumes_from_or_extra_docker_capabilities_denied(self):
        template=json.loads(self.template)
        template["services"]["core"]["volumes_from"]=["v9-live"]
        self.deny(template=json.dumps(template).encode())
        template=json.loads(self.template)
        template["services"]["core"]["cap_add"]=["SYS_ADMIN"]
        self.deny(template=json.dumps(template).encode())

    def test_no_privileged_docker_socket_network_or_smtp_port_allowed(self):
        for key,value in (
            ("privileged",True),
            ("network_mode","host"),
            ("ports",["443:443"]),
            ("cap_drop",[]),
        ):
            with self.subTest(key=key):
                value_template=json.loads(self.template)
                value_template["services"]["core"][key]=value
                self.deny(template=json.dumps(value_template).encode())

    def test_upgrade_forged_v9_volume_project_label_refuses_before_write(self):
        altered=[dict(x) for x in self.inspected]
        altered[0]={**altered[0],"Labels":{
            **altered[0]["Labels"],
            "com.docker.compose.project":"some-other-stack",
        }}
        self.deny(
            mode="upgrade",
            original_v9_docker_volume_inspection=altered,
        )

    def test_fresh_must_not_implicitly_read_old_v9_volumes(self):
        self.deny(original_v9_compose_project=_PROJECT)
        self.deny(original_v9_volume_names=self.sources)

    def test_upgrades_require_complete_independent_three_volume_inventory(self):
        self.deny(mode="upgrade",original_v9_docker_volume_inspection=[])
        self.deny(mode="upgrade",original_v9_compose_project="wrong-project")

    def test_original_and_new_volume_name_alias_refused(self):
        self.deny(
            mode="upgrade",
            planned_new_volume_names={
                "v10_data":self.sources["mcp_data"],
                "plugin_private":"isolated_plugin_name",
            },
        )

    def test_output_is_one_shot_cannot_overwrite_or_follow_symlink(self):
        valid=render(**self.inputs())
        original=self.output.read_bytes()
        with self.assertRaises(V10SignedRuntimeComposeDenied):
            render(**self.inputs())
        self.assertEqual(self.output.read_bytes(),original)
        alias=self.root/"unsafe.yml"
        alias.symlink_to(self.output)
        with self.assertRaises(V10SignedRuntimeComposeDenied):
            render(**self.inputs(output=alias))

    def test_without_explicit_review_optin_no_file_is_ever_written(self):
        self.deny(explicit_offline_preproduction_only=False)


if __name__=="__main__":
    unittest.main()
