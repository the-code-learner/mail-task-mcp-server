"""Actual local archive Ed25519 + schema-2 Compose + original Docker metadata."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import types
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from v10_operator_signed_staging_preview import (
    V10OperatorSignedStagingDenied,preview_signed_v10_operator_staging,
    verify_original_v10_complete_install_bound_to_signed_preview,
)

REPO="registry.example.invalid/postmaster-v10"
SOURCE="a"*40
OCI="b"*64
IMAGE="ghcr.io/the-code-learner/postmaster-mcp@sha256:REPLACE_WITH_VERIFIED_IMAGE_DIGEST"
ENTRY="/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN"


def _mount(source,target,read_only=False):
    return {"type":"volume","source":source,"target":target,"read_only":read_only}


def _service(*,name,mounts):
    return {
        "profiles":["v10-offline-migration-unreleased"
                    if name=="offline-migration" else "v10-unreleased"],
        "image":IMAGE,
        "pull_policy":"never","entrypoint":[ENTRY],
        "network_mode":"none","read_only":True,"init":True,
        "user":"65532:65532","restart":"no","cap_drop":["ALL"],
        "security_opt":["no-new-privileges:true"],"volumes":mounts,
    }


def _compose():
    return {
        "name":"postmaster-v10-unreleased-candidate",
        "services":{
            "core":_service(name="core",mounts=[
                _mount("new-v10-data","/v10-data"),
                _mount("plugin-private","/plugin-private"),
            ]),
            "offline-migration":_service(name="offline-migration",mounts=[
                _mount("original-v9-data","/original-v9-data",True),
                _mount("original-v9-code","/original-v9-code",True),
                _mount("new-v10-data","/v10-data"),
            ]),
        },
        "volumes":{
            "original-v9-data":{"external":True,"name":"REPLACE_WITH_INSPECTED_ACTUAL_MCP_DATA_VOLUME_NAME"},
            "original-v9-code":{"external":True,"name":"REPLACE_WITH_INSPECTED_ACTUAL_MCP_CODE_VOLUME_NAME"},
            "new-v10-data":{"external":True,"name":"REPLACE_WITH_DISTINCT_NEW_V10_DATA_VOLUME_NAME"},
            "plugin-private":{"external":True,"name":"REPLACE_WITH_DISTINCT_NEW_PLUGIN_VOLUME_NAME"},
        },
    }


class OriginalSignedPredeploymentEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-signed-predeployment-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.archive=self.root/"synthetic-inert-oci.tar"
        self.archive.write_bytes(b"synthetic OFFLINE OCI bytes, not a deployable service"*28)
        self.archive.chmod(0o600)
        self.archive_sha=hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.signer=Ed25519PrivateKey.generate()
        self.public=self.signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        )
        self.policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=REPO,channel="stable",sequence_floor=5,
        )
        self.body=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0",channel="stable",
            source_commit=SOURCE,sequence=6,image_repository=REPO,
            oci_sha256=OCI,archive_sha256=self.archive_sha,
        )
        self.compose=_compose()
        self.key=b"\x47"*32
        self.project="source-v9"
        self.original={k:self.project+"_"+k for k in (
            "mcp_data","mcp_code","mcp_venv"
        )}
        self.new={
            "v10_data":"independent_v10_data",
            "plugin_private":"independent_v10_plugins",
        }
        self.inspected=[]
        for role,name in self.original.items():
            path=self.root/"docker-volumes"/name/"_data"
            path.mkdir(parents=True)
            self.inspected.append({
                "Name":name,"Driver":"local","Scope":"local",
                "Mountpoint":str(path),"Options":None,
                "Labels":{
                    "com.docker.compose.project":self.project,
                    "com.docker.compose.volume":role,
                },
            })

    def preview(self,mode="fresh",**overrides):
        args={
            "mode":mode,"expected_source_commit":SOURCE,
            "owner_release_policy":self.policy,
            "signed_release_manifest":self.body,
            "detached_release_signature":self.signer.sign(self.body),
            "archive_path":self.archive,
            "expected_archive_sha256":self.archive_sha,
            "normalized_compose_json":json.dumps(self.compose).encode(),
            "host_evidence_key":self.key,
            "legacy_compose_project":self.project if mode=="upgrade" else None,
            "original_volume_names":self.original if mode=="upgrade" else None,
            "proposed_new_volume_names":self.new if mode=="upgrade" else None,
            "original_volume_inspection":self.inspected if mode=="upgrade" else None,
        }
        args.update(overrides)
        return preview_signed_v10_operator_staging(**args)

    def deny(self,mode="fresh",**overrides):
        with self.assertRaises(V10OperatorSignedStagingDenied) as cm:
            self.preview(mode,**overrides)
        self.assertNotIn(str(self.root),str(cm.exception))

    def test_signed_archive_and_inert_compose_verified_in_real_fresh_mode(self):
        before=(self.archive.stat().st_ino,self.archive.read_bytes())
        a,b=self.preview(),self.preview()
        self.assertEqual(a,b)
        self.assertEqual(a["install_mode"],"fresh")
        self.assertEqual(a["signed_image_archive_sha256"],self.archive_sha)
        self.assertFalse(a["original_v9_volumes_verified"])
        self.assertEqual(len(a["ephemeral_evidence_hmac_sha256"]),64)
        self.assertEqual(before,(self.archive.stat().st_ino,self.archive.read_bytes()))
        for key in ("production_ready","live_cutover_authorized",
                    "operator_host_writers_fenced",
                    "operator_approved_v9_rollback_verified",
                    "source_data_and_code_migrated",
                    "real_v10_release_published","image_reference_in_compose_resolved"):
            self.assertIs(a[key],False)

    def test_signed_archive_and_real_original_metadata_verified_in_upgrade(self):
        receipt=self.preview("upgrade")
        self.assertTrue(receipt["original_v9_volumes_verified"])
        self.assertTrue(receipt["independent_original_archive_bytes_and_ed25519_verified"])
        self.assertFalse(receipt["source_data_and_code_migrated"])
        self.assertNotIn(self.project,str(receipt))
        self.assertNotIn(str(self.root),str(receipt))

    def test_real_docker_compose_normalization_if_provided(self):
        path=os.environ.get("POSTMASTER_V10_REAL_COMPOSE_JSON")
        if path is None:
            receipt=self.preview()
        else:
            receipt=self.preview(
                normalized_compose_json=Path(path).read_bytes()
            )
        self.assertTrue(receipt["core_parent_runner_two_service_compose_is_inert"])

    def test_ed25519_rejects_foreign_signer(self):
        self.deny(detached_release_signature=Ed25519PrivateKey.generate().sign(self.body))

    def test_ed25519_rejects_signature_bit_flip(self):
        signature=bytearray(self.signer.sign(self.body))
        signature[0]^=1
        self.deny(detached_release_signature=bytes(signature))

    def test_reject_signed_wrong_source_commit_even_when_valid_signature(self):
        self.deny(expected_source_commit="b"*40)

    def test_reject_signed_wrong_source_oci_archive_sha(self):
        self.deny(expected_archive_sha256="b"*64)

    def test_reject_actual_archive_mutation_after_valid_signature(self):
        self.archive.write_bytes(b"mutated archive bytes")
        self.deny()

    def test_reject_archive_symlink_to_private_file(self):
        other=self.root/"other"
        other.write_bytes(self.archive.read_bytes())
        other.chmod(0o600)
        self.archive.unlink()
        self.archive.symlink_to(other)
        self.deny()

    def test_reject_archive_external_hardlink_alias(self):
        os.link(self.archive,self.root/"external")
        self.deny()

    def test_reject_world_readable_original_archive(self):
        self.archive.chmod(0o644)
        self.deny()

    def test_reject_nonprivate_parent_directory(self):
        self.root.chmod(0o755)
        self.deny()

    def test_reject_manifest_with_owner_claiming_production(self):
        body=json.loads(self.body)
        body["production_ready"]=True
        forged=json.dumps(body,sort_keys=True,separators=(",",":")).encode()
        self.deny(
            signed_release_manifest=forged,
            detached_release_signature=self.signer.sign(forged),
        )

    def test_reject_fresh_mode_supplied_with_legacy_volume_data(self):
        self.deny(legacy_compose_project=self.project)

    def test_reject_upgrade_without_all_three_original_volumes(self):
        self.deny("upgrade",original_volume_inspection=self.inspected[:-1])

    def test_reject_upgrade_with_different_project(self):
        self.deny("upgrade",legacy_compose_project="untrusted")

    def test_reject_upgrade_reusing_original_v9_volume_for_v10(self):
        self.new["v10_data"]=self.original["mcp_data"]
        self.deny("upgrade")

    def test_reject_core_mounting_original_v9_data(self):
        self.compose["services"]["core"]["volumes"].append(
            _mount("original-v9-data","/original-v9-data",True)
        )
        self.deny()

    def test_reject_separate_runner_container_that_cannot_meet_parent_pid(self):
        self.compose["services"]["plugin-runner"]=_service(
            name="plugin-runner",mounts=[_mount("plugin-private","/plugin-private")]
        )
        self.deny()

    def test_reject_core_without_plugin_private_brokered_package_store(self):
        self.compose["services"]["core"]["volumes"].pop()
        self.deny()

    def test_reject_runner_plugin_volume_if_mounted_writable_into_migrator(self):
        self.compose["services"]["offline-migration"]["volumes"].append(
            _mount("plugin-private","/plugin-private")
        )
        self.deny()

    def test_reject_migrator_writable_original_source(self):
        self.compose["services"]["offline-migration"]["volumes"][0]["read_only"]=False
        self.deny()

    def test_reject_missing_profile_on_one_shot_migrator(self):
        self.compose["services"]["offline-migration"]["profiles"]=["v10-unreleased"]
        self.deny()

    def test_reject_external_ports_and_network(self):
        self.compose["services"]["core"]["ports"]=["8787:8000"]
        self.deny()
        self.compose=_compose()
        self.compose["services"]["core"]["network_mode"]="host"
        self.deny()

    def test_reject_privileged_socket_and_untrusted_compose_image(self):
        self.compose["services"]["core"]["privileged"]=True
        self.deny()
        self.compose=_compose()
        self.compose["services"]["core"]["image"]="postmaster:latest"
        self.deny()
        self.compose=_compose()
        self.compose["services"]["core"]["volumes"][0]={
            "type":"bind","source":"/var/run/docker.sock","target":"/var/run/docker.sock"
        }
        self.deny()

    def test_reject_extra_unknown_service_even_if_disabled(self):
        self.compose["services"]["sidecar"]=_service(name="sidecar",mounts=[])
        self.deny()

    def test_reject_volume_rebinding_to_different_operator_volume(self):
        self.compose["volumes"]["original-v9-data"]["name"]="other-operator-data"
        self.deny()

    def test_reject_forged_duplicate_json_keys(self):
        raw=json.dumps(self.compose).encode()
        raw=raw.replace(
            b'"name": "postmaster-v10-unreleased-candidate"',
            b'"name": "postmaster-v10-unreleased-candidate", "name": "postmaster-v10-unreleased-candidate"',
            1,
        )
        self.deny(normalized_compose_json=raw)

    def test_reject_invalid_mode_key_or_unpinned_commit(self):
        self.deny(mode="restore")
        self.deny(host_evidence_key=b"too-short")
        self.deny(expected_source_commit="main")

    def test_reject_old_version_replayed_under_new_higher_sequence_floor(self):
        policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=self.public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=REPO,channel="stable",sequence_floor=6,
        )
        self.deny(owner_release_policy=policy)

    def test_host_evidence_hmac_changes_with_key_without_source_mutation(self):
        one=self.preview()
        two=self.preview(host_evidence_key=b"\x4a"*32)
        self.assertNotEqual(
            one["ephemeral_evidence_hmac_sha256"],
            two["ephemeral_evidence_hmac_sha256"],
        )
        self.assertEqual(one["signed_image_archive_sha256"],two["signed_image_archive_sha256"])


    def test_full_stage_binding_refuses_missing_actual_install_inputs(self):
        with self.assertRaises(V10OperatorSignedStagingDenied):
            verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters={},offline_install_parameters={},
            )

    def test_full_stage_binding_refuses_fresh_upgrade_mismatch(self):
        required={
            "mode":"fresh","expected_source_commit":SOURCE,
            "owner_release_policy":self.policy,
            "signed_release_manifest":self.body,
            "detached_release_signature":self.signer.sign(self.body),
            "archive_path":self.archive,"expected_archive_sha256":self.archive_sha,
            "normalized_compose_json":json.dumps(self.compose).encode(),
            "host_evidence_key":self.key,
        }
        original={
            "workspace":self.root,"job_id":"untrusted",
            "mode":"upgrade","candidate_environment":self.root/"private",
            "runtime_uid":os.geteuid(),"admission_host_key":self.key,
        }
        with self.assertRaises(V10OperatorSignedStagingDenied):
            verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=required,offline_install_parameters=original,
            )

    def test_full_stage_binding_refuses_claimed_complete_bool_shortcut(self):
        # The real verifier is never replaced by a caller-provided JSON.
        # Extra "receipt" arguments must not be accepted as evidence.
        required={
            "mode":"fresh","expected_source_commit":SOURCE,
            "owner_release_policy":self.policy,
            "signed_release_manifest":self.body,
            "detached_release_signature":self.signer.sign(self.body),
            "archive_path":self.archive,"expected_archive_sha256":self.archive_sha,
            "normalized_compose_json":json.dumps(self.compose).encode(),
            "host_evidence_key":self.key,
        }
        original={
            "workspace":self.root,"job_id":"untrusted","mode":"fresh",
            "candidate_environment":self.root/"private",
            "runtime_uid":os.geteuid(),"admission_host_key":self.key,
            "receipt":{"production_ready":True},
        }
        with self.assertRaises(V10OperatorSignedStagingDenied):
            verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=required,offline_install_parameters=original,
            )


    def _fake_actual_original_stage_inputs(self, historical):
        args={
            "mode":"upgrade","expected_source_commit":SOURCE,
            "owner_release_policy":self.policy,
            "signed_release_manifest":self.body,
            "detached_release_signature":self.signer.sign(self.body),
            "archive_path":self.archive,"expected_archive_sha256":self.archive_sha,
            "normalized_compose_json":json.dumps(self.compose).encode(),
            "host_evidence_key":self.key,
            "legacy_compose_project":self.project,
            "original_volume_names":self.original,
            "proposed_new_volume_names":self.new,
            "original_volume_inspection":self.inspected,
        }
        stage={
            "workspace":self.root,"job_id":"test-original-9-store",
            "mode":"upgrade","candidate_environment":self.root/"private",
            "runtime_uid":os.geteuid(),"admission_host_key":self.key,
        }
        receipt={
            "install_mode":"upgrade",
            "production_ready":False,"live_cutover_authorized":False,
            "full_v10_daemon_operational":False,
            "automatic_delivery_allowed":False,
            "owner_explicitly_authorized_active_mail":False,
            "smtp_provider_or_scheduler_worker_launched":False,
            "all_original_data_immutable_and_v9_operational":True,
            "fresh_has_zero_phantom_v9_mail":False,
            "original_pending_mail_in_core_full_wal_held":1,
            "original_full_v9_data_code_restore_verified":True,
            "original_9_service_and_unknown_secrets_verified":True,
            "original_external_config_and_crypto_verified":True,
            "original_historical_mail_not_requeued":historical,
        }
        return args,stage,receipt

    def test_adapter_accepts_integer_historical_count_from_first_party_reverification(self):
        # Adapter logic only: real filesystem/SMTP source admission is
        # exercised separately in the nonroot full nine-service OCI test.
        args,stage,receipt=self._fake_actual_original_stage_inputs(0)
        with patch.dict(sys.modules,{
            "v10_original_complete_offline_install_workflow":types.SimpleNamespace(
                verify_original_v10_complete_offline_install=lambda **kw:receipt,
            )
        }):
            bound=verify_original_v10_complete_install_bound_to_signed_preview(
                preview_parameters=args,offline_install_parameters=stage,
            )
        self.assertTrue(bound["full_first_party_offline_transaction_reverified"])
        self.assertEqual(bound["original_smtp_core_wal_jobs_held"],1)
        self.assertFalse(bound["live_cutover_authorized"])

    def test_adapter_refuses_boolean_historical_count_instead_of_integer(self):
        args,stage,receipt=self._fake_actual_original_stage_inputs(True)
        with patch.dict(sys.modules,{
            "v10_original_complete_offline_install_workflow":types.SimpleNamespace(
                verify_original_v10_complete_offline_install=lambda **kw:receipt,
            )
        }):
            with self.assertRaises(V10OperatorSignedStagingDenied):
                verify_original_v10_complete_install_bound_to_signed_preview(
                    preview_parameters=args,offline_install_parameters=stage,
                )


if __name__=="__main__":
    unittest.main()
