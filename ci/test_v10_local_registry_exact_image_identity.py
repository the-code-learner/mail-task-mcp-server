"""Independent real registry-v2 manifest-to-original-config host evidence tests."""
from __future__ import annotations

import hashlib
import json
import unittest

from v10_local_registry_exact_image_identity import (
    V10RealRegistryIdentityDenied,
    audit_original_v10_exact_remote_registry_manifest,
)

_SHA=lambda b: "sha256:"+hashlib.sha256(b).hexdigest()
_SOURCE="a"*40
_REPO="127.0.0.1:50417/postmaster-v10-local-ci-only@"


def _json(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode("ascii")


class RealRegistryOriginalImageIdentityUnitTests(unittest.TestCase):
    def setUp(self):
        self.config={
            "os":"linux","architecture":"amd64",
            "rootfs":{"type":"layers",
                      "diff_ids":[_SHA(b"diff1"),_SHA(b"diff2")]},
            "config":{
                "User":"65532:65532",
                "Entrypoint":[
                    "/opt/venv/bin/python",
                    "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
                ],
                "Cmd":["python3"],
                "WorkingDir":"/opt/postmaster",
                "Labels":{
                    "org.opencontainers.image.revision":_SOURCE,
                    "com.postmaster.runtime.status":"PREPRODUCTION-NOT-DEPLOYABLE",
                    "com.postmaster.runtime.distribution":"NO-AUTO-UPDATE",
                    "com.postmaster.runtime.cutover":"DENIED",
                },
                "Env":[
                    "PATH=/opt/venv/bin:/usr/bin",
                    "POSTMASTER_V10_RUNNER_BIN=/opt/postmaster/bin/postmaster-plugin-runner",
                ],
            },
        }
        self.manifest={
            "schemaVersion":2,
            "mediaType":"application/vnd.docker.distribution.manifest.v2+json",
            "config":{"mediaType":"application/vnd.docker.container.image.v1+json",
                      "size":0,"digest":""},
            "layers":[
                {"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip",
                 "size":42,"digest":_SHA(b"layer1")},
                {"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip",
                 "size":75,"digest":_SHA(b"layer2")},
            ],
        }

    def _values(self):
        config_bytes=_json(self.config)
        self.manifest["config"]["digest"]=_SHA(config_bytes)
        self.manifest["config"]["size"]=len(config_bytes)
        manifest_bytes=_json(self.manifest)
        digest=_SHA(manifest_bytes)
        return {
            "manifest_bytes":manifest_bytes,
            "config_bytes":config_bytes,
            "remote_docker_content_digest":digest,
            "expected_original_image_id":_SHA(config_bytes),
            "expected_source_commit":_SOURCE,
            "docker_inspect_repository_digest":_REPO+digest,
            "explicit_preproduction_ci_only":True,
        }

    def verify(self,**changes):
        kwargs=self._values()
        kwargs.update(changes)
        return audit_original_v10_exact_remote_registry_manifest(**kwargs)

    def test_exact_remote_manifest_and_config_match_original_runnable_image(self):
        receipt=self.verify()
        self.assertTrue(receipt[
            "actual_remote_registry_manifest_content_sha256_verified"
        ])
        self.assertTrue(receipt[
            "actual_remote_registry_config_blob_sha256_verified"
        ])
        self.assertTrue(receipt[
            "original_source_built_image_config_id_equal_remote_config"
        ])
        self.assertTrue(receipt[
            "remote_registry_digest_distinct_from_archive_OCI_leaf_in_contract"
        ])
        self.assertFalse(receipt["actual_GHCR_publisher_identity_proven"])
        self.assertFalse(receipt["production_ready"])
        self.assertFalse(receipt["live_cutover_authorized"])

    def test_oci_manifest_accepted_only_with_full_exact_config(self):
        self.manifest["mediaType"]="application/vnd.oci.image.manifest.v1+json"
        self.manifest["config"]["mediaType"]="application/vnd.oci.image.config.v1+json"
        self.manifest["layers"][0]["mediaType"]="application/vnd.oci.image.layer.v1.tar+gzip"
        self.manifest["layers"][1]["mediaType"]="application/vnd.oci.image.layer.v1.tar"
        self.assertTrue(self.verify()[
            "original_uid65532_runtime_entrypoint_and_source_sha_bound"
        ])

    def test_remote_manifest_header_substitution_denied(self):
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(remote_docker_content_digest="sha256:"+"b"*64)

    def test_remote_payload_modified_after_header_denied(self):
        args=self._values()
        args["manifest_bytes"]+=b"\n"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_config_blob_identity_mismatch_denied(self):
        args=self._values()
        args["config_bytes"]+=b" "
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_source_revision_mismatch_denied(self):
        self.config["config"]["Labels"]["org.opencontainers.image.revision"]="f"*40
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_registry_source_metadata_cannot_claim_production(self):
        self.config["config"]["Labels"]["com.postmaster.runtime.cutover"]="ALLOWED"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_remote_image_must_not_run_root_or_wrong_python_entrypoint(self):
        self.config["config"]["User"]="0:0"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()
        self.config["config"]["User"]="65532:65532"
        self.config["config"]["Entrypoint"]=["/bin/sh"]
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_user_source_or_provider_secrets_never_in_image_env(self):
        self.config["config"]["Env"].append("SMTP_HOST=real-provider")
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()
        self.config["config"]["Env"][-1]="PORTAINER_API_TOKEN=secret"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_exposed_provider_ports_or_persistent_data_mount_denied(self):
        self.config["config"]["ExposedPorts"]={"587/tcp":{}}
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()
        self.config["config"].pop("ExposedPorts")
        self.config["config"]["Volumes"]={"/data":{}}
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_config_digest_and_inspect_original_id_must_match(self):
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(expected_original_image_id="sha256:"+"f"*64)

    def test_wrong_repository_or_inspect_different_registry_digest_denied(self):
        args=self._values()
        args["docker_inspect_repository_digest"]=(
            "ghcr.io/the-code-learner/postmaster@"+
            args["remote_docker_content_digest"]
        )
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_schema_v1_or_foreign_layer_manifest_denied(self):
        self.manifest["schemaVersion"]=1
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()
        self.manifest["schemaVersion"]=2
        self.manifest["layers"][0]["mediaType"]="application/vnd.oci.image.layer.nondistributable.v1.tar"
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_dangling_layer_count_or_duplicate_layer_denied(self):
        self.config["rootfs"]["diff_ids"].pop()
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()
        self.config["rootfs"]["diff_ids"].append(_SHA(b"diff2"))
        self.manifest["layers"][1]["digest"]=self.manifest["layers"][0]["digest"]
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify()

    def test_duplicate_json_keys_denied_even_with_valid_digests(self):
        args=self._values()
        raw=args["manifest_bytes"].replace(
            b'"schemaVersion":2',
            b'"schemaVersion":2,"schemaVersion":2',
        )
        args["manifest_bytes"]=raw
        args["remote_docker_content_digest"]=_SHA(raw)
        args["docker_inspect_repository_digest"]=(
            _REPO+args["remote_docker_content_digest"]
        )
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def _reencoded_registry_config(self):
        # Reencoding metadata may change config *SHA*, not a single
        # executable runtime parameter or byte of the original ordered
        # uncompressed rootfs.
        args=self._values()
        original_runtime=self.config["config"].copy()
        original_rootfs=self.config["rootfs"]["diff_ids"].copy()
        altered=json.loads(args["config_bytes"])
        altered["created"]="2032-01-01T00:00:00Z"
        remote_config=_json(altered)
        self.manifest["config"]["digest"]=_SHA(remote_config)
        self.manifest["config"]["size"]=len(remote_config)
        remote_manifest=_json(self.manifest)
        args.update({
            "manifest_bytes":remote_manifest,
            "config_bytes":remote_config,
            "remote_docker_content_digest":_SHA(remote_manifest),
            "docker_inspect_repository_digest":_REPO+_SHA(remote_manifest),
            "pinned_original_rootfs_diff_ids":original_rootfs,
            "pinned_original_runtime_config":original_runtime,
        })
        return args

    def test_reencoded_config_requires_full_original_runtime_and_rootfs_sha(self):
        receipt=audit_original_v10_exact_remote_registry_manifest(
            **self._reencoded_registry_config(),
        )
        self.assertTrue(receipt[
            "registry_config_rematerialization_explicitly_detected"
        ])
        self.assertTrue(receipt[
            "original_host_pinned_complete_rootfs_diffids_match_remote"
        ])
        self.assertTrue(receipt[
            "original_host_pinned_runtime_config_matches_remote"
        ])
        self.assertFalse(receipt[
            "original_source_built_image_config_id_equal_remote_config"
        ])
        self.assertFalse(receipt["production_ready"])

    def test_reencoded_config_without_pinned_original_rootfs_denied(self):
        args=self._reencoded_registry_config()
        args.pop("pinned_original_rootfs_diff_ids")
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_reencoded_config_without_pinned_original_runtime_denied(self):
        args=self._reencoded_registry_config()
        args.pop("pinned_original_runtime_config")
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_reencoded_config_one_changed_original_rootfs_diffid_denied(self):
        args=self._reencoded_registry_config()
        args["pinned_original_rootfs_diff_ids"][0]=_SHA(b"other")
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_reencoded_config_rootfs_order_changed_denied(self):
        args=self._reencoded_registry_config()
        args["pinned_original_rootfs_diff_ids"].reverse()
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_reencoded_config_changed_execution_environment_denied(self):
        args=self._reencoded_registry_config()
        changed=json.loads(args["config_bytes"])
        changed["config"]["Env"].append("UNEXPECTED=value")
        raw=_json(changed)
        self.manifest["config"]["digest"]=_SHA(raw)
        self.manifest["config"]["size"]=len(raw)
        man=_json(self.manifest)
        args.update({
            "config_bytes":raw,"manifest_bytes":man,
            "remote_docker_content_digest":_SHA(man),
            "docker_inspect_repository_digest":_REPO+_SHA(man),
        })
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_reencoded_registry_manifest_digest_no_longer_pinned_denied(self):
        args=self._reencoded_registry_config()
        args["remote_docker_content_digest"]="sha256:"+"f"*64
        with self.assertRaises(V10RealRegistryIdentityDenied):
            audit_original_v10_exact_remote_registry_manifest(**args)

    def test_no_explicit_ci_authority_denied(self):
        with self.assertRaises(V10RealRegistryIdentityDenied):
            self.verify(explicit_preproduction_ci_only=False)


if __name__=="__main__":
    unittest.main()
