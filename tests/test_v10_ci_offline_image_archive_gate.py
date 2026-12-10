"""21 stdlib-only OCI portability, source, isolation and tamper gates.

Use tiny hand-built Docker-save tar fixtures, never docker/docker daemon,
network, a user volume, or actual secrets. Real byte-size original image
export/import roundtrip is mandatory separately in GitHub CI.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from v10_offline_image_archive_gate import (
    V10OfflineImageArchiveDenied,
    audit_original_offline_image_archive,
    _member_name,
)

_SOURCE="a"*40
_TAG="postmaster-v10-local-ci-only:smoke"
_LAYER="b"*64+"/layer.tar"
_ENTRY=["/opt/venv/bin/python","/opt/postmaster/ci/v10_container_boot_probe.py"]


def _encoded(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode("utf-8")


class RealOfflineImageArchiveAdmissibilityTests(unittest.TestCase):
    def setUp(self):
        self.private=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-image-archive-gate-",
        )
        self.addCleanup(self.private.cleanup)
        self.archive=Path(self.private.name)/"candidate.tar"
        self.labels={
            "com.postmaster.runtime.status":"PREPRODUCTION-NOT-DEPLOYABLE",
            "com.postmaster.runtime.cutover":"DENIED",
            "com.postmaster.runtime.network":"DISABLED-IN-CI",
            "com.postmaster.runtime.migration":"NOT-PERFORMED",
            "com.postmaster.runtime.distribution":"NO-AUTO-UPDATE",
            "org.opencontainers.image.revision":_SOURCE,
        }
        self.config={
            "os":"linux","architecture":"amd64",
            "rootfs":{"type":"layers","diff_ids":["sha256:"+"e"*64]},
            "config":{
                "User":"65532:65532",
                "Entrypoint":_ENTRY,
                "Cmd":["python3"],
                "WorkingDir":"/opt/postmaster",
                "Env":[
                    "PATH=/opt/venv/bin:/usr/bin",
                    "POSTMASTER_V10_RUNNER_BIN=/opt/postmaster/bin/postmaster-plugin-runner",
                ],
                "ExposedPorts":None,
                "Volumes":None,
                "Labels":self.labels,
            },
        }
        self.manifest=None
        self.extra={}
        self.omit_repositories=False

    def _create(self,*,other_config=None,other_manifest=None):
        config=self.config if other_config is None else other_config
        config_bytes=_encoded(config)
        config_name=hashlib.sha256(config_bytes).hexdigest()+".json"
        manifest={
            "Config":config_name,
            "RepoTags":[_TAG],
            "Layers":[_LAYER],
        } if other_manifest is None else deepcopy(other_manifest)
        if self.manifest is not None:
            manifest=deepcopy(self.manifest)
            manifest["Config"]=config_name
        members={
            config_name:config_bytes,
            "manifest.json":_encoded([manifest]),
            _LAYER:b"non-operational-synthetic-layer",
        }
        if not self.omit_repositories:
            members["repositories"]=_encoded(
                {"postmaster-v10-local-ci-only":{"smoke":"b"*64}}
            )
        members.update(self.extra)
        with tarfile.open(self.archive,"w",format=tarfile.GNU_FORMAT) as tar:
            for name,data in members.items():
                entry=tarfile.TarInfo(name)
                entry.size=len(data)
                tar.addfile(entry,io.BytesIO(data))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def verify(self,*,source=_SOURCE,sha=None,allow=False):
        if sha is None:
            sha=hashlib.sha256(self.archive.read_bytes()).hexdigest()
        return audit_original_offline_image_archive(
            archive=self.archive,expected_archive_sha256=sha,
            expected_source_sha=source,explicit_development_opt_in=allow,
        )

    def assert_denied(self):
        self._create()
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_exact_single_nonroot_deny_cutover_original_image_passes(self):
        sha=self._create()
        result=self.verify(sha=sha,allow=True)
        self.assertTrue(result["archive_sha256_verified"])
        self.assertTrue(result["nonroot_entrypoint_verified"])
        self.assertTrue(result["no_exposed_ports_or_volumes"])
        self.assertEqual(result["docker_layer_count"],1)
        self.assertEqual(result["original_git_commit_sha"],_SOURCE)
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])
        self.assertFalse(result["image_reimport_and_boot_tested"])
        self.assertFalse(result["upstream_publisher_signature_verified"])

    def test_missing_explicit_ci_authority_denied(self):
        self._create()
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify()

    def test_tampered_whole_archive_refused_with_external_sha(self):
        original=self._create()
        with self.archive.open("ab") as out:
            out.write(b"altered outside signed digest")
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(sha=original,allow=True)

    def test_changed_original_source_sha_denied(self):
        self._create()
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(source="f"*40,allow=True)

    def test_bad_image_tag_cannot_auto_update_v9(self):
        self.manifest={"Config":"replaced","RepoTags":["postmaster-mcp:latest"],
                       "Layers":[_LAYER]}
        self.assert_denied()

    def test_multiple_exported_images_denied(self):
        original=self._create()
        with tarfile.open(self.archive,"r:") as tar:
            config_name=next(x.name for x in tar.getmembers()
                             if x.name.endswith(".json")
                             and x.name!="manifest.json")
        self.extra["manifest.json"]=_encoded([
            {"Config":config_name,"RepoTags":[_TAG],"Layers":[_LAYER]},
            {"Config":config_name,"RepoTags":[_TAG],"Layers":[_LAYER]},
        ])
        self.assert_denied()

    def test_archive_cannot_install_as_root(self):
        self.config["config"]["User"]="root"
        self.assert_denied()

    def test_changed_entrypoint_cannot_start_v9_server(self):
        self.config["config"]["Entrypoint"]=["/usr/bin/python3","-m","postmaster.server"]
        self.assert_denied()

    def test_default_command_may_not_switch_to_unguarded_daemon(self):
        self.config["config"]["Cmd"]=["-m","postmaster.server"]
        self.assert_denied()

    def test_exposed_smtp_or_http_ports_denied(self):
        self.config["config"]["ExposedPorts"]={"587/tcp":{}}
        self.assert_denied()

    def test_auto_created_volume_cannot_mount_live_v9(self):
        self.config["config"]["Volumes"]={"/data":{}}
        self.assert_denied()

    def test_signed_image_prod_label_cannot_be_promoted(self):
        self.labels["com.postmaster.runtime.cutover"]="AUTHORIZED"
        self.assert_denied()

    def test_implicit_auto_update_distribution_label_denied(self):
        self.labels["com.postmaster.runtime.distribution"]="LATEST"
        self.assert_denied()

    def test_secret_inherited_from_base_image_denied(self):
        self.config["config"]["Env"].append("MAIL_PASSWORD=nonproduction-test")
        self.assert_denied()

    def test_dev_only_opt_in_baked_into_image_denied(self):
        self.config["config"]["Env"].append("POSTMASTER_V10_DEV_ONLY=1")
        self.assert_denied()

    def test_wrong_cpu_architecture_or_os_denied(self):
        self.config["architecture"]="arm64"
        self.assert_denied()

    def test_missing_manifest_repositories_denied(self):
        self.omit_repositories=True
        self.assert_denied()

    def test_unknown_layer_not_present_in_tar_denied(self):
        self.manifest={
            "Config":"replaced","RepoTags":[_TAG],
            "Layers":["c"*64+"/layer.tar"],
        }
        self.assert_denied()

    def test_path_traversal_absolute_dotdot_symlink_spelling_denied(self):
        for name in (
            "../etc/passwd","/etc/passwd","bad/../layer.tar",
            "nested\\file","./manifest.json","nested//layer.tar",
            "evil\nname","",
        ):
            with self.subTest(name=name):
                with self.assertRaises(V10OfflineImageArchiveDenied):
                    _member_name(name)

    def test_duplicate_manifest_json_archive_member_denied(self):
        self._create()
        with tarfile.open(self.archive,"a",format=tarfile.GNU_FORMAT) as tar:
            data=_encoded([{"Config":"untrusted.json"}])
            entry=tarfile.TarInfo("manifest.json")
            entry.size=len(data)
            tar.addfile(entry,io.BytesIO(data))
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_archive_symlink_member_denied(self):
        self._create()
        with tarfile.open(self.archive,"a",format=tarfile.GNU_FORMAT) as tar:
            entry=tarfile.TarInfo("danger")
            entry.type=tarfile.SYMTYPE
            entry.linkname="../../etc/passwd"
            tar.addfile(entry)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)


if __name__=="__main__":
    unittest.main()
