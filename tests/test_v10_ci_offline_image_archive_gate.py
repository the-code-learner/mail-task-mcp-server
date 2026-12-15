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
_ENTRY=["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"]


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

    def verify(self,*,source=_SOURCE,sha=None,allow=False,version=None):
        if sha is None:
            sha=hashlib.sha256(self.archive.read_bytes()).hexdigest()
        return audit_original_offline_image_archive(
            archive=self.archive,expected_archive_sha256=sha,
            expected_source_sha=source,explicit_development_opt_in=allow,
            expected_candidate_version=version,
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

    def test_beta_candidate_version_bound_to_actual_oci_config(self):
        self.labels["org.opencontainers.image.version"]="10.0.0-beta.1"
        self._create_oci()
        result=self.verify(allow=True,version="10.0.0-beta.1")
        self.assertEqual(result["source_candidate_version"],"10.0.0-beta.1")
        self.assertTrue(result["candidate_version_config_label_verified"])
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["live_cutover_authorized"])

    def test_beta_candidate_missing_or_different_config_version_refused(self):
        for label in (None,"10.0.0-beta.2","9.8.11-beta.2","10.0.0"):
            with self.subTest(label=label):
                self.labels.pop("org.opencontainers.image.version",None)
                if label is not None:
                    self.labels["org.opencontainers.image.version"]=label
                self._create_oci()
                with self.assertRaises(V10OfflineImageArchiveDenied):
                    self.verify(allow=True,version="10.0.0-beta.1")

    def test_noncanonical_candidate_version_refused_even_when_label_matches(self):
        for value in ("v10.0.0-beta.1","10.0.0-beta1","10.0.0-beta.01","9.8.11-beta.2","10.0.0"):
            with self.subTest(value=value):
                self.labels["org.opencontainers.image.version"]=value
                self._create_oci()
                with self.assertRaises(V10OfflineImageArchiveDenied):
                    self.verify(allow=True,version=value)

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


    def _create_oci(self,*,mutate_blob=False,wrong_config_digest=False,
                    broken_index=False,with_repositories=False):
        # Actual new GitHub runner Docker-save format: one OCI manifest
        # and a Docker compatibility manifest.json, all content-addressed.
        layer=b"original-synthetic-disposable-rootfs-layer"
        layer_sha=hashlib.sha256(layer).hexdigest()
        self.config["rootfs"]["diff_ids"]=["sha256:"+layer_sha]
        configbytes=_encoded(self.config)
        configsha=hashlib.sha256(configbytes).hexdigest()
        linked={
            "schemaVersion":2,
            "mediaType":"application/vnd.oci.image.manifest.v1+json",
            "config":{
                "mediaType":"application/vnd.oci.image.config.v1+json",
                "digest":"sha256:"+(
                    "f"*64 if wrong_config_digest else configsha
                ),
                "size":len(configbytes),
            },
            "layers":[{
                "mediaType":"application/vnd.oci.image.layer.v1.tar",
                "digest":"sha256:"+layer_sha,"size":len(layer),
            }],
        }
        linkedbytes=_encoded(linked)
        linkedsha=hashlib.sha256(linkedbytes).hexdigest()
        manifest=_encoded([{
            "Config":"blobs/sha256/"+configsha,
            "RepoTags":[_TAG],
            "Layers":["blobs/sha256/"+layer_sha],
        }])
        index=_encoded({
            "schemaVersion":2,
            "manifests":[{
                "mediaType":"application/vnd.oci.image.manifest.v1+json",
                "digest":"sha256:"+(
                    "f"*64 if broken_index else linkedsha
                ),
                "size":len(linkedbytes),
            }],
        })
        files={
            "manifest.json":manifest,
            "oci-layout":_encoded({"imageLayoutVersion":"1.0.0"}),
            "index.json":index,
            "blobs/sha256/"+configsha:configbytes,
            "blobs/sha256/"+linkedsha:linkedbytes,
            "blobs/sha256/"+layer_sha:(
                b"tampered-rootfs-after-digest" if mutate_blob else layer
            ),
        }
        if with_repositories:
            files["repositories"]=b"{}"
        with tarfile.open(self.archive,"w",format=tarfile.GNU_FORMAT) as tar:
            for name,data in files.items():
                entry=tarfile.TarInfo(name)
                entry.size=len(data)
                tar.addfile(entry,io.BytesIO(data))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_real_new_docker_oci_layout_byte_addressed_export_is_verified(self):
        sha=self._create_oci()
        result=self.verify(sha=sha,allow=True)
        self.assertTrue(result["modern_oci_layout_digests_verified"])
        self.assertEqual(result["docker_layer_count"],1)
        self.assertFalse(result["production_ready"])

    def test_new_oci_layer_blob_wrong_digest_denied_even_with_new_tar_sha(self):
        self._create_oci(mutate_blob=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_new_oci_index_descriptor_missing_blob_denied(self):
        self._create_oci(broken_index=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_new_oci_manifest_config_descriptor_rebinding_denied(self):
        self._create_oci(wrong_config_digest=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_legacy_repositories_cannot_mix_with_modern_oci_layout(self):
        self._create_oci(with_repositories=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)


    def _create_nested_oci(self,*,duplicate=False,wrong_child=False,
                           extra_unrelated=False):
        self._create_oci()
        with tarfile.open(self.archive,"r:") as tar:
            members={m.name:tar.extractfile(m).read()
                     for m in tar if m.isfile()}
        original_index=json.loads(members["index.json"])
        image_desc=original_index["manifests"][0]
        if wrong_child:
            image_desc=dict(image_desc,digest="sha256:"+"f"*64)
        wrapper={"schemaVersion":2,"manifests":[
            image_desc,*([image_desc] if duplicate else [])
        ]}
        if extra_unrelated:
            wrapper["manifests"].append(dict(
                image_desc,digest="sha256:"+"c"*64
            ))
        raw=_encoded(wrapper)
        name="blobs/sha256/"+hashlib.sha256(raw).hexdigest()
        members[name]=raw
        original_index["manifests"]=[{
            "digest":"sha256:"+name.rsplit("/",1)[1],
            "size":len(raw),
        }]
        members["index.json"]=_encoded(original_index)
        with tarfile.open(self.archive,"w",format=tarfile.GNU_FORMAT) as tar:
            for path,data in members.items():
                entry=tarfile.TarInfo(path)
                entry.size=len(data)
                tar.addfile(entry,io.BytesIO(data))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_real_containerd_nested_oci_manifest_index_chain_verified(self):
        sha=self._create_nested_oci()
        result=self.verify(sha=sha,allow=True)
        self.assertTrue(result["modern_oci_layout_digests_verified"])
        self.assertTrue(result["modern_oci_manifest_index_depth_verified"])
        self.assertEqual(result["docker_layer_count"],1)

    def test_nested_oci_replay_of_same_image_descriptor_rejected(self):
        self._create_nested_oci(duplicate=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_nested_oci_image_index_wrong_blob_sha_refused(self):
        self._create_nested_oci(wrong_child=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_nested_oci_unreviewed_second_manifest_is_refused(self):
        self._create_nested_oci(extra_unrelated=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)


    def _create_attested_oci(self,*,bad_platform=False,wrong_ref=False,
                             wrong_attestation_blob=False,unknown_media=False):
        self._create_nested_oci()
        with tarfile.open(self.archive,"r:") as tar:
            members={m.name:tar.extractfile(m).read()
                     for m in tar if m.isfile()}
        index=json.loads(members["index.json"])
        previous="blobs/sha256/"+index["manifests"][0]["digest"].split(":",1)[1]
        wrapper=json.loads(members.pop(previous))
        original_image=wrapper["manifests"][0]
        config=b"{}"
        evidence=b'{"_type":"https://in-toto.io/Statement/v1","subject":[]}'
        configsha=hashlib.sha256(config).hexdigest()
        evidencesha=hashlib.sha256(evidence).hexdigest()
        members["blobs/sha256/"+configsha]=config
        members["blobs/sha256/"+evidencesha]=(
            b"altered-in-toto" if wrong_attestation_blob else evidence
        )
        attestation={
            "schemaVersion":2,
            "config":{
                "mediaType":"application/vnd.oci.empty.v1+json",
                "digest":"sha256:"+configsha,"size":len(config),
            },
            "layers":[{
                "mediaType":(
                    "application/vnd.oci.image.layer.v1.tar"
                    if unknown_media else "application/vnd.in-toto+json"
                ),
                "digest":"sha256:"+evidencesha,"size":len(evidence),
            }],
        }
        raw=_encoded(attestation)
        attsha=hashlib.sha256(raw).hexdigest()
        members["blobs/sha256/"+attsha]=raw
        wrapper["manifests"].append({
            "digest":"sha256:"+attsha,"size":len(raw),
            "platform":{
                "architecture":"amd64" if bad_platform else "unknown",
                "os":"unknown",
            },
            "annotations":{
                "vnd.docker.reference.type":"attestation-manifest",
                "vnd.docker.reference.digest":(
                    "sha256:"+"f"*64 if wrong_ref else original_image["digest"]
                ),
            },
        })
        wrapraw=_encoded(wrapper)
        wrapsha=hashlib.sha256(wrapraw).hexdigest()
        members["blobs/sha256/"+wrapsha]=wrapraw
        index["manifests"]=[{
            "digest":"sha256:"+wrapsha,"size":len(wrapraw),
        }]
        members["index.json"]=_encoded(index)
        with tarfile.open(self.archive,"w",format=tarfile.GNU_FORMAT) as tar:
            for path,data in members.items():
                entry=tarfile.TarInfo(path)
                entry.size=len(data)
                tar.addfile(entry,io.BytesIO(data))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_buildkit_oci_one_image_plus_sha_bound_attestation_is_valid(self):
        sha=self._create_attested_oci()
        result=self.verify(sha=sha,allow=True)
        self.assertTrue(result["modern_oci_layout_digests_verified"])
        self.assertTrue(result["modern_oci_optional_in_toto_attestation_verified"])

    def test_buildkit_attestation_cannot_be_a_second_runnable_image(self):
        self._create_attested_oci(bad_platform=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_buildkit_attestation_must_reference_exact_primary_image(self):
        self._create_attested_oci(wrong_ref=True)
        with self.assertRaises(V10OfflineImageArchiveDenied):
            self.verify(allow=True)

    def test_buildkit_attestation_invalid_blob_or_media_type_denied(self):
        for bad in (
            dict(wrong_attestation_blob=True),
            dict(unknown_media=True),
        ):
            with self.subTest(bad=bad):
                self._create_attested_oci(**bad)
                with self.assertRaises(V10OfflineImageArchiveDenied):
                    self.verify(allow=True)


if __name__=="__main__":
    unittest.main()
