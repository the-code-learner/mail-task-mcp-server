"""Docker classic/config versus containerd/index image IDs: exact SHA graph.

All fixtures are disposable; nothing calls docker, GHCR or a provider.
"""
from __future__ import annotations
import unittest

from v10_local_registry_pulled_identity import (
    V10PulledOCIIdentityDenied,
    verify_original_v10_docker_pulled_registry_identity,
)

def sha(ch:str)->str:
    return "sha256:"+ch*64

_ROOT=sha("a")
_CHILD=sha("b")
_CONFIG=sha("c")
_SOURCE=sha("d")
_OTHER=sha("e")
_REPO="127.0.0.1:50417/postmaster-v10-local-ci-only@"


class OriginalPullImmutableOCIIndexRuntimeIdentityTests(unittest.TestCase):
    def setUp(self):
        self.runtime={
            "User":"65532:65532",
            "Entrypoint":[
                "/opt/venv/bin/python",
                "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
            ],
            "Cmd":["python3"],
            "WorkingDir":"/opt/postmaster",
            "Env":["PATH=/opt/venv/bin:/usr/bin"],
            "Labels":{
                "com.postmaster.runtime.status":"PREPRODUCTION-NOT-DEPLOYABLE",
                "com.postmaster.runtime.cutover":"DENIED",
                "com.postmaster.runtime.distribution":"NO-AUTO-UPDATE",
            },
            "ExposedPorts":None,
            "Volumes":None,
            "OnBuild":[],
            "StopSignal":"SIGTERM",
            "Healthcheck":None,
            "Shell":None,
            "ArgsEscaped":False,
            "NetworkDisabled":False,
            "Hostname":"",
            "Domainname":"",
            "MacAddress":"",
            "AttachStdin":False,
            "AttachStdout":False,
            "AttachStderr":False,
            "Tty":False,
            "OpenStdin":False,
            "StdinOnce":False,
        }
        self.params={
            "pulled_id":_ROOT,
            "pulled_repo_digests":[_REPO+_ROOT],
            "pulled_rootfs_diff_ids":[sha("1"),sha("2")],
            "pulled_runtime":self.runtime.copy(),
            "source_image_id":_SOURCE,
            "source_rootfs_diff_ids":[sha("1"),sha("2")],
            "source_runtime":self.runtime.copy(),
            "verified_remote_top_digest":_ROOT,
            "verified_remote_runnable_digest":_CHILD,
            "verified_remote_config_digest":_CONFIG,
            "explicit_preproduction_only":True,
        }

    def check(self,**changes):
        return verify_original_v10_docker_pulled_registry_identity(
            **{**self.params,**changes},
        )

    def test_containerd_image_id_is_verified_index_digest_not_config(self):
        r=self.check()
        self.assertTrue(r[
            "actual_local_docker_image_id_member_of_verified_OCI_graph"
        ])
        self.assertTrue(r[
            "actual_pulled_all_uncompressed_source_rootfs_diffids_match"
        ])
        self.assertFalse(r["production_ready"])

    def test_containerd_image_id_is_selected_runnable_child_digest(self):
        self.assertTrue(self.check(pulled_id=_CHILD)[
            "actual_docker_pull_by_immutable_registry_repo_digest_verified"
        ])

    def test_classic_image_id_is_remote_config_sha(self):
        self.assertTrue(self.check(pulled_id=_CONFIG)[
            "actual_pulled_full_first_party_runtime_contract_match"
        ])

    def test_original_store_image_id_is_trusted_if_full_runtime_matches(self):
        self.assertTrue(self.check(pulled_id=_SOURCE)[
            "actual_pulled_full_first_party_runtime_contract_match"
        ])

    def test_unknown_image_id_must_not_be_treated_as_OCI_graph(self):
        with self.assertRaises(V10PulledOCIIdentityDenied):
            self.check(pulled_id=_OTHER)

    def test_wrong_repository_digest_even_with_matching_image_denied(self):
        with self.assertRaises(V10PulledOCIIdentityDenied):
            self.check(pulled_repo_digests=[_REPO+_CHILD])

    def test_empty_repo_digest_or_foreign_registry_denied(self):
        for digests in ([],["ghcr.io/third-party/postmaster@"+_ROOT]):
            with self.subTest(digests=digests):
                with self.assertRaises(V10PulledOCIIdentityDenied):
                    self.check(pulled_repo_digests=digests)

    def test_reordered_or_modified_source_rootfs_diffid_denied(self):
        for layers in ([sha("2"),sha("1")],[sha("1"),sha("e")]):
            with self.subTest(layers=layers):
                with self.assertRaises(V10PulledOCIIdentityDenied):
                    self.check(pulled_rootfs_diff_ids=layers)

    def test_changed_command_label_or_user_denied(self):
        for field,value in [
            ("Entrypoint",["/bin/sh"]),
            ("User","0:0"),
            ("Cmd",["--core"]),
            ("ExposedPorts",{"587/tcp":{}}),
            ("Env",["POSTMASTER_V10_DEV_ONLY=0"]),
        ]:
            with self.subTest(field=field):
                updated={**self.runtime,field:value}
                with self.assertRaises(V10PulledOCIIdentityDenied):
                    self.check(pulled_runtime=updated)

    def test_unknown_healthcheck_or_different_host_network_denied(self):
        for key,value in (
            ("Healthcheck",{"Test":["CMD","curl","/"]}),
            ("NetworkDisabled",True),
            ("Shell",["/bin/sh","-c"]),
            ("Tty",True),
        ):
            with self.subTest(key=key):
                altered={**self.runtime,key:value}
                with self.assertRaises(V10PulledOCIIdentityDenied):
                    self.check(pulled_runtime=altered)

    def test_no_explicit_preproduction_optin_is_denied(self):
        with self.assertRaises(V10PulledOCIIdentityDenied):
            self.check(explicit_preproduction_only=False)


if __name__=="__main__":
    unittest.main()
