"""Eight deterministic original image vs Portainer CE authorization fences.

The actual Core+Rust source-built image is tested through REAL Portainer CE,
not mocked, in the mandatory upstream full OCI Docker CI. These focused
cases validate only host admission/Compose and fail-closed error handling.
No registry, Docker, real Portainer, original user data or network here.
"""
from __future__ import annotations

import json
import os
import subprocess
import unittest
from unittest.mock import patch

from v10_actual_portainer_ce_docker_engine_compatibility import (
    _ORIGINAL_IMAGE, _admit_real_original_image, _original_image_compose,
    _original_actual_docker_smoke, _original_core_production_entrypoint_still_denied,
    ActualPortainerCEIsolatedCITestDenied,
)


class SourceLockedPortainerCERealImageAdmissibilityTests(unittest.TestCase):
    def setUp(self):
        self.commit="a"*40
        self.image_id="sha256:"+"b"*64
        self.payload={
            "Id":self.image_id,"Architecture":"amd64","Os":"linux",
            "Config":{
                "User":"65532:65532",
                "Entrypoint":[
                    "/opt/venv/bin/python",
                    "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
                ],
                "Labels":{
                    "org.opencontainers.image.revision":self.commit,
                    "com.postmaster.runtime.status":"PREPRODUCTION-NOT-DEPLOYABLE",
                    "com.postmaster.runtime.cutover":"DENIED",
                    "com.postmaster.runtime.migration":"NOT-PERFORMED",
                },
            },
        }
        self.env={
            "POSTMASTER_V10_CE_ORIGINAL_SOURCE_BUILT":"1",
            "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
        }

    def _audit(self,*,data=None,commit=None,env=None):
        def fake_docker(*args,**kwargs):
            self.assertEqual(args,(
                "image","inspect",_ORIGINAL_IMAGE,"--format","{{json .}}",
            ))
            return json.dumps(self.payload if data is None else data).encode()
        with patch.dict(os.environ,self.env if env is None else env,clear=False):
            with patch(
                "v10_actual_portainer_ce_docker_engine_compatibility._docker",
                side_effect=fake_docker,
            ):
                return _admit_real_original_image(
                    self.commit if commit is None else commit,
                )

    def test_exact_original_source_image_SHA_labels_and_nonroot_entrypoint(self):
        self.assertEqual(self._audit(),self.image_id)

    def test_no_image_request_in_original_synthetic_CE_mode(self):
        with patch.dict(os.environ,{
            "POSTMASTER_V10_CE_ORIGINAL_SOURCE_BUILT":"",
        }):
            with patch(
                "v10_actual_portainer_ce_docker_engine_compatibility._docker",
                side_effect=AssertionError("no image lookup allowed"),
            ):
                self.assertIsNone(_admit_real_original_image(None))

    def test_no_CI_source_builder_authority_refused(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._audit(env={
                "POSTMASTER_V10_CE_ORIGINAL_SOURCE_BUILT":"",
                "POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
            })

    def test_wrong_original_source_git_commit_refused(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._audit(commit="f"*40)

    def test_mismatched_runtime_image_digest_refused(self):
        payload=json.loads(json.dumps(self.payload))
        payload["Id"]="not-a-real-OCI-digest"
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._audit(data=payload)

    def test_relabelled_production_or_unprivileged_runtime_refused(self):
        for mutation in ("user","status","cutover","entry"):
            payload=json.loads(json.dumps(self.payload))
            cfg=payload["Config"]
            if mutation=="user":cfg["User"]="0:0"
            if mutation=="status":cfg["Labels"]["com.postmaster.runtime.status"]="PRODUCTION"
            if mutation=="cutover":cfg["Labels"]["com.postmaster.runtime.cutover"]="ALLOW"
            if mutation=="entry":cfg["Entrypoint"]=["/bin/sh"]
            with self.subTest(mutation=mutation):
                with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
                    self._audit(data=payload)

    def test_real_CE_original_image_is_no_pull_nonroot_no_volume_no_port_CI_probe(self):
        compose=_original_image_compose()
        for field in (
            "image: "+_ORIGINAL_IMAGE,
            "pull_policy: never",
            "command: ['--ci-synthetic-smoke']",
            "network_mode: none",
            "read_only: true",
            "user: '65532:65532'",
            "restart: 'no'",
            "cap_drop: ['ALL']",
            "no-new-privileges:true",
        ):
            self.assertIn(field,compose)
        for forbidden in (
            "ports:","volumes:","/data","/var/run/docker.sock",
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","--core",
            "privileged: true","pull_policy: always",
        ):
            self.assertNotIn(forbidden,compose)

    def test_original_live_Core_unapproved_starts_must_fail_code_71(self):
        def check(argv,**kwargs):
            self.assertEqual(argv[0],"docker")
            self.assertEqual(argv[1],"run")
            self.assertIn("--network=none",argv)
            self.assertIn("--read-only",argv)
            self.assertIn("--cap-drop=ALL",argv)
            self.assertIn("--core",argv)
            self.assertIn(_ORIGINAL_IMAGE,argv)
            return subprocess.CompletedProcess(
                argv,71,b"",b"v10 isolated runtime entrypoint denied\n",
            )
        with patch(
            "v10_actual_portainer_ce_docker_engine_compatibility.subprocess.run",
            side_effect=check,
        ):
            _original_core_production_entrypoint_still_denied()
        with patch(
            "v10_actual_portainer_ce_docker_engine_compatibility.subprocess.run",
            return_value=subprocess.CompletedProcess(["docker"],0,b"",b""),
        ):
            with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
                _original_core_production_entrypoint_still_denied()


if __name__=="__main__":
    unittest.main()
