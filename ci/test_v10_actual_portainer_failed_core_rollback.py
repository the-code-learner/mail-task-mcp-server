"""ACTUAL source Core fail-start Portainer CE rollback admission regressions.

Fast deterministic unit tests contain no actual Portainer/Docker call; the
source-built OCI GitHub CI invokes the same implementation against REAL CE.
Failures are intentionally NOT converted into a successful health receipt.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from v10_actual_portainer_ce_docker_engine_compatibility import (
    ActualPortainerCEIsolatedCITestDenied,
    _original_image_compose,
    _original_actual_docker_smoke,
    run_disposable_real_portainer_ce_compatibility,
)

_COMMIT="a"*40
_IMAGE="sha256:"+"b"*64
_ID="c"*64
_STACK="postmaster-v10-ci-failed-core-only"

def _row(*,exit_code=71,command="--core",restart=0,policy="no",
         status="exited",image=_IMAGE):
    return {
        "Image":image,"RestartCount":restart,"Mounts":[],
        "Config":{
            "User":"65532:65532",
            "Labels":{
                "org.opencontainers.image.revision":_COMMIT,
                "com.postmaster.runtime.cutover":"DENIED",
            },
            "Cmd":[command],
            "Entrypoint":[
                "/opt/venv/bin/python",
                "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
            ],
        },
        "HostConfig":{
            "NetworkMode":"none","Init":True,
            "RestartPolicy":{"Name":policy,"MaximumRetryCount":0},
            "ReadonlyRootfs":True,
            "Privileged":False,"Binds":None,"PortBindings":None,
        },
        "State":{
            "Running":status=="running",
            "Status":status,"ExitCode":exit_code,
            "Restarting":False,"OOMKilled":False,
        },
    }

class ActualPortainerOriginalCoreFailedStartupSafetyTests(unittest.TestCase):
    def _inspect(self,*,first=None,later=None,expected_code=71):
        first=first or _row()
        later=later or first
        trace=[]
        def docker(*args,**kwargs):
            trace.append(args)
            if args[:2]==("ps","--all"):
                return (_ID+"\n").encode()
            if args==("inspect",_ID):
                count=sum(x==("inspect",_ID) for x in trace)
                return json.dumps([first if count==1 else later]).encode()
            if args==("logs",_ID):
                return b""
            raise AssertionError("unexpected Docker operation")
        with patch(
            "v10_actual_portainer_ce_docker_engine_compatibility._docker",
            side_effect=docker,
        ),patch(
            "v10_actual_portainer_ce_docker_engine_compatibility.time.sleep",
            return_value=None,
        ):
            _original_actual_docker_smoke(
                _STACK,_IMAGE,_COMMIT,expected_exit_code=expected_code,
            )
        return trace

    def test_refused_original_core_compose_is_inert_and_no_auto_restart(self):
        compose=_original_image_compose(scenario="refused_core")
        for field in (
            "command: ['--core']",
            "restart: 'no'",
            "init: true",
            "pull_policy: never",
            "network_mode: none",
            "read_only: true",
            "user: '65532:65532'",
            "cap_drop: ['ALL']",
        ):
            self.assertIn(field,compose)
        for forbidden in (
            "ports:","volumes:","/data","/var/run/docker.sock",
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD",
            "network_mode: host","privileged: true",
            "restart: always","pull_policy: always",
        ):
            self.assertNotIn(forbidden,compose)

    def test_validated_source_built_core_refusal_exits_71_and_stays_terminal(self):
        trace=self._inspect()
        self.assertEqual(sum(args==("inspect",_ID) for args in trace),2)
        self.assertNotIn(("logs",_ID),trace)

    def test_original_smoke_exit_zero_remains_a_separate_success_mode(self):
        trace=self._inspect(
            first=_row(exit_code=0,command="--ci-synthetic-smoke"),
            expected_code=0,
        )
        self.assertEqual(sum(args==("inspect",_ID) for args in trace),1)

    def test_refused_core_exiting_zero_is_not_health_success(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._inspect(first=_row(exit_code=0))

    def test_refused_core_uncaught_error_other_than_71_is_not_approval(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._inspect(first=_row(exit_code=137))

    def test_failed_candidate_any_restart_attempt_denied(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._inspect(first=_row(restart=1))

    def test_failed_candidate_auto_restart_policy_denied(self):
        for name in ("always","on-failure","unless-stopped"):
            with self.subTest(name=name):
                with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
                    self._inspect(first=_row(policy=name))

    def test_failed_candidate_restarts_during_hold_is_denied(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._inspect(later=_row(status="running"))

    def test_failed_candidate_changes_source_image_after_hold_denied(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._inspect(later=_row(exit_code=0))
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._inspect(first=_row(image="sha256:"+"f"*64))

    def test_unknown_candidate_scenario_always_denied(self):
        for mode in ("", "production", "smoke ", "refused_core\x00", "fresh"):
            with self.subTest(mode=repr(mode)):
                with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
                    _original_image_compose(scenario=mode)

    def test_original_core_refusal_requires_verified_source_image(self):
        with patch(
            "v10_actual_portainer_ce_docker_engine_compatibility._environment",
            return_value=None,
        ),patch(
            "v10_actual_portainer_ce_docker_engine_compatibility._admit_real_original_image",
            side_effect=AssertionError("cannot validate any synthetic source"),
        ):
            with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
                run_disposable_real_portainer_ce_compatibility(
                    candidate_scenario="refused_core",
                )

    def test_refused_core_never_reclassified_as_CI_smoke_without_explicit_mode(self):
        with self.assertRaises(ActualPortainerCEIsolatedCITestDenied):
            self._inspect(
                first=_row(exit_code=71,command="--core"),
                expected_code=0,
            )

if __name__=="__main__":
    unittest.main()
