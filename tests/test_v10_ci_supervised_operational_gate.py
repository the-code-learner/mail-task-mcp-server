"""Static and actual framed-protocol checks for the CI-only original Core watchdog.

These tests cannot turn the fixture into an installer, SMTP worker or
production readiness oracle. No real network, mail, v9 volume or Docker
daemon access is used by the unit tests.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import unittest

from v10_container_supervisor_probe import (
    V10SupervisedServicesDenied,_assert_frame,_read_frame,
)

_ROOT=Path(__file__).resolve().parents[1]
_CHILD=(_ROOT/"ci/v10_container_supervised_child.py").read_text()
_PARENT=(_ROOT/"ci/v10_container_supervisor_probe.py").read_text()
_BOOT=(_ROOT/"ci/v10_container_boot_probe.py").read_text()
_DOCKER=(_ROOT/"ci/v10-python-runtime-candidate.Dockerfile").read_text()
_CI=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
_NONCE="a"*32


class GenuineEightServiceSupervisionContract(unittest.TestCase):
    def ready(self):
        return {
            "event":"ready","challenge":_NONCE,
            "service_count":8,"scheduler_started":False,
            "smtp_attempts":0,
            "production_ready":False,"live_cutover_authorized":False,
        }

    def test_exact_ready_is_accepted_only_for_eight_readonly_services(self):
        _assert_frame(self.ready(),"ready",_NONCE)

    def test_wrong_nonce_and_event_replay_refused(self):
        for changed in (
            {"challenge":"b"*32},
            {"challenge":"a"*31},
            {"event":"healthy"},
            {"event":"revoked"},
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(V10SupervisedServicesDenied):
                    _assert_frame({**self.ready(),**changed},"ready",_NONCE)

    def test_unverified_service_count_is_refused(self):
        for n in (0,1,3,5,7,9,10):
            with self.subTest(n=n):
                with self.assertRaises(V10SupervisedServicesDenied):
                    _assert_frame({**self.ready(),"service_count":n},"ready",_NONCE)

    def test_smtp_worker_started_or_send_attempts_refused(self):
        for change in ({"scheduler_started":True},{"smtp_attempts":1}):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_frame({**self.ready(),**change},"ready",_NONCE)

    def test_forged_prod_or_cutover_claim_denied(self):
        for flag in ("production_ready","live_cutover_authorized"):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_frame({**self.ready(),flag:True},"ready",_NONCE)

    def test_healthy_requires_eight_and_unsent_mail(self):
        healthy={**self.ready(),"event":"healthy","check":1}
        _assert_frame(healthy,"healthy",_NONCE)
        for key,val in (("service_count",5),("scheduler_started",True),("smtp_attempts",99)):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_frame({**healthy,key:val},"healthy",_NONCE)

    def test_tamper_must_return_actual_http_503_not_false_ready(self):
        good={**self.ready(),"event":"revoked","status":503,"service_count":0}
        _assert_frame(good,"revoked",_NONCE)
        for wrong in (
            {"status":200},{"status":403},{"service_count":8},
            {"smtp_attempts":1},
        ):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_frame({**good,**wrong},"revoked",_NONCE)

    def test_shutdown_must_revoke_and_preserve_originals(self):
        good={
            **self.ready(),"event":"stopped","service_count":0,
            "readiness_revoked_on_shutdown":True,
            "original_sources_unchanged":True,
            "original_keys_unchanged":True,
        }
        _assert_frame(good,"stopped",_NONCE)
        for change in (
            {"service_count":8},
            {"readiness_revoked_on_shutdown":False},
            {"original_sources_unchanged":False},
            {"original_keys_unchanged":False},
        ):
            with self.assertRaises(V10SupervisedServicesDenied):
                _assert_frame({**good,**change},"stopped",_NONCE)

    def test_real_private_pipe_parser_rejects_non_json_and_arrays(self):
        for raw in (b"not-json\n",b"[]\n",b"null\n",b"false\n",b"123\n"):
            with self.subTest(raw=raw):
                proc=subprocess.Popen(
                    [sys.executable,"-c",
                     "import os;os.write(1,"+repr(raw)+")"],
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                )
                try:
                    with self.assertRaises(V10SupervisedServicesDenied):
                        _read_frame(proc,4.0)
                finally:
                    proc.wait(timeout=4)

    def test_unbounded_or_ambiguous_pipe_data_denied(self):
        for raw in (b"x"*5000+b"\n",b'{"event":"ready"}\n\n'):
            proc=subprocess.Popen(
                [sys.executable,"-c",
                 "import os;os.write(1,"+repr(raw)+")"],
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            )
            try:
                with self.assertRaises(V10SupervisedServicesDenied):
                    _read_frame(proc,4.0)
            finally:
                proc.wait(timeout=4)

    def test_child_executes_actual_eight_original_instances_no_service_mocks(self):
        for necessary in (
            "RealSevenOrEightServiceCoreOperationalTests",
            "fixture.setUp()",
            "fixture.app.router.lifespan_context(fixture.app)",
            "fixture.policy.recheck_by_host",
            "real_scheduler_mail_tracking_verified",
            "real_knowledge_verified",
            "real_core_broker_verified",
            "fixture.service._thread",
            "fixture.scheduler._thread",
            "fixture.client.send_calls",
            "CORRUPT_SCHEDULER",
            'expected=503',
            "fixture.doCleanups()",
        ):
            self.assertIn(necessary,_CHILD)
        for bad in (
            "subprocess.Popen(", "os.system(", "smtplib.SMTP(",
            "imaplib.IMAP4(", "uvicorn.run(", "scheduler.start(",
            "service.start(", "send_email(", "process_once(",
        ):
            self.assertNotIn(bad,_CHILD)

    def test_host_supervision_never_claims_signed_release_or_mail_egress(self):
        for expected in (
            "start_new_session=True","close_fds=True",
            "os.killpg(","signal.SIGKILL","signal.SIGTERM",
            "secrets.token_hex(16)","hmac.compare_digest",
            "original_service_count", "isolated_child_processes",
            "consecutive_clean_start_probe_stop_cycles",
            "scheduler_tamper_revokes_original_core_http_to_503",
            '"actual_mail_send_calls":0',
            '"full_v10_daemon_operational":False',
            '"kernel_fence_attached_to_live_service":False',
            '"production_ready":False',
            '"live_cutover_authorized":False',
        ):
            self.assertIn(expected,_PARENT)

    def test_new_mode_keeps_existing_smoke_and_migration_modes(self):
        for mode in (
            "--ci-synthetic-smoke","--ci-synthetic-migration",
            "--ci-supervised-services",
        ):
            self.assertIn(mode,_BOOT)
        self.assertIn("run_original_eight_service_supervision()",_BOOT)
        self.assertNotIn("uvicorn.run(",_BOOT)

    def test_both_original_supervisor_scripts_are_readonly_in_oci(self):
        for path in (
            "ci/v10_container_supervised_child.py",
            "ci/v10_container_supervisor_probe.py",
        ):
            self.assertIn(path,_DOCKER)
        self.assertIn("USER 65532:65532",_DOCKER)
        self.assertIn("RUN --network=none",_DOCKER)

    def test_actual_third_container_has_no_host_mounts_or_network(self):
        for required in (
            "--ci-supervised-services",
            "docker create --init",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "HostConfig.Binds",
            "HostConfig.ReadonlyRootfs",
            "HostConfig.Init",
        ):
            self.assertIn(required,_CI)
        for forbidden in (
            "docker push postmaster","docker login --username",
            "docker run --privileged","--network=host",
        ):
            self.assertNotIn(forbidden,_CI)


if __name__=="__main__":
    unittest.main()
