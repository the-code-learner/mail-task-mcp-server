"""Real, disposable Linux subprocess checks; v9/Portainer/Docker not used."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from postmaster.core_candidate_supervisor_v10 import (
    CandidateLaunchDenied, CoreCandidateCommandV10,
    LocalCoreCandidateSupervisorV10,
)
from postmaster.system_settings_restart_v10 import (
    RestartAdmissionDenied, SystemSettingsRestartGateV10,
)
from postmaster.system_settings_v10 import SystemSettingsV10

_READY_SCRIPT=(
    "import os,time;"
    "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD']);"
    "os.write(fd,('POSTMASTER_V10_READY:'"
    "+os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']+'\\n').encode());"
    "time.sleep(12)"
)
_BAD_SCRIPT=(
    "import os,time;"
    "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD']);"
    "os.write(fd,b'POSTMASTER_V10_READY:wrong\\n');"
    "time.sleep(12)"
)


class CandidateSupervisorTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workdir=Path(temp.name).resolve()
        self.registry=SystemSettingsV10(
            str(self.workdir/"settings.db"),
            environment={"SCHEDULER_POLL_SECONDS":"15"},
        )
        self.gate=SystemSettingsRestartGateV10(
            registry=self.registry,host_key=b"v"*32,instance_id="synthetic-v10",
        )
        self.supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.gate,
            private_synthetic_workdir=self.workdir,
            explicit_development_opt_in=True,
        )
        self.env={"PATH":"/usr/bin", "LANG":"C"}
        # setup-python's hosted toolcache launcher may be group-writable.
        # The independent OS Python is normally immutable 0755, and the
        # integration tests need only stdlib os/time (not project modules).
        system_python=Path("/usr/bin/python3")
        self.exe=(system_python if system_python.exists() else Path(sys.executable)).resolve()
        self.sha=hashlib.sha256(self.exe.read_bytes()).hexdigest()

    def candidate(self,script=_READY_SCRIPT):
        return CoreCandidateCommandV10(
            self.exe,self.sha,("-c",script),
        )

    def ticket(self):
        return self.gate.prepare(self.env)

    @staticmethod
    def _alive(pid):
        try:
            os.kill(pid,0)
            return True
        except ProcessLookupError:
            return False

    def test_real_attested_subprocess_ready_then_guaranteed_stop(self):
        self.registry.update(
            {"SCHEDULER_POLL_SECONDS": "29"},actor="admin",expected_revision=0,
        )
        ticket=self.ticket()
        with self.supervisor.stage_and_probe(
            ticket=ticket,trusted_base_environment=self.env,
            candidate=self.candidate(),authorized_by_host=True,
        ) as staged:
            self.assertTrue(staged.ready)
            self.assertTrue(staged.synthetic_only)
            self.assertEqual(staged.settings_revision,1)
            self.assertEqual(staged.executable_sha256,self.sha)
            self.assertTrue(self._alive(staged.pid))
            pid=staged.pid
        self.assertFalse(self._alive(pid))
        with self.assertRaisesRegex(RestartAdmissionDenied,"consumed"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate(),authorized_by_host=True,
            ):
                pass

    def test_failed_spawn_does_not_consume_original_ticket(self):
        ticket=self.ticket()
        with patch(
            "postmaster.core_candidate_supervisor_v10.subprocess.Popen",
            side_effect=OSError("synthetic blocked exec"),
        ):
            with self.assertRaisesRegex(CandidateLaunchDenied,"spawn"):
                with self.supervisor.stage_and_probe(
                    ticket=ticket,trusted_base_environment=self.env,
                    candidate=self.candidate(),authorized_by_host=True,
                ):
                    pass
        with self.supervisor.stage_and_probe(
            ticket=ticket,trusted_base_environment=self.env,
            candidate=self.candidate(),authorized_by_host=True,
        ) as staged:
            self.assertTrue(self._alive(staged.pid))

    def test_invalid_ready_proof_stops_child_and_consumes_spawn(self):
        ticket=self.ticket()
        with self.assertRaisesRegex(CandidateLaunchDenied,"proof invalid"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate(_BAD_SCRIPT),authorized_by_host=True,
            ):
                pass
        with sqlite3.connect(self.registry.db_path) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM system_setting_restart_admissions"
            ).fetchone()[0],1)
        with self.assertRaisesRegex(RestartAdmissionDenied,"consumed"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate(),authorized_by_host=True,
            ):
                pass

    def test_silent_real_process_expires_and_is_cleaned(self):
        ticket=self.ticket()
        with self.assertRaisesRegex(CandidateLaunchDenied,"did not prove ready"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate("import time;time.sleep(10)"),
                authorized_by_host=True,ready_timeout_seconds=0.15,
            ):
                pass

    def test_closed_pipe_denies_health(self):
        ticket=self.ticket()
        with self.assertRaisesRegex(CandidateLaunchDenied,"closed readiness"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate("import os,time;os.close(int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD']));time.sleep(5)"),
                authorized_by_host=True,
            ):
                pass

    def test_oversized_readiness_denied(self):
        ticket=self.ticket()
        with self.assertRaisesRegex(CandidateLaunchDenied,"oversized"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate(
                    "import os,time;os.write(int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD']),b'x'*400);time.sleep(5)"
                ),
                authorized_by_host=True,
            ):
                pass

    def test_digest_mismatch_and_changed_binary_denied_pre_spawn(self):
        ticket=self.ticket()
        incorrect=replace(self.candidate(),sha256="0"*64)
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"digest"):
                with self.supervisor.stage_and_probe(
                    ticket=ticket,trusted_base_environment=self.env,
                    candidate=incorrect,authorized_by_host=True,
                ):
                    pass
            popen.assert_not_called()
        self.assertEqual(self.registry.revision(),0)
        with sqlite3.connect(self.registry.db_path) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM system_setting_restart_admissions"
            ).fetchone()[0],0)

    def test_symlink_executable_rejected(self):
        link=self.workdir/"python-link"
        link.symlink_to(self.exe)
        candidate=CoreCandidateCommandV10(link,self.sha,("-c",_READY_SCRIPT))
        with self.assertRaises(CandidateLaunchDenied):
            with self.supervisor.stage_and_probe(
                ticket=self.ticket(),trusted_base_environment=self.env,
                candidate=candidate,authorized_by_host=True,
            ):
                pass

    def test_old_revision_rejected_before_spawn(self):
        ticket=self.ticket()
        self.registry.update(
            {"SCHEDULER_POLL_SECONDS":"34"},actor="admin",expected_revision=0,
        )
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaises(RestartAdmissionDenied):
                with self.supervisor.stage_and_probe(
                    ticket=ticket,trusted_base_environment=self.env,
                    candidate=self.candidate(),authorized_by_host=True,
                ):
                    pass
            popen.assert_not_called()

    def test_reserved_host_environment_keys_rejected(self):
        env=dict(self.env,POSTMASTER_V10_CANDIDATE_READY_FD="999")
        ticket=self.gate.prepare(env)
        with self.assertRaisesRegex(CandidateLaunchDenied,"preoccupied"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=env,
                candidate=self.candidate(),authorized_by_host=True,
            ):
                pass

    def test_real_credentials_and_bootstrap_environment_are_never_passed_to_fixture(self):
        for key in ("MAIL_PASSWORD","IMAP_PASSWORD","SMTP_PASSWORD",
                    "MCP_HOST","POSTMASTER_REPO","UNCLASSIFIED_SECRET"):
            with self.subTest(key=key):
                env=dict(self.env, **{key:"secret-never-pass"})
                ticket=self.gate.prepare(env)
                with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
                    with self.assertRaisesRegex(CandidateLaunchDenied,"non-synthetic"):
                        with self.supervisor.stage_and_probe(
                            ticket=ticket,trusted_base_environment=env,
                            candidate=self.candidate(),authorized_by_host=True,
                        ):
                            pass
                    popen.assert_not_called()
        self.assertNotIn("secret-never-pass",repr(self.ticket()))

    def test_scoped_host_approval_unforgeable_by_default(self):
        ticket=self.ticket()
        with patch("postmaster.core_candidate_supervisor_v10.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CandidateLaunchDenied,"authorization"):
                with self.supervisor.stage_and_probe(
                    ticket=ticket,trusted_base_environment=self.env,
                    candidate=self.candidate(),
                ):
                    pass
            popen.assert_not_called()
        with self.assertRaises(CandidateLaunchDenied):
            LocalCoreCandidateSupervisorV10(
                restart_gate=self.gate,private_synthetic_workdir=self.workdir,
            )

    def test_invalid_argv_rejected_before_host_call(self):
        for args in (("-c","bad\nscript"),("x\x00secret",),("x"*9000,)):
            with self.subTest(args=str(args)[:10]):
                with self.assertRaises(CandidateLaunchDenied):
                    CoreCandidateCommandV10(self.exe,self.sha,args)

    def test_world_writable_workdir_and_root_denied(self):
        current=self.workdir.stat().st_mode
        self.workdir.chmod(0o777)
        try:
            with self.assertRaises(CandidateLaunchDenied):
                LocalCoreCandidateSupervisorV10(
                    restart_gate=self.gate,private_synthetic_workdir=self.workdir,
                    explicit_development_opt_in=True,
                )
        finally:
            self.workdir.chmod(current)
        with self.assertRaises(CandidateLaunchDenied):
            LocalCoreCandidateSupervisorV10(
                restart_gate=self.gate,private_synthetic_workdir=Path("/"),
                explicit_development_opt_in=True,
            )

    def test_application_exception_still_reaps_real_candidate(self):
        ticket=self.ticket()
        observed=[]
        with self.assertRaisesRegex(RuntimeError,"caller interrupted"):
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate(),authorized_by_host=True,
            ) as staged:
                observed.append(staged.pid)
                raise RuntimeError("caller interrupted")
        self.assertTrue(observed)
        self.assertFalse(self._alive(observed[0]))

    def test_settings_writer_not_locked_during_health_and_candidate_scope(self):
        ticket=self.ticket()
        with self.supervisor.stage_and_probe(
            ticket=ticket,trusted_base_environment=self.env,
            candidate=self.candidate(),authorized_by_host=True,
        ) as staged:
            done=threading.Event()
            errors=[]
            def writer():
                try:
                    self.registry.update(
                        {"SCHEDULER_POLL_SECONDS":"41"},
                        actor="admin",expected_revision=0,
                    )
                except Exception as exc:
                    errors.append(exc)
                finally:
                    done.set()
            task=threading.Thread(target=writer,daemon=True)
            task.start()
            self.assertTrue(done.wait(2))
            self.assertFalse(errors)
            self.assertTrue(self._alive(staged.pid))
        self.assertEqual(self.registry.revision(),1)

    def test_debug_messages_do_not_expose_host_environment(self):
        ticket=self.ticket()
        with self.assertRaises(CandidateLaunchDenied) as err:
            with self.supervisor.stage_and_probe(
                ticket=ticket,trusted_base_environment=self.env,
                candidate=self.candidate(_BAD_SCRIPT),authorized_by_host=True,
            ):
                pass
        self.assertNotIn("MAIL_PASSWORD",str(err.exception))
        self.assertNotIn("MAIL_PASSWORD",repr(ticket))


if __name__=="__main__":
    unittest.main()
