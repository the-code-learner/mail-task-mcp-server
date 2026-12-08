"""Real short-lived candidate subprocess with independently read SQLite host probes.

All data lives in disposable temporary directories. This is NOT a complete
production Core service proof, Docker test, email send or v9 migration.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from postmaster.core_candidate_health_v10 import (
    CandidateHealthDenied, CoreCandidateHostHealthV10,
    HostServiceEvidenceV10, SERVICE_MODES,
)
from postmaster.core_candidate_supervisor_v10 import (
    CoreCandidateCommandV10, LocalCoreCandidateSupervisorV10,
)
from postmaster.system_settings_restart_v10 import SystemSettingsRestartGateV10
from postmaster.system_settings_v10 import SystemSettingsV10

_READY=(
    "import os,time;"
    "fd=int(os.environ['POSTMASTER_V10_CANDIDATE_READY_FD']);"
    "os.write(fd,('POSTMASTER_V10_READY:'"
    "+os.environ['POSTMASTER_V10_CANDIDATE_READY_NONCE']+'\\n').encode());"
    "time.sleep(8)"
)


class HostHealthTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.settings=SystemSettingsV10(
            str(self.root/"settings.db"),
            environment={"SCHEDULER_POLL_SECONDS":"15"},
        )
        self.restart=SystemSettingsRestartGateV10(
            registry=self.settings,host_key=b"z"*32,instance_id="probe-test-core",
        )
        self.supervisor=LocalCoreCandidateSupervisorV10(
            restart_gate=self.restart,private_synthetic_workdir=self.root,
            explicit_development_opt_in=True,
        )
        self.base={"PATH":"/usr/bin","LANG":"C"}
        self.exe=Path("/usr/bin/python3").resolve()
        self.sha=hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.command=CoreCandidateCommandV10(self.exe,self.sha,("-c",_READY))
        self.ticket=self.restart.prepare(self.base)
        self.proof_db=self.root/"candidate-proofs.db"
        self.original={}
        with sqlite3.connect(self.proof_db) as db:
            db.execute("""
                CREATE TABLE core_service_proofs(
                    service TEXT PRIMARY KEY, mode TEXT NOT NULL,
                    enabled INTEGER NOT NULL, revision INTEGER NOT NULL,
                    witness TEXT NOT NULL
                )
            """)
            for name,mode in SERVICE_MODES.items():
                witness="disposable-staged-check-"+name+"-r0"
                self.original[name]=(mode,witness)
                db.execute(
                    "INSERT INTO core_service_proofs VALUES (?,?,?,?,?)",
                    (name,mode,1 if mode=="read_only" else 0,0,witness),
                )

    @staticmethod
    def digest(name,mode,revision,witness):
        return hashlib.sha256(
            ("postmaster-10-stage|"+name+"|"+mode+"|"
             +str(revision)+"|"+witness).encode("utf-8")
        ).hexdigest()

    def plan(self, *, probes=None, expected=None, revision=0, sha=None, seconds=4):
        # The trusted HOST prepares all expected digests ahead of launch,
        # without obtaining them from any child/MCP message or tool response.
        if expected is None:
            expected={
                name:self.digest(name,mode,revision,witness)
                for name,(mode,witness) in self.original.items()
            }
        if probes is None:
            probes={}
            for name in SERVICE_MODES:
                probes[name]=self.make_probe(name)
        return CoreCandidateHostHealthV10(
            expected_revision=revision,
            expected_executable_sha256=self.sha if sha is None else sha,
            probes=probes,expected_evidence_sha256=expected,
            max_probe_seconds=seconds,explicit_development_opt_in=True,
        )

    def make_probe(self,name):
        def probe(pid,revision,executable_sha256):
            # Independently inspect original frozen fixture state from host.
            # NO connection to child's stdout, argv, HTTP, MCP or plugin.
            self.assertEqual(executable_sha256,self.sha)
            self.assertGreater(pid,1)
            db_uri="file:"+str(self.proof_db)+"?mode=ro"
            with sqlite3.connect(db_uri,uri=True) as db:
                db.execute("PRAGMA query_only=ON")
                row=db.execute(
                    "SELECT mode,enabled,revision,witness "
                    "FROM core_service_proofs WHERE service=?",(name,),
                ).fetchone()
            if row is None:
                raise RuntimeError("staged service proof missing")
            mode,enabled,observed_revision,witness=row
            if (mode!=SERVICE_MODES[name]
                or enabled!=(1 if mode=="read_only" else 0)
                or observed_revision!=revision):
                raise RuntimeError("unapproved service mode or revision")
            return HostServiceEvidenceV10(
                name,mode,self.digest(name,mode,revision,witness),
            )
        return probe

    def stage(self,host_health=None):
        return self.supervisor.stage_and_probe(
            ticket=self.ticket,trusted_base_environment=self.base,
            candidate=self.command,authorized_by_host=True,
            host_health=host_health,
        )

    @staticmethod
    def alive(pid):
        try:
            os.kill(pid,0)
            return True
        except ProcessLookupError:
            return False

    def test_real_child_is_host_verified_all_ten_services_and_reaped(self):
        with self.stage(self.plan()) as state:
            self.assertTrue(state.ready)
            self.assertTrue(state.synthetic_only)
            self.assertTrue(state.host_health_verified)
            self.assertEqual(state.host_services_verified,len(SERVICE_MODES))
            self.assertEqual(len(state.host_health_root_sha256),64)
            self.assertTrue(self.alive(state.pid))
            pid=state.pid
        self.assertFalse(self.alive(pid))

    def test_old_ready_only_can_never_claim_complete_health(self):
        with self.stage() as state:
            self.assertTrue(state.ready)
            self.assertFalse(state.host_health_verified)
            self.assertEqual(state.host_services_verified,0)
            self.assertIsNone(state.host_health_root_sha256)

    def test_mutated_evidence_with_valid_mode_is_denied_and_child_stops(self):
        with sqlite3.connect(self.proof_db) as db:
            db.execute(
                "UPDATE core_service_proofs SET witness='new-but-unapproved' "
                "WHERE service='file_store'"
            )
        with self.assertRaisesRegex(CandidateHealthDenied,"evidence"):
            with self.stage(self.plan()):
                self.fail("unattested candidate must not be handed to caller")

    def test_mail_send_gate_open_blocks_health(self):
        with sqlite3.connect(self.proof_db) as db:
            db.execute(
                "UPDATE core_service_proofs SET enabled=1 WHERE service='mail'"
            )
        with self.assertRaises(CandidateHealthDenied):
            with self.stage(self.plan()):
                self.fail("mail execution without admission must not stage")

    def test_scheduler_and_plugin_egress_unfenced_are_rejected(self):
        for service in ("scheduler","plugin_runner","plugin_egress"):
            with self.subTest(service=service):
                with sqlite3.connect(self.proof_db) as db:
                    db.execute(
                        "UPDATE core_service_proofs SET enabled=1 WHERE service=?",
                        (service,),
                    )
                with self.assertRaises(CandidateHealthDenied):
                    with self.stage(self.plan()):
                        self.fail("unfenced side effects cannot be accepted")
                with sqlite3.connect(self.proof_db) as db:
                    db.execute(
                        "UPDATE core_service_proofs SET enabled=0 WHERE service=?",
                        (service,),
                    )
                # Each actual successfully spawned attempt consumes a ticket.
                self.ticket=self.restart.prepare(self.base)

    def test_missing_service_probe_or_evidence_rejected_before_spawn(self):
        original={key:self.make_probe(key) for key in SERVICE_MODES}
        del original["mcp"]
        with self.assertRaisesRegex(CandidateHealthDenied,"complete"):
            self.plan(probes=original)
        before=self.plan()._expected
        expected=dict(before)
        del expected["tracking"]
        with self.assertRaises(CandidateHealthDenied):
            self.plan(expected=expected)

    def test_wrong_service_name_or_mode_denied(self):
        probes={key:self.make_probe(key) for key in SERVICE_MODES}
        old=probes["mcp"]
        probes["mcp"]=lambda p,r,h: HostServiceEvidenceV10(
            "mail","fenced",self.digest("mail","fenced",0,"wrong"),
        )
        with self.assertRaises(CandidateHealthDenied):
            with self.stage(self.plan(probes=probes)):
                pass
        self.ticket=self.restart.prepare(self.base)
        probes["mcp"]=lambda p,r,h: HostServiceEvidenceV10(
            "mcp","fenced",self.digest("mcp","fenced",0,"wrong"),
        )
        with self.assertRaises(CandidateHealthDenied):
            with self.stage(self.plan(probes=probes)):
                pass

    def test_stale_revision_and_wrong_executable_pin_denied_before_any_probe(self):
        proof_list=[]
        probes={
            name:lambda p,r,h: proof_list.append(name)
            for name in SERVICE_MODES
        }
        with self.assertRaisesRegex(CandidateHealthDenied,"stale"):
            with self.stage(self.plan(probes=probes,revision=1)):
                pass
        self.assertFalse(proof_list)
        self.ticket=self.restart.prepare(self.base)
        with self.assertRaisesRegex(CandidateHealthDenied,"stale"):
            with self.stage(self.plan(probes=probes,sha="0"*64)):
                pass
        self.assertFalse(proof_list)

    def test_probe_exception_is_private_and_denies(self):
        probes={name:self.make_probe(name) for name in SERVICE_MODES}
        probes["file_store"]=lambda p,r,h: (_ for _ in ()).throw(
            ValueError("private-injected-fixture-secret")
        )
        with self.assertRaises(CandidateHealthDenied) as err:
            with self.stage(self.plan(probes=probes)):
                pass
        self.assertNotIn("private-injected-fixture-secret",str(err.exception))

    def test_host_probe_deadline_exceeded_stops_candidate(self):
        probes={name:self.make_probe(name) for name in SERVICE_MODES}
        def slow(pid,revision,sha):
            time.sleep(0.25)
            return self.make_probe("access")(pid,revision,sha)
        probes["access"]=slow
        with self.assertRaisesRegex(CandidateHealthDenied,"deadline"):
            with self.stage(self.plan(probes=probes,seconds=0.1)):
                pass

    def test_invalid_forged_probe_type_is_never_accepted(self):
        probes={name:self.make_probe(name) for name in SERVICE_MODES}
        probes["access"]=lambda p,r,h: {
            "service":"access","observed_mode":"read_only",
            "evidence_sha256":"a"*64,
        }
        with self.assertRaisesRegex(CandidateHealthDenied,"return"):
            with self.stage(self.plan(probes=probes)):
                pass

    def test_os_process_outside_new_session_denied(self):
        verifier=self.plan()
        with self.assertRaises(CandidateHealthDenied):
            verifier.verify(
                pid=os.getpid(),settings_revision=0,
                executable_sha256=self.sha,is_alive=lambda: True,
            )

    def test_readonly_proof_mutation_between_service_probes_denied(self):
        probes={name:self.make_probe(name) for name in SERVICE_MODES}
        original_probe=probes["access"]
        def first(pid,revision,sha):
            result=original_probe(pid,revision,sha)
            with sqlite3.connect(self.proof_db) as db:
                db.execute(
                    "UPDATE core_service_proofs SET witness='changed-during-check' "
                    "WHERE service='mcp'"
                )
            return result
        probes["access"]=first
        with self.assertRaises(CandidateHealthDenied):
            with self.stage(self.plan(probes=probes)):
                pass

    def test_changed_settings_revision_blocks_original_health_plan(self):
        self.settings.update(
            {"SCHEDULER_POLL_SECONDS": "33"},actor="admin",expected_revision=0,
        )
        ticket=self.restart.prepare(self.base)
        self.ticket=ticket
        with self.assertRaises(CandidateHealthDenied):
            with self.stage(self.plan(revision=0)):
                pass

    def test_health_plan_requires_explicit_development_opt_in(self):
        with self.assertRaises(CandidateHealthDenied):
            CoreCandidateHostHealthV10(
                expected_revision=0,expected_executable_sha256=self.sha,
                probes={name:self.make_probe(name) for name in SERVICE_MODES},
                expected_evidence_sha256={
                    name:self.digest(name,*self.original[name][:1],0,self.original[name][1])
                    for name in SERVICE_MODES
                },
            )


if __name__=="__main__":
    unittest.main()
