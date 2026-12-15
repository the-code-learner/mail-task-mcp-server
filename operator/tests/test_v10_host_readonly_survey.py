"""Unified survey with actual procfs and disposable Docker Engine case."""
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import v10_host_readonly_survey as s


class UnifiedHostSurveyTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        root=Path(t.name).resolve()
        source=root/"source"
        paths=(source,source/"DATA",source/"CODE",root/"backup",root/"candidate")
        for p in paths:
            p.mkdir()
        self.args=dict(zip(("source","data","code","backup","candidate"),paths))
        self.args.update(minimum_backup_bytes=1,minimum_candidate_bytes=1,
                         explicit_readonly_observation=True)

    def test_partial_docker_refusal_preserves_actual_storage_blockers(self):
        with patch.object(s.docker,"observe",side_effect=PermissionError("private")):
            r=s.survey(**self.args)
        self.assertIn("storage",r["observations"])
        self.assertNotIn("docker",r["observations"])
        self.assertIn("DOCKER_OBSERVATION_REFUSED",r["observation_refusals"])
        self.assertIn("DESTINATION_SHARES_SOURCE_DEVICE",r["blocking_observations"])
        self.assertFalse(r["visible_checks_passed"])
        self.assertFalse(r["live_cutover_authorized"])

    def test_component_topology_drift_discards_both_reports(self):
        real=s.storage._mountinfo
        baseline=real()
        with patch.object(s.storage,"_mountinfo",side_effect=[baseline,baseline+b"changed"]), \
             patch.object(s.storage,"observe",return_value={"visible_topology_checks_passed":True}), \
             patch.object(s.docker,"observe",return_value={"visible_inventory_checks_passed":True}):
            r=s.survey(**self.args)
        self.assertEqual(r["observations"],{})
        self.assertEqual(r["observation_refusals"],["HOST_TOPOLOGY_CHANGED_DURING_SURVEY"])
        self.assertFalse(r["cross_component_topology_stable"])
        self.assertFalse(r["visible_checks_passed"])

    def test_bad_paths_or_missing_optin_before_docker(self):
        with patch.object(s.docker,"observe") as call:
            for changes in ({"backup":self.args["data"]},{"explicit_readonly_observation":False}):
                with self.assertRaises(PermissionError):
                    s.survey(**{**self.args,**changes})
            call.assert_not_called()

    def test_real_disposable_engine_active_stopped_and_readonly_mounts(self):
        # Actual Docker fixture only in ephemeral Actions runner. No
        # operation on existing containers and no access to user paths.
        self.assertEqual(os.getenv("GITHUB_ACTIONS"),"true")
        self.assertEqual(os.getenv("V10_EXPLICIT_DISPOSABLE_DOCKER_SURVEY"),"1")
        self.assertEqual(os.geteuid(),0)
        self.assertFalse(Path("/data").exists())
        image="busybox:1.36.1"
        def run(*argv):
            return subprocess.run(["docker",*argv],check=True,capture_output=True,
                                  text=True,timeout=40).stdout.strip()
        def create(name,source,mode):
            cid=run("create","--name","v10-ci-readonly-survey-"+name+"-"+secrets.token_hex(8),
                "--pull=never","--network=none","--read-only","--cap-drop=ALL",
                "--security-opt=no-new-privileges:true","--pids-limit=16","--memory=32m",
                "--user=65534:65534","--restart=no",
                "--mount",f"type=bind,source={source},target=/fixture"+(",readonly" if mode=="ro" else ""),
                image,"sleep","120")
            self.assertRegex(cid,r"^[0-9a-f]{64}$")
            self.addCleanup(run,"rm","--force",cid)
            return cid
        active=create("active",self.args["data"],"rw")
        stopped=create("stopped",self.args["code"],"rw")
        readonly=create("readonly",self.args["source"],"ro")
        run("start",active,readonly)
        before={cid:run("inspect","--format","{{.State.Status}}/{{.RestartCount}}",cid)
                for cid in (active,stopped,readonly)}
        # Check actual live mountinfo independently so a future kernel
        # grammar mismatch reports a fixed parser phase, not raw paths.
        s.storage.parse_mountinfo(s.storage._mountinfo())
        report=s.survey(**self.args)
        self.assertTrue(report["both_observations_completed"],
                        (report["observation_refusals"],report["refusal_phases"]))
        self.assertFalse(report["observation_refusals"])
        self.assertFalse(report["visible_checks_passed"])
        observed=report["observations"]["docker"]
        self.assertGreaterEqual(observed["source_writable_active_count"],1)
        self.assertGreaterEqual(observed["source_writable_other_state_count"],1)
        self.assertGreaterEqual(observed["source_readonly_only_container_count"],1)
        self.assertIn("SOURCE_WRITABLE_CONTAINER_MOUNTS_PRESENT",report["blocking_observations"])
        self.assertFalse(report["host_mutation_performed"])
        self.assertFalse(report["installer_invoked"])
        self.assertFalse(report["live_cutover_authorized"])
        after={cid:run("inspect","--format","{{.State.Status}}/{{.RestartCount}}",cid)
               for cid in (active,stopped,readonly)}
        self.assertEqual(before,after)
