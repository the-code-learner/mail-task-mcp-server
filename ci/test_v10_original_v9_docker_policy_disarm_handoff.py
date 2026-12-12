"""17 mandatory synthetic Docker restart-policy/disarm inspect validation cases.

No docker socket, daemon mutation or live DATA accessed by these tests.
The separate host workflow runs a REAL Docker restart=always/kill/restart/
update(no)/kill/wait/rm proof with its own disposable original source.
"""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from v10_original_v9_docker_policy_disarm_handoff import (
    V10SyntheticRestartDisarmDenied,inspect_known_disposable,
)

CID="a"*64
DATA=Path("/tmp/postmaster-v10-fixture/data")
WORKSPACE="/home/runner/work/synthetic-repo"
RUN="123456"


def record(*,cid=CID,name="/postmaster-v10-unknown-alias-"+RUN,
           restart="always",running="true",restarting="false",
           pid="19312",mounts=None):
    if mounts is None:
        mounts=[
            {"Type":"bind","Source":WORKSPACE,"Destination":"/repo","RW":False},
            {"Type":"bind","Source":str(DATA),"Destination":"/shadow-writable-v9","RW":True},
        ]
    return "|".join((cid,name,restart,running,restarting,pid,json.dumps(mounts)))


class OriginalDockerPolicyDisarmParsingTests(unittest.TestCase):
    def accept(self,raw,**opts):
        return inspect_known_disposable(
            raw,owned_id=opts.pop("id",CID),
            run_id=opts.pop("run_id",RUN),data=opts.pop("data",DATA),
            workspace=opts.pop("workspace",WORKSPACE),**opts,
        )

    def deny(self,raw,**opts):
        with self.assertRaises(V10SyntheticRestartDisarmDenied):
            self.accept(raw,**opts)

    def test_actual_docker_supervisor_restart_and_pidfd_exit_are_required(self):
        # A manual docker restart reattaches the RW original source with
        # the same CID and new Linux PID. Never claim our CI daemon
        # autonomously restarted a SIGKILLed test container if it did not.
        source=(Path(__file__).resolve().parent/
                "v10_original_v9_docker_policy_disarm_handoff.py").read_text()
        self.assertIn('pidfd=os.pidfd_open(original_pid,0)',source)
        self.assertIn('_run("docker","restart","--time=0",cid)',source)
        self.assertIn('_pidfd_exited(pidfd)',source)
        self.assertIn('_run("docker","start",cid)',source)
        self.assertLess(source.index('"docker","restart","--time=0"'),
                        source.index('"docker","update","--restart=no"'))
        self.assertLess(source.index('"docker","update","--restart=no"'),
                        source.index('"docker","start",cid'))
        self.assertNotIn("signal.pidfd_send_signal(",source)


    def test_exact_owned_always_running_writer_verified(self):
        state=self.accept(record())
        self.assertEqual(state["id"],CID)
        self.assertEqual(state["restart"],"always")
        self.assertEqual(state["pid"],19312)
        self.assertTrue(state["running"])

    def test_owned_restarted_writer_same_id_new_kernel_pid_accepted(self):
        before=self.accept(record(pid="19312"))
        after=self.accept(record(pid="20312"))
        self.assertNotEqual(before["pid"],after["pid"])
        self.assertEqual(before["id"],after["id"])

    def test_only_owned_disarmed_running_container_accepted(self):
        state=self.accept(record(restart="no"))
        self.assertTrue(state["running"])
        self.assertEqual(state["restart"],"no")

    def test_stopped_disarmed_source_bound_container_visible(self):
        state=self.accept(record(restart="no",running="false",pid="0"))
        self.assertFalse(state["running"])
        self.assertEqual(state["pid"],0)

    def test_unknown_container_id_denied(self):
        self.deny(record(cid="b"*64))

    def test_malformed_or_short_container_id_denied(self):
        self.deny(record(cid="a"*12))
        self.deny(record(),id="a"*12)

    def test_wrong_owned_name_denied(self):
        self.deny(record(name="/postmaster-production-v9"))
        self.deny(record(name="/postmaster-v10-unknown-alias-98765"))

    def test_wrong_run_id_denied(self):
        self.deny(record(),run_id="0")
        self.deny(record(),run_id="01")
        self.deny(record(),run_id="0"*40)
        self.deny(record(),run_id="a"*10)

    def test_restart_always_requires_explicit_disarm_no(self):
        for policy in ("unless-stopped","on-failure","", "Always"):
            self.deny(record(restart=policy))

    def test_running_pid_zero_denied(self):
        self.deny(record(pid="0"))

    def test_stopped_nonzero_pid_denied(self):
        self.deny(record(restart="no",running="false",pid="9999"))

    def test_invalid_running_state_or_pid_text_denied(self):
        self.deny(record(running="True"))
        self.deny(record(restarting="maybe"))
        self.deny(record(pid="-1"))
        self.deny(record(pid="99999999999999999999"))

    def test_source_data_bind_cannot_be_downgraded_readonly_or_renamed(self):
        for source in ("/tmp/not-the-original-data",str(DATA)+"/other"):
            altered=json.loads(record().split("|",6)[-1])
            altered[1]["Source"]=source
            self.deny(record(mounts=altered))
        altered=json.loads(record().split("|",6)[-1])
        altered[1]["RW"]=False
        self.deny(record(mounts=altered))

    def test_checkout_mount_cannot_be_writable_or_different(self):
        altered=json.loads(record().split("|",6)[-1])
        altered[0]["RW"]=True
        self.deny(record(mounts=altered))
        altered[0]["Source"]="/user/repo"
        self.deny(record(mounts=altered))
        self.deny(record(),workspace="/other/repo")

    def test_extra_volume_or_duplicate_source_destination_denied(self):
        altered=json.loads(record().split("|",6)[-1])
        altered.append(dict(altered[-1],Destination="/extra"))
        self.deny(record(mounts=altered))
        altered=altered[:2]
        altered[1]["Destination"]="/repo"
        self.deny(record(mounts=altered))

    def test_unparseable_forged_inspect_output_denied(self):
        self.deny(record().rsplit("|",1)[0]+"|{not-json")
        self.deny("only-one-field")
        self.deny(record()+"X"*20000)


if __name__=="__main__":
    unittest.main()
