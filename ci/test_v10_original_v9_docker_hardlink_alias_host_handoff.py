"""Parser negatives and live-proof source contract for synthetic Docker hardlink."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from v10_original_v9_docker_hardlink_alias_host_handoff import (
    V10DockerHardlinkAliasDenied,inspect_known_hardlink_alias,
)

CID="a"*64
ALIAS=Path("/tmp/synthetic/outside-volume/original-hardlink")
WORKSPACE="/home/runner/work/postmaster"
RUN_ID="123456"
TARGET="/tmp/postmaster-original-alias.db"


def mounts():
    return [
        {"Type":"bind","Source":WORKSPACE,"Destination":"/repo","RW":False},
        {"Type":"bind","Source":str(ALIAS),"Destination":TARGET,"RW":True},
    ]


def record(*,cid=CID,name="/postmaster-v10-hardlink-alias-"+RUN_ID,
           running="true",policy="no",custom=None):
    return "|".join((cid,name,running,policy,
                     json.dumps(mounts() if custom is None else custom)))


class OriginalDockerHardlinkAliasHostParsingTests(unittest.TestCase):
    def accept(self,raw,**changes):
        kwargs=dict(owned_id=CID,run_id=RUN_ID,alias=ALIAS,workspace=WORKSPACE)
        kwargs.update(changes)
        return inspect_known_hardlink_alias(raw,**kwargs)

    def deny(self,raw,**changes):
        with self.assertRaises(V10DockerHardlinkAliasDenied):
            self.accept(raw,**changes)

    def test_exact_disposable_container_with_outside_rw_file_bind(self):
        actual=self.accept(record())
        self.assertEqual(actual["id"],CID)
        self.assertTrue(actual["running"])
        self.assertEqual(actual["restart"],"no")

    def test_wrong_owned_container_identity_denied(self):
        self.deny(record(cid="b"*64))
        self.deny(record(),owned_id="b"*64)

    def test_invalid_or_short_id_denied(self):
        self.deny(record(cid="a"*12))
        self.deny(record(),owned_id="a"*12)

    def test_foreign_container_name_or_workflow_run_denied(self):
        self.deny(record(name="/postmaster-v9-prod"))
        self.deny(record(),run_id="987654")

    def test_not_running_or_restartable_denied(self):
        self.deny(record(running="false"))
        self.deny(record(policy="always"))
        self.deny(record(policy="unless-stopped"))

    def test_original_alias_source_must_be_exact_not_parent(self):
        altered=mounts()
        altered[-1]["Source"]="/tmp/synthetic/outside-volume"
        self.deny(record(custom=altered))
        self.deny(record(),alias=Path("/tmp/another-file"))

    def test_external_alias_must_actually_be_rw(self):
        altered=mounts()
        altered[-1]["RW"]=False
        self.deny(record(custom=altered))

    def test_checkout_must_be_ro_and_exact(self):
        altered=mounts()
        altered[0]["RW"]=True
        self.deny(record(custom=altered))
        altered[0]["RW"]=False
        altered[0]["Source"]="/tmp/replaced-checkout"
        self.deny(record(custom=altered))
        self.deny(record(),workspace="/other-checkout")

    def test_extra_mount_and_duplicate_mount_denied(self):
        self.deny(record(custom=mounts()+[dict(mounts()[-1],Destination="/extra")]))
        altered=mounts()
        altered[-1]["Destination"]="/repo"
        self.deny(record(custom=altered))

    def test_wrong_target_or_non_bind_mount_denied(self):
        altered=mounts()
        altered[-1]["Destination"]="/etc/aliases"
        self.deny(record(custom=altered))
        altered[-1]["Destination"]=TARGET
        altered[-1]["Type"]="volume"
        self.deny(record(custom=altered))

    def test_malformed_inspect_json_and_bad_types_denied(self):
        self.deny("|".join((CID,"/postmaster-v10-hardlink-alias-"+RUN_ID,
                             "true","no","{not-json")))
        self.deny(record(custom={"mount":"not an array"}))
        altered=mounts()
        altered[1]["RW"]="true"
        self.deny(record(custom=altered))

    def test_real_docker_host_invocation_must_have_owned_cleanup_and_no_mail(self):
        source=(
            Path(__file__).resolve().parent
            /"v10_original_v9_docker_hardlink_alias_host_handoff.py"
        ).read_text()
        self.assertIn("_source_host_root()",source)
        self.assertIn('"--network=none","--read-only"',source)
        self.assertIn("os.link(original,alias,follow_symlinks=False)",source)
        self.assertIn("audit_container_records(",source)
        self.assertIn("_refused((data,code))",source)
        self.assertIn("_clean(cid)",source)
        self.assertNotIn("SMTP_HOST",source)
        self.assertNotIn("subprocess.Popen",source)


if __name__=="__main__":
    unittest.main()
