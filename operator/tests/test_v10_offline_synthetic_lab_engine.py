"""Actual Docker Engine policy regression; no execution of fixture image."""
import os
from pathlib import Path
import tempfile
import unittest

import v10_offline_synthetic_lab as s


class RealDisposableEngineLabPolicyTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.getenv("GITHUB_ACTIONS"),"true")
        self.assertEqual(os.getenv("V10_EXPLICIT_DISPOSABLE_LAB_POLICY_CI"),"1")
        self.assertEqual(os.geteuid(),0)
        self.assertFalse(Path("/data").exists())
        d=tempfile.TemporaryDirectory(prefix="v10-real-lab-policy-")
        self.addCleanup(d.cleanup)
        self.engine=s.LocalEngine(Path(d.name))
        # The workflow has already fetched this disposable test image;
        # never pull an image from the lab code or execute this fixture.
        row=self.engine.inspect("image","busybox:1.36.1")
        self.image_id=row["Id"]
        self.assertRegex(self.image_id,r"^sha256:[a-f0-9]{64}$")

    def test_REAL_nonempty_engine_refused_without_inventory_mutation(self):
        before=self.engine.inventory()
        self.assertIn(self.image_id,before[1])
        with self.assertRaises(PermissionError):
            self.engine.empty()
        self.assertEqual(self.engine.inventory(),before)

    def test_REAL_exact_production_lab_create_flags_inspected_without_start(self):
        before=self.engine.inventory()
        for mode,_,size,_ in s._MODES:
            tmpfs=f"rw,nosuid,nodev,size={size}m,mode=1777"
            cid=s._create_probe(self.engine,self.image_id,mode,tmpfs)
            self.assertRegex(cid,r"^[a-f0-9]{64}$")
            try:
                row=self.engine.inspect("container",cid)
                s._container_policy(row,cid,self.image_id,mode,tmpfs)
                self.assertEqual(row["State"]["Status"],"created")
                self.assertEqual(row["RestartCount"],0)
                self.assertEqual(row["Config"]["Cmd"],[mode])
                self.assertFalse(row["HostConfig"]["PublishAllPorts"])
                self.assertFalse(row["HostConfig"].get("VolumesFrom"))
            finally:
                # The exact newly created ID only. No start, no prune,
                # no mutations to the fixture image or existing objects.
                self.engine.call("container","rm",cid)
        self.assertEqual(self.engine.inventory(),before)

    def test_REAL_unapproved_mode_or_tmpfs_is_denied_before_create(self):
        before=self.engine.inventory()
        for mode,tmpfs in (("--core","rw,nosuid,nodev,size=256m,mode=1777"),
                          (s._MODES[0][0],"rw,exec,size=4096m")):
            with self.assertRaises(PermissionError):
                s._create_probe(self.engine,self.image_id,mode,tmpfs)
        self.assertEqual(self.engine.inventory(),before)
