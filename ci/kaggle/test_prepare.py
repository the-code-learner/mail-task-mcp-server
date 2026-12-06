"""Offline unit tests for the private Kaggle CPU/T4 publishing scripts.

These tests make ZERO calls to Kaggle or GitHub and require no credentials.
"""
from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import prepare
import launch_both


class KaggleLocalPreparationTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(prepare, "HERE", self.root).start()
        # Real template is from pinned checkout; generated private notebooks
        # are written only inside the throwaway test directory.
        original=Path(__file__).with_name("kernel-template.py")
        mock.patch.object(prepare,"TEMPLATE",original).start()
        self.sha="f"*40
        self.branch="ci/v10-kaggle-cpu-t4-offload-manual-only"

    def test_cpu_private_no_accelerator_and_pinned_commit(self):
        folder=prepare.prepare(owner="example-user", branch=self.branch,
                               sha=self.sha, mode="cpu")
        metadata=json.loads((folder/"kernel-metadata.json").read_text())
        code=(folder/"kernel.py").read_text()
        self.assertEqual(metadata["id"],"example-user/postmaster-v10-cpu-security")
        self.assertIs(metadata["is_private"],True)
        self.assertIs(metadata["enable_gpu"],False)
        self.assertNotIn("machine_shape",metadata)
        self.assertIn(self.sha,code)
        self.assertIn(self.branch,code)
        self.assertNotIn("__SOURCE_SHA__",code)
        self.assertTrue((folder/"kernel.py").is_file())

    def test_t4_private_dual_gpu_pinned_source(self):
        folder=prepare.prepare(owner="example-user",branch=self.branch,
                               sha=self.sha,mode="t4")
        metadata=json.loads((folder/"kernel-metadata.json").read_text())
        code=(folder/"kernel.py").read_text()
        self.assertEqual(metadata["id"],"example-user/postmaster-v10-t4-compute")
        self.assertIs(metadata["is_private"],True)
        self.assertIs(metadata["enable_gpu"],True)
        self.assertEqual(metadata["machine_shape"],"NvidiaTeslaT4")
        self.assertIn("postmaster-v10-t4-fuzz-result.json",code)
        self.assertIn(self.sha,code)
        self.assertIn('T4_SOAK_SECONDS = int("0")',code)

    def test_hours_require_explicit_private_t4_mode(self):
        folder=prepare.prepare(
            owner="example-user",branch=self.branch,sha=self.sha,
            mode="t4",t4_soak_seconds=4*3600,
        )
        code=(folder/"kernel.py").read_text()
        self.assertIn('T4_SOAK_SECONDS = int("14400")',code)
        for kwargs in (
            {"mode":"cpu","t4_soak_seconds":3600},
            {"mode":"t4","t4_soak_seconds":-1},
            {"mode":"t4","t4_soak_seconds":3601},
            {"mode":"t4","t4_soak_seconds":7*3600},
            {"mode":"t4","t4_soak_seconds":True},
        ):
            args=dict(owner="example-user",branch=self.branch,
                      sha=self.sha,mode="cpu")
            args.update(kwargs)
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                prepare.prepare(**args)

    def test_bogus_owner_branch_sha_or_mode_never_publishes(self):
        for overrides in (
            {"owner":"a/b"}, {"owner":""}, {"owner":"owner with spaces"},
            {"sha":"0"*20}, {"sha":"not-a-commit"},
            {"branch":"../path"}, {"branch":"a//b"},
            {"mode":"unsafe"},
        ):
            args=dict(owner="example-user",branch=self.branch,
                      sha=self.sha,mode="cpu")
            args.update(overrides)
            with self.subTest(**overrides),self.assertRaises(ValueError):
                prepare.prepare(**args)
        self.assertFalse((self.root/"generated").exists())

    def test_default_invocation_saves_both_without_execution(self):
        def fake_prepare(*,owner,branch,sha,mode,t4_soak_seconds=0):
            self.assertEqual(t4_soak_seconds,0)
            return self.root/mode
        with mock.patch.object(launch_both.shutil,"which",return_value="/usr/bin/kaggle"), \
             mock.patch.object(launch_both,"prepare",side_effect=fake_prepare), \
             mock.patch.object(launch_both.subprocess,"run") as submit, \
             mock.patch("sys.argv",["launch_both.py","--owner","example-user",
                                    "--sha",self.sha]):
            with redirect_stdout(io.StringIO()):
                launch_both.main()
        self.assertEqual(submit.call_count,2)
        commands=[c.args[0] for c in submit.call_args_list]
        self.assertTrue(all("--no-run" in command for command in commands))
        self.assertIn("--accelerator",commands[1])
        self.assertIn("NvidiaTeslaT4",commands[1])
        self.assertNotIn("--accelerator",commands[0])

    def test_explicit_run_is_separate_and_still_private(self):
        with mock.patch.object(launch_both.shutil,"which",return_value="/usr/bin/kaggle"), \
             mock.patch.object(launch_both,"prepare",return_value=self.root), \
             mock.patch.object(launch_both.subprocess,"run") as submit, \
             mock.patch("sys.argv",["launch_both.py","--owner","example-user",
                                    "--sha",self.sha,"--t4-hours","4","--run"]):
            with redirect_stdout(io.StringIO()):
                launch_both.main()
        self.assertEqual(submit.call_count,2)
        self.assertTrue(all("--no-run" not in c.args[0]
                            for c in submit.call_args_list))
        self.assertTrue(all(c.kwargs["check"] is True
                            for c in submit.call_args_list))
        gpu=submit.call_args_list[1].args[0]
        self.assertEqual(gpu[gpu.index("--timeout")+1],"15600")


if __name__=="__main__":
    unittest.main()
