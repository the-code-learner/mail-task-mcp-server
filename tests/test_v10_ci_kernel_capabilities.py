"""Pure CI capability detector regression, with no Linux policy on this process."""
from __future__ import annotations
from pathlib import Path
import json
from unittest import TestCase
from unittest.mock import patch, Mock
import importlib.util
import subprocess


class DetectorTests(TestCase):
    @classmethod
    def setUpClass(cls):
        p=Path(__file__).parents[1]/"scripts/v10_ci_kernel_capabilities.py"
        spec=importlib.util.spec_from_file_location("v10_kernel_detector",p)
        cls.module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_denies_ambiguous_or_empty_output(self):
        for wire in (
            b"{}",b"",b"not-json",
            b'{"requested": true, "network_isolated": true}',
            b'{"requested": 1, "network_isolated": true, "seccomp_mode": 2}',
        ):
            with self.subTest(wire=wire),patch.object(
                self.module.subprocess,"run",
                return_value=Mock(returncode=0,stdout=wire),
            ):
                self.assertFalse(self.module.probe(
                    ["/not-a-real-runner"],{},
                    {"requested":True,"network_isolated":True,"seccomp_mode":2}
                ))

    def test_denies_failed_and_timeout_processes(self):
        for err in (Mock(returncode=1,stdout=b'{"ok":true}'),):
            with patch.object(self.module.subprocess,"run",return_value=err):
                self.assertFalse(self.module.probe(["fake"],{},{"ok":True}))
        with patch.object(self.module.subprocess,"run",side_effect=subprocess.TimeoutExpired("fake",22)):
            self.assertFalse(self.module.probe(["fake"],{},{"ok":True}))

    def test_accepts_exact_structured_kernel_receipt_only(self):
        data={"requested":True,"network_isolated":True,"seccomp_mode":2}
        with patch.object(self.module.subprocess,"run",
                          return_value=Mock(returncode=0,stdout=json.dumps(data).encode()+b"\n")):
            self.assertTrue(self.module.probe(
                ["fake"],{},data
            ))

    def test_does_not_expose_credentials_or_modify_host(self):
        s=(Path(__file__).parents[1]/"scripts/v10_ci_kernel_capabilities.py").read_text()
        self.assertIn("subprocess.DEVNULL",s)
        self.assertIn("production_sandbox_attested",s)
        self.assertNotIn("KAGGLE_API_TOKEN",s)
        self.assertNotIn("MODAL_TOKEN_SECRET",s)
        self.assertNotIn("sudo ",s)


if __name__=="__main__":
    import unittest
    unittest.main()
