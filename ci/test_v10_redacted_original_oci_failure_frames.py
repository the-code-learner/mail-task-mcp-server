"""Synthetic-only source-frame sanitizer: strict no-secret disclosure tests."""
from __future__ import annotations

import unittest

from v10_redacted_original_oci_failure_frames import (
    redact_ci_original_oci_test_failure,
    V10SyntheticRedactedLogDenied,
)


class OriginalOCIOnlySafeFrameDiagnosticsTests(unittest.TestCase):
    def test_only_source_module_and_line_not_original_host_secret_or_jwt(self):
        raw=(
            'ERROR: test_real_fresh (test_original.Case.test_real_fresh)\n'
            'Traceback (most recent call last):\n'
            '  File "/opt/postmaster/tests/test_original.py", line 304, in run_fresh\n'
            '    secret = "PRIVATE-OWNER-ORIGINAL-JWT"\n'
            '  File "/opt/postmaster/operator/v10_guard.py", line 451, in _deny\n'
            'PermissionError: PRIVATE-OWNER-ORIGINAL-JWT\n'
            'Ran 7 tests in 10.1s\n'
        )
        result=redact_ci_original_oci_test_failure(raw)
        self.assertIn("Synthetic-only exception class: PermissionError",result)
        self.assertIn(
            "Synthetic-only reviewed code frame: test_original.py 304 run_fresh",
            result,
        )
        self.assertIn(
            "Synthetic-only reviewed code frame: v10_guard.py 451 _deny",
            result,
        )
        self.assertNotIn("PRIVATE-OWNER",str(result))
        self.assertNotIn("/opt/postmaster/",str(result))
        self.assertNotIn("secret",str(result))
        self.assertNotIn("Traceback",str(result))

    def test_foreign_absolute_paths_and_embedded_sensitive_names_discarded(self):
        raw=(
            "ERROR: test_real_original (synthetic)\n"
            '  File "/home/customer/secrets.txt", line 19, in reveal\n'
            '  File "/opt/postmaster/tests/test_original.py", line 900001, in review\n'
            '  File "/opt/postmaster/tests/test_original.py", line 39, in _guard\n'
            'AssertionError: HMAC-RAW-SECRET-DO-NOT-PRINT\n'
        )
        result=redact_ci_original_oci_test_failure(raw)
        self.assertEqual(result,(
            "Synthetic-only exception class: AssertionError",
            "Synthetic-only reviewed code frame: test_original.py 39 _guard",
        ))

    def test_nonerror_test_stdout_returns_no_sensitive_output(self):
        result=redact_ci_original_oci_test_failure(
            "OK\nowner_secret=foo\n"
            '  File "/opt/postmaster/tests/test_original.py", line 99, in unsafe\n'
        )
        self.assertEqual(result,())

    def test_reject_oversized_input_bounded_memory(self):
        with self.assertRaises(V10SyntheticRedactedLogDenied):
            redact_ci_original_oci_test_failure("x"*(2*1024*1024+1))


if __name__=="__main__":
    unittest.main()
