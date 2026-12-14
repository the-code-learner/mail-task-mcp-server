"""Security regression for actual Portainer ptr_ X-API-Key Base64 padding.

Never use real API keys, raw secrets, Docker or Portainer here; the separate
Docker Engine CI test proves that real Portainer 2.39.0 works end-to-end.
"""
from __future__ import annotations

import unittest

from v10_portainer_isolated_stack_rehearsal import _SECRET


class RealPortainerAPITokenWireFormatSafetyTests(unittest.TestCase):
    def test_padded_ptr_token_exactly_one_trailing_equals_allowed(self):
        self.assertIsNotNone(_SECRET.fullmatch("ptr_"+"a"*40+"="))

    def test_padded_ptr_token_exactly_two_trailing_equals_allowed(self):
        self.assertIsNotNone(_SECRET.fullmatch("ptr_"+"a"*40+"=="))

    def test_actual_real_portainer_ce_standard_base64_plus_slash_and_padding(self):
        for value in ("ptr_"+"a"*25+"+/bcD==",
                      "ptr_"+"Z"*30+"/+",
                      "ptr_"+"a"*45+"+_/-=="):
            self.assertIsNotNone(_SECRET.fullmatch(value))

    def test_original_synthetic_only_no_padding_token_still_allowed(self):
        self.assertIsNotNone(_SECRET.fullmatch(
            "v10-isolated-portainer-owner-token-for-CI-only"
        ))

    def test_padding_at_interior_or_token_without_ptr_rejected(self):
        for value in ("ptr_"+"a"*25+"="+ "b"*20,
                      "invalid-"+"a"*45+"=",
                      "ptr_"+"a"*20+"=="+ "x"):
            with self.subTest(value_length=len(value)):
                self.assertIsNone(_SECRET.fullmatch(value))

    def test_newline_and_header_injection_denied(self):
        for value in ("ptr_"+"a"*40+"=\r\nX-Injection:true",
                      "ptr_"+"a"*40+"\n",
                      "ptr_"+"a"*40+"\x00"):
            with self.subTest(value_length=len(value)):
                self.assertIsNone(_SECRET.fullmatch(value))

    def test_non_ascii_token_bytes_cannot_be_silently_discarded(self):
        with self.assertRaises(UnicodeDecodeError):
            (b"ptr_"+b"a"*40+b"\xff").decode("ascii","strict")
        self.assertIsNone(_SECRET.fullmatch(
            "ptr_"+"a"*40+"£"
        ))


if __name__=="__main__":
    unittest.main()
