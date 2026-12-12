"""Opt-in Cloudflare Access JWT verification and Core session binding tests.

Tokens signed locally using test RSA keys; never use real Access credentials
or production app audience. No Cloudflare connection required for these tests.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from postmaster.plugin_access_jwt_v10 import (
    AccessAuthenticationDenied, CloudflareAccessVerifier, CoreAccessSessionBridge,
)
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_permissions_v10 import PermissionBroker


ISSUER = "https://example-team.cloudflareaccess.com"
AUDIENCE = "a" * 64
KID = "test-key-0001"


def encode(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


class CloudflareAccessJWTTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = cls.key.public_key().public_numbers()
        cls.jwks = {"keys": [{
            "kid": KID, "kty": "RSA", "alg": "RS256", "use": "sig",
            "n": encode(numbers.n.to_bytes((numbers.n.bit_length() + 7)//8, "big")),
            "e": encode(numbers.e.to_bytes((numbers.e.bit_length() + 7)//8, "big")),
        }]}

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.broker = PermissionBroker(Path(temp.name) / "broker.sqlite")
        self.authority = CoreAuthorityLedger(self.broker)
        self.verifier = CloudflareAccessVerifier(
            issuer=ISSUER, audience=AUDIENCE, jwks=self.jwks,
        )
        self.bridge = CoreAccessSessionBridge(
            verifier=self.verifier, authority=self.authority,
            tenant_for_subject=lambda principal:
                "tenant-a" if principal.provider_subject == "cf-subject-123" else None,
        )

    def sign(self, *, payload=None, header=None, key=None):
        now = int(time.time())
        claims = {
            "iss": ISSUER, "aud": [AUDIENCE], "type": "app",
            "sub": "cf-subject-123", "iat": now - 60,
            "exp": now + 3600, "nbf": now - 60,
        }
        claims.update(payload or {})
        jwt_header = {"alg": "RS256", "kid": KID, "typ": "JWT"}
        jwt_header.update(header or {})
        a = encode(json.dumps(jwt_header, separators=(",", ":")).encode())
        b = encode(json.dumps(claims, separators=(",", ":")).encode())
        signing_input = (a + "." + b).encode("ascii")
        signature = (key or self.key).sign(
            signing_input, padding.PKCS1v15(), hashes.SHA256(),
        )
        return a + "." + b + "." + encode(signature)

    def test_valid_jwt_binds_verified_subject_and_idempotent_session(self):
        jwt = self.sign()
        result = self.bridge.authenticate_headers({"Cf-Access-Jwt-Assertion": jwt})
        self.assertEqual(result.caller.tenant_id, "tenant-a")
        self.assertTrue(result.caller.principal_id.startswith("cf_"))
        self.assertNotEqual(result.caller.principal_id, "cf-subject-123")
        same = self.bridge.authenticate_headers({"cf-access-jwt-assertion": jwt})
        self.assertEqual(result, same)
        with self.broker._connect() as db:
            rows = db.execute("SELECT session_id, token_fingerprint FROM v10_external_access_sessions").fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["session_id"], result.host_session_id)
            self.assertEqual(rows[0]["token_fingerprint"], hashlib.sha256(jwt.encode()).hexdigest())
            self.assertNotIn(jwt, str(rows[0]["session_id"]))

    def test_rejects_missing_header_and_email_only_spoof(self):
        for headers in (
            {}, {"CF-Access-Authenticated-User-Email": "alice@example.test"},
            {"Cf-Access-Jwt-Assertion": "not-a-jwt"},
            {"Cf-Access-Jwt-Assertion": self.sign() + ",fake"},
            {"Cf-Access-Jwt-Assertion": self.sign(), "cf-access-jwt-assertion": self.sign()},
        ):
            with self.subTest(headers=list(headers)):
                with self.assertRaises(AccessAuthenticationDenied):
                    self.bridge.authenticate_headers(headers)

    def test_rs256_signature_cannot_be_forged(self):
        token = self.sign()
        a, b, signature = token.split(".")
        # Flip a high-order Base64 sextet, never the trailing padding bits.
        # The previous suffix replacement could accidentally equal the
        # original random signature (or modify only unused bits), making
        # this security regression flaky despite correct RS256 verification.
        invalid_char = "A" if signature[0] != "A" else "B"
        forged = a + "." + b + "." + invalid_char + signature[1:]
        self.assertNotEqual(forged,token)
        with self.assertRaises(AccessAuthenticationDenied):
            self.verifier.verify(forged)
        evil_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(AccessAuthenticationDenied):
            self.verifier.verify(self.sign(key=evil_key))

    def test_alg_confusion_none_hs256_and_missing_kid(self):
        for header in (
            {"alg": "none"}, {"alg": "HS256"},
            {"kid": "unknown-kid"}, {"typ": "not-jwt"},
        ):
            with self.subTest(header=header):
                with self.assertRaises(AccessAuthenticationDenied):
                    self.verifier.verify(self.sign(header=header))

    def test_wrong_issuer_audience_subject_and_token_type(self):
        cases = [
            {"iss": "https://attacker.cloudflareaccess.com"},
            {"aud": ["wrong-application"]},
            {"aud": []},
            {"aud": ["evil", 1, AUDIENCE]},
            {"type": "org"},
            {"sub": ""},
            {"sub": "../../evil"},
            {"sub": "mallory"},
        ]
        for claim in cases:
            with self.subTest(claim=claim):
                token = self.sign(payload=claim)
                if claim == {"sub": "mallory"}:
                    # Signed other user is valid, but host policy has no tenant.
                    with self.assertRaises(AccessAuthenticationDenied):
                        self.bridge.authenticate_headers({"Cf-Access-Jwt-Assertion": token})
                else:
                    with self.assertRaises(AccessAuthenticationDenied):
                        self.verifier.verify(token)

    def test_expired_not_before_and_invalid_iat(self):
        now = int(time.time())
        for data in (
            {"exp": now - 120},
            {"nbf": now + 600},
            {"iat": now + 600},
            {"iat": now + 100, "exp": now + 50},
            {"exp": now + 35*86400},
            {"exp": True},
            {"iat": "today"},
        ):
            with self.subTest(data=data):
                with self.assertRaises(AccessAuthenticationDenied):
                    self.verifier.verify(self.sign(payload=data))

    def test_local_revoke_blocks_replay_of_same_valid_signed_token(self):
        token = self.sign()
        ctx = self.bridge.authenticate_headers({"Cf-Access-Jwt-Assertion": token})
        self.authority.revoke_session_by_host(
            ctx.host_session_id, authorized_actor="alice", user_confirmed=True,
        )
        with self.assertRaises(AccessAuthenticationDenied):
            self.bridge.authenticate_headers({"Cf-Access-Jwt-Assertion": token})
        # Distinct signed Access JWT is a new authentication session.
        renewed = self.sign(payload={"iat": int(time.time()) - 25})
        replacement = self.bridge.authenticate_headers({"Cf-Access-Jwt-Assertion": renewed})
        self.assertNotEqual(replacement.host_session_id, ctx.host_session_id)

    def test_bad_jwks_and_issuer_refused_by_host_configuration(self):
        with self.assertRaises(ValueError):
            CloudflareAccessVerifier(
                issuer="https://attacker.com/keys", audience=AUDIENCE,
                jwks=self.jwks,
            )
        with self.assertRaises(ValueError):
            CloudflareAccessVerifier(
                issuer=ISSUER, audience=AUDIENCE,
                jwks={"keys": [{**self.jwks["keys"][0], "alg": "HS256"}]},
            )
        with self.assertRaises(ValueError):
            CloudflareAccessVerifier(
                issuer=ISSUER, audience=AUDIENCE,
                jwks={"keys": [self.jwks["keys"][0], self.jwks["keys"][0]]},
            )

    def test_same_token_concurrent_requests_get_one_host_session(self):
        token = self.sign()
        with ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(
                lambda _: self.bridge.authenticate_headers({"Cf-Access-Jwt-Assertion": token}),
                range(16),
            ))
        self.assertEqual(len({r.host_session_id for r in result}), 1)
        with self.broker._connect() as db:
            count = db.execute("SELECT count(*) FROM v10_core_sessions").fetchone()[0]
        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
