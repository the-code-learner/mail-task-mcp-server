"""Host-side Cloudflare Access JWT verification for opt-in v10 MCP/WebGUI.

Cloudflare Access currently protects v9 *externally*. A forwarded email/header
or merely being behind Tunnel is NOT authenticated user identity. This module
performs local RS256 JWT signature verification against a host-provisioned
team JWKS and requires the exact issuer, application audience, timestamps and
application-token type. No plugin code, guest JSON or caller input can choose
the issuer, keyset or tenant.

Trust prerequisites:
- Core admin provisions issuer/audience/JWKS via trusted configuration.
- The proxy/origin prevents direct public bypass; validation still fails closed.
- Host refreshes keys securely on Cloudflare rotation; no arbitrary URL fetch
  is done from a request or by the plugin.
- Core maps verified subject to a tenant with its own authoritative policy.

No existing v9 route or MCP tool imports or enables this module.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import re
import time
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

from .plugin_authority_ledger_v10 import AuthorityDenied, CoreAuthorityLedger
from .plugin_tool_catalog_v10 import TrustedCaller

_B64 = re.compile(r"[A-Za-z0-9_-]+\Z")
_ISSUER = re.compile(r"https://[a-z0-9-]{1,63}\.cloudflareaccess\.com\Z")
_AUD = re.compile(r"[A-Za-z0-9_-]{8,256}\Z")
_KID = re.compile(r"[A-Za-z0-9_.:-]{4,128}\Z")
_SUB = re.compile(r"[A-Za-z0-9_.:@-]{1,256}\Z")
_TENANT = re.compile(r"[A-Za-z][A-Za-z0-9_.:@-]{0,127}\Z")
_MAX_JWT = 8192
_MAX_JWKS_KEYS = 8


class AccessAuthenticationDenied(PermissionError):
    """Missing, unverified, mis-scoped, expired or revoked login."""


@dataclass(frozen=True)
class VerifiedAccessPrincipal:
    """Host-local result of signature verification. NOT a guest or wire type."""
    principal_id: str
    provider_subject: str
    token_fingerprint: str
    expires_at: int
    issuer: str


@dataclass(frozen=True)
class CoreRequestIdentity:
    """Bound Core request context; never construct from plugin/MCP arguments."""
    caller: TrustedCaller
    host_session_id: str
    expires_at: int


def _pairs_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JWT key")
        obj[key] = value
    return obj


def _decode_b64(value: str, *, max_bytes: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > max_bytes * 2 or not _B64.fullmatch(value):
        raise AccessAuthenticationDenied("invalid Access token")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise AccessAuthenticationDenied("invalid Access token") from exc
    if len(raw) > max_bytes or base64.urlsafe_b64encode(raw).decode().rstrip("=") != value:
        raise AccessAuthenticationDenied("invalid Access token")
    return raw


def _parse_object(value: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(value.decode("utf-8"), object_pairs_hook=_pairs_without_duplicates)
    except (ValueError, UnicodeDecodeError, TypeError) as exc:
        raise AccessAuthenticationDenied("invalid Access token") from exc
    if not isinstance(obj, dict):
        raise AccessAuthenticationDenied("invalid Access token")
    return obj


class CloudflareAccessVerifier:
    """Local RS256 verification. Trust keys come from Core configuration only."""

    def __init__(
        self, *, issuer: str, audience: str, jwks: Mapping[str, Any],
        clock: Callable[[], float] = time.time,
        clock_skew: int = 30,
    ) -> None:
        if (
            not isinstance(issuer, str) or not _ISSUER.fullmatch(issuer)
            or not isinstance(audience, str) or not _AUD.fullmatch(audience)
            or not callable(clock) or type(clock_skew) is not int
            or not 0 <= clock_skew <= 60
        ):
            raise ValueError("explicit trusted Cloudflare issuer, audience and clock required")
        self.issuer = issuer
        self.audience = audience
        self._clock = clock
        self._skew = clock_skew
        self._keys = self._trusted_keyset(jwks)

    @staticmethod
    def _trusted_keyset(jwks: Mapping[str, Any]) -> dict[str, rsa.RSAPublicKey]:
        if not isinstance(jwks, Mapping):
            raise ValueError("trusted JWKS object required")
        keys = jwks.get("keys")
        if not isinstance(keys, list) or not 1 <= len(keys) <= _MAX_JWKS_KEYS:
            raise ValueError("trusted JWKS keys required")
        trusted = {}
        for key in keys:
            if (
                not isinstance(key, dict)
                or key.get("kty") != "RSA"
                or key.get("alg", "RS256") != "RS256"
                or key.get("use", "sig") != "sig"
                or not isinstance(key.get("kid"), str)
                or not _KID.fullmatch(key["kid"])
                or key["kid"] in trusted
            ):
                raise ValueError("invalid trusted Cloudflare signing key")
            n = int.from_bytes(_decode_b64(key.get("n"), max_bytes=1024), "big")
            e = int.from_bytes(_decode_b64(key.get("e"), max_bytes=8), "big")
            if n.bit_length() < 2048 or n.bit_length() > 4096 or e != 65537:
                raise ValueError("unsafe RSA signing key parameters")
            try:
                trusted[key["kid"]] = rsa.RSAPublicNumbers(e, n).public_key()
            except ValueError as exc:
                raise ValueError("invalid signing key") from exc
        return trusted

    def verify(self, token: str) -> VerifiedAccessPrincipal:
        if not isinstance(token, str) or not 0 < len(token) <= _MAX_JWT or token.count(".") != 2:
            raise AccessAuthenticationDenied("missing or oversized Access JWT")
        header_raw, payload_raw, signature_raw = token.split(".")
        header = _parse_object(_decode_b64(header_raw, max_bytes=1024))
        payload_bytes = _decode_b64(payload_raw, max_bytes=4096)
        signature = _decode_b64(signature_raw, max_bytes=1024)
        if (
            header.get("alg") != "RS256"
            or header.get("typ", "JWT") != "JWT"
            or not isinstance(header.get("kid"), str)
            or header["kid"] not in self._keys
            or len(signature) != self._keys[header["kid"]].key_size // 8
        ):
            raise AccessAuthenticationDenied("untrusted Access JWT algorithm or key")
        signed = (header_raw + "." + payload_raw).encode("ascii")
        try:
            self._keys[header["kid"]].verify(
                signature, signed, padding.PKCS1v15(), hashes.SHA256(),
            )
        except (InvalidSignature, ValueError) as exc:
            raise AccessAuthenticationDenied("invalid Access JWT signature") from exc
        claims = _parse_object(payload_bytes)
        audience = claims.get("aud")
        expected_audience = (
            (isinstance(audience, str) and audience == self.audience)
            or (isinstance(audience, list) and bool(audience)
                and all(isinstance(item, str) for item in audience)
                and self.audience in audience)
        )
        now = int(self._clock())
        exp, iat, nbf = claims.get("exp"), claims.get("iat"), claims.get("nbf")
        if (
            claims.get("iss") != self.issuer
            or expected_audience is not True
            or claims.get("type") != "app"
            or type(exp) is not int or type(iat) is not int
            or type(nbf) not in {int, type(None)}
            or exp <= now - self._skew
            or iat > now + self._skew
            or (nbf is not None and nbf > now + self._skew)
            or iat >= exp
            or exp - iat > 60 * 60 * 24 * 31
            or not isinstance(claims.get("sub"), str)
            or not _SUB.fullmatch(claims["sub"])
        ):
            raise AccessAuthenticationDenied("Access JWT scope, user or lifetime denied")
        subject = claims["sub"]
        return VerifiedAccessPrincipal(
            principal_id="cf_" + hashlib.sha256(
                (self.issuer + "\0" + subject).encode("utf-8")
            ).hexdigest()[:48],
            provider_subject=subject,
            token_fingerprint=hashlib.sha256(token.encode("ascii")).hexdigest(),
            expires_at=exp,
            issuer=self.issuer,
        )


class CoreAccessSessionBridge:
    """Opt-in Core adapter. HTTP header is parsed ONLY here; guest never sees it."""

    def __init__(
        self, *, verifier: CloudflareAccessVerifier,
        authority: CoreAuthorityLedger,
        tenant_for_subject: Callable[[VerifiedAccessPrincipal], str],
    ) -> None:
        if (
            not isinstance(verifier, CloudflareAccessVerifier)
            or not isinstance(authority, CoreAuthorityLedger)
            or not callable(tenant_for_subject)
        ):
            raise TypeError("host verified Access JWT, authority and tenant policy required")
        self._verifier = verifier
        self._authority = authority
        self._tenant = tenant_for_subject

    def authenticate_headers(self, headers: Mapping[str, str]) -> CoreRequestIdentity:
        if not isinstance(headers, Mapping):
            raise AccessAuthenticationDenied("Core Access authentication required")
        # Header lookup is case-insensitive, but duplicates/folding are denied.
        matches = [v for k, v in headers.items()
                   if isinstance(k, str) and k.lower() == "cf-access-jwt-assertion"]
        if len(matches) != 1 or not isinstance(matches[0], str) or "," in matches[0]:
            raise AccessAuthenticationDenied("Access JWT header required")
        verified = self._verifier.verify(matches[0])
        tenant_id = self._tenant(verified)
        if not isinstance(tenant_id, str) or not _TENANT.fullmatch(tenant_id):
            raise AccessAuthenticationDenied("tenant mapping denied")
        caller = TrustedCaller(verified.principal_id, tenant_id)
        try:
            session_id = self._authority.bind_access_session_by_host(
                caller, token_fingerprint=verified.token_fingerprint,
                jwt_expires_at=verified.expires_at,
            )
        except AuthorityDenied as exc:
            raise AccessAuthenticationDenied("Core session unavailable") from exc
        return CoreRequestIdentity(caller, session_id, verified.expires_at)


__all__ = [
    "AccessAuthenticationDenied", "VerifiedAccessPrincipal", "CoreRequestIdentity",
    "CloudflareAccessVerifier", "CoreAccessSessionBridge",
]
