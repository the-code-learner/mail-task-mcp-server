"""Operator-only private-network release witness trust bootstrap.

Separately provisioned public key, token and CA, never a signer private key.
No Core network permissions, upload, install or production authority.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from postmaster.core_v10_signed_release_feed import OriginalV10SignedFeedOwnerPolicy
from v10_remote_head_trust_bootstrap import _owner_file
from v10_remote_monotonic_head_client import V10TrustedRemoteHeadClient
from v10_remote_monotonic_head_authority import _private_ipv4
from v10_witnessed_release_feed import expected_release_witness_stream

_SHA=re.compile(r"[0-9a-f]{64}\Z")


def _deny():
    raise PermissionError("v10 private-network release witness bootstrap denied") from None


def build_private_network_release_witness_by_host(
    *,owner_policy:OriginalV10SignedFeedOwnerPolicy,
    endpoint_https_url:str,operator_token_file:Path,pinned_public_key_file:Path,
    pinned_tls_ca_file:Path,expected_witness_public_key_sha256:str,
    expected_ca_sha256:str,explicit_private_network_preproduction:bool=False,
)->V10TrustedRemoteHeadClient:
    """Construct only the release-specific typed client; no network I/O."""
    try:
        if (explicit_private_network_preproduction is not True
            or os.name!="posix" or os.geteuid()!=65532
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or Path("/data").exists()
            or not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or type(endpoint_https_url) is not str
            or any(type(x) is not str or _SHA.fullmatch(x) is None for x in
                   (expected_witness_public_key_sha256,expected_ca_sha256))):
            _deny()
        endpoint=urlsplit(endpoint_https_url)
        if not _private_ipv4(endpoint.hostname):
            _deny()
        paths=(operator_token_file,pinned_public_key_file,pinned_tls_ca_file)
        if (any(not isinstance(p,Path) or not p.is_absolute()
                or p.resolve(strict=True)!=p or p.is_relative_to(Path("/data"))
                for p in paths) or len(set(paths))!=3):
            _deny()
        raw_public=_owner_file(pinned_public_key_file,max_bytes=32)
        ca=_owner_file(pinned_tls_ca_file,max_bytes=16384)
        token=_owner_file(operator_token_file,max_bytes=65)
        if token.endswith(b"\n"):
            token=token[:-1]
        token=token.decode("ascii")
        if (len(raw_public)!=32 or raw_public==owner_policy.public_ed25519_key
            or not hmac.compare_digest(hashlib.sha256(raw_public).hexdigest(),
                                      expected_witness_public_key_sha256)
            or not hmac.compare_digest(hashlib.sha256(ca).hexdigest(),expected_ca_sha256)
            or _SHA.fullmatch(token) is None):
            _deny()
        return V10TrustedRemoteHeadClient(
            url=endpoint_https_url,expected_remote_server_name=endpoint.hostname,
            stream=expected_release_witness_stream(owner_policy=owner_policy),
            operator_token=token,trust_public_key=Ed25519PublicKey.from_public_bytes(raw_public),
            ca_file=pinned_tls_ca_file,expected_ca_sha256=expected_ca_sha256,
            explicit_private_network_preproduction=True)
    except Exception:
        _deny()
