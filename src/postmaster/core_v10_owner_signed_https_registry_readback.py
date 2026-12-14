"""Read-only, origin-locked HTTPS Registry v2 verification of v10 owner-signed OCI.

The signed v1+v2 owner policy is verified BEFORE the first HTTPS request.
Only the exact immutable signed image root/child and config can be fetched:
no mutable tags, unapproved redirects, operator credentials, Docker, GHCR
publication, plugin authority, v9 source mounts, SMTP or activation.

The production remote host is restricted to public ghcr.io, using the
system CA store. A disposable localhost TLS server and owner-provided test
CA are allowed ONLY for opt-in isolated CI; never in a production context.
HTTPS origin authenticity is not a publisher provenance attestation.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
from typing import Any
from urllib.parse import urlsplit

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy, _json_strict,
)
from postmaster.core_v10_registry_distribution_feed import (
    verify_v10_independent_signed_registry_distribution_v2,
)
from postmaster.core_v10_registry_distribution_readback import (
    verify_v10_owner_signed_registry_raw_readback,
)

_ROOT_MEDIA = frozenset((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
_CHILD_MEDIA = frozenset((
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
_BLOB_MEDIA = frozenset((
    "application/octet-stream",
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
))
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
_MAX_MANIFEST = 1024 * 1024
_MAX_CONFIG = 1024 * 1024
_DENIAL = "v10 owner-signed HTTPS registry digest evidence refused"
_TIMEOUT = 8


class V10OwnerHTTPSRegistryDenied(PermissionError):
    """Fixed redacted refusal; no credentials, registry data or server URLs."""


def _deny() -> None:
    raise V10OwnerHTTPSRegistryDenied(_DENIAL)


def _transport_policy(
    owner_policy: OriginalV10SignedFeedOwnerPolicy,
    ci_loopback_ca_file: Path | None,
    explicit_ci_loopback_only: bool,
) -> tuple[str, int, str, ssl.SSLContext, bool]:
    image_repository = owner_policy.image_repository
    authority, separator, namespace = image_repository.partition("/")
    if (
        not separator
        or not namespace
        or len(namespace) > 180
        or namespace.startswith("/")
        or namespace.endswith("/")
        or any(part in ("", ".", "..") for part in namespace.split("/"))
    ):
        _deny()
    if authority == "ghcr.io":
        if ci_loopback_ca_file is not None or explicit_ci_loopback_only:
            _deny()
        host, port, loopback = "ghcr.io", 443, False
        context = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
    else:
        if (
            explicit_ci_loopback_only is not True
            or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.geteuid() == 0
            or Path("/data").exists()
            or ci_loopback_ca_file is None
            or not isinstance(ci_loopback_ca_file, Path)
            or authority.partition(":")[0] != "127.0.0.1"
            or authority.count(":") != 1
        ):
            _deny()
        host, port_str = authority.split(":")
        if not port_str.isascii() or not port_str.isdecimal():
            _deny()
        port = int(port_str)
        if not 1 <= port <= 65535:
            _deny()
        loopback = True
        if (
            not ci_loopback_ca_file.is_absolute()
            or ci_loopback_ca_file.is_symlink()
            or ci_loopback_ca_file.resolve(strict=True) != ci_loopback_ca_file
            or not ci_loopback_ca_file.is_file()
        ):
            _deny()
        st = ci_loopback_ca_file.lstat()
        if (
            st.st_uid != os.geteuid()
            or not stat.S_ISREG(st.st_mode)
            or stat.S_IMODE(st.st_mode) != 0o600
            or st.st_nlink != 1
            or not 1 <= st.st_size <= 8192
        ):
            _deny()
        context = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH, cafile=str(ci_loopback_ca_file),
        )
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        _deny()
    return host, port, namespace, context, loopback



_PUBLIC_TOKEN_MAX = 8192
_ANON_TOKEN = re.compile(r"[A-Za-z0-9_.=~+/-]{16,4096}\Z")


def _parse_anonymous_ghcr_token(raw: bytes) -> str:
    """Strictly bounded anonymous read token; never return it in a receipt."""
    if type(raw) is not bytes or not 1 <= len(raw) <= _PUBLIC_TOKEN_MAX:
        _deny()
    # The unsigned GHCR token response is ordinary JSON, NOT the canonical
    # bytes required of our independently signed release manifests. Still
    # refuse duplicate keys, NaN, invalid UTF-8 and unbounded structures.
    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        data: dict[str, Any] = {}
        for name, value in pairs:
            if name in data:
                _deny()
            data[name] = value
        return data

    def no_constant(_value: str) -> None:
        _deny()

    try:
        data = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=unique_pairs,
            parse_constant=no_constant,
        )
    except (UnicodeError, ValueError, TypeError):
        _deny()
    if (
        type(data) is not dict
        or set(data) - {"token", "access_token", "expires_in", "issued_at"}
        or not ({"token", "access_token"} & set(data))
    ):
        _deny()
    token = data.get("token", data.get("access_token"))
    if (
        type(token) is not str
        or _ANON_TOKEN.fullmatch(token) is None
        or (
            "token" in data and "access_token" in data
            and data["token"] != data["access_token"]
        )
        or ("expires_in" in data and (
            type(data["expires_in"]) is not int
            or not 1 <= data["expires_in"] <= 3600
        ))
        or ("issued_at" in data and (
            type(data["issued_at"]) is not str
            or len(data["issued_at"]) > 64
        ))
    ):
        _deny()
    return token


def _anonymous_public_ghcr_pull_token(
    namespace: str, context: ssl.SSLContext,
) -> str:
    """One exact anonymous GHCR:443 /token request, pull scope ONLY.

    This does NOT load credentials from env, Docker config, GITHUB_TOKEN,
    user state or an untrusted challenge realm. No upstream network at all
    occurs until both owner signatures have been independently verified.
    """
    if (
        type(namespace) is not str
        or re.fullmatch(r"[a-z0-9][a-z0-9_./-]{0,179}", namespace) is None
        or any(p in ("", ".", "..") for p in namespace.split("/"))
    ):
        _deny()
    path = "/token?scope=repository:" + namespace + ":pull&service=ghcr.io"
    connection = http.client.HTTPSConnection(
        "ghcr.io", port=443, context=context, timeout=_TIMEOUT,
    )
    try:
        connection.request(
            "GET", path,
            headers={
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": "postmaster-v10-anonymous-read-only",
                "Connection": "close",
            },
        )
        result = connection.getresponse()
        if (
            result.status != 200
            or (result.getheader("Content-Type") or "").split(";", 1)[0]
                .strip().lower() != "application/json"
            or result.getheader("Content-Encoding", "identity").lower()
                != "identity"
            or result.getheader("Location") is not None
            or result.getheader("Content-Range") is not None
            or result.getheader("WWW-Authenticate") is not None
        ):
            _deny()
        length = result.getheader("Content-Length")
        if length is not None and (
            not length.isascii() or not length.isdecimal()
            or not 1 <= int(length) <= _PUBLIC_TOKEN_MAX
        ):
            _deny()
        raw = result.read(_PUBLIC_TOKEN_MAX + 1)
        if length is not None and len(raw) != int(length):
            _deny()
        return _parse_anonymous_ghcr_token(raw)
    finally:
        connection.close()




def _cdn_target_ghcr_blob_only(
    location: str, expected_digest: str,
) -> str:
    """Parse ONE fixed-storage redirect; never trust as signed release metadata.

    GHCR's OCI blobs may return 307 to its object-store CDN. We accept only
    the one exact GitHub package blob origin; no userinfo, fragments, ports,
    relative paths, other hosts, other schemes or second redirects.
    The opaque CDN URL is not stored, printed or returned.
    """
    if (
        type(location) is not str
        or not 1 <= len(location) <= 12000
        or type(expected_digest) is not str
        or _DIGEST.fullmatch(expected_digest) is None
        or any(ord(char) < 33 or ord(char) > 126 for char in location)
        or "\\" in location
    ):
        _deny()
    try:
        split = urlsplit(location)
        if (
            split.scheme != "https"
            or split.netloc != "pkg-containers.githubusercontent.com"
            or split.hostname != "pkg-containers.githubusercontent.com"
            or split.username is not None
            or split.password is not None
            or split.port not in (None, 443)
            or split.fragment
            or not split.query
            or not 1 <= len(split.query) <= 10000
            or not re.fullmatch(r"/ghcr[0-9]+/blobs/sha256:[a-f0-9]{64}", split.path)
        ):
            _deny()
    except (ValueError, UnicodeError):
        _deny()
    return split.path + "?" + split.query


def _get_ghcr_cdn_digest_blob(
    location: str,
    expected_digest: str,
    context: ssl.SSLContext,
    accepted_media: frozenset[str],
    max_bytes: int,
) -> bytes:
    """One exact TLS CDN GET, independent SHA verification; NO Bearer leak."""
    path = _cdn_target_ghcr_blob_only(location, expected_digest)
    connection = http.client.HTTPSConnection(
        "pkg-containers.githubusercontent.com", port=443,
        context=context, timeout=_TIMEOUT,
    )
    try:
        # Never pass the GHCR Bearer token, cookies, caller headers or auth
        # of any kind to GitHub's signed-URL object storage endpoint.
        connection.request("GET", path, headers={
            "Accept": "application/octet-stream",
            "Accept-Encoding": "identity",
            "Cache-Control": "no-transform",
            "User-Agent": "postmaster-v10-owner-signed-preproduction",
            "Connection": "close",
        })
        result = connection.getresponse()
        if (
            result.status != 200
            or result.getheader("Location") is not None
            or result.getheader("WWW-Authenticate") is not None
            or result.getheader("Content-Range") is not None
            or result.getheader("Content-Encoding","identity").lower() != "identity"
        ):
            _deny()
        media = (result.getheader("Content-Type") or "").split(";",1)[0].strip().lower()
        if media not in accepted_media:
            _deny()
        reported = result.getheader("Docker-Content-Digest")
        if reported is not None and reported != expected_digest:
            _deny()
        length = result.getheader("Content-Length")
        if length is not None and (
            not length.isascii() or not length.isdecimal()
            or not 1 <= int(length) <= max_bytes
        ):
            _deny()
        raw = result.read(max_bytes + 1)
        if (
            not 1 <= len(raw) <= max_bytes
            or (length is not None and len(raw) != int(length))
            or not hmac.compare_digest(
                "sha256:"+hashlib.sha256(raw).hexdigest(),
                expected_digest,
            )
        ):
            _deny()
        return raw
    finally:
        connection.close()


def _get_exact(
    host: str,
    port: int,
    namespace: str,
    context: ssl.SSLContext,
    kind: str,
    digest: str,
    accepted_media: frozenset[str],
    max_bytes: int,
    require_docker_digest_header: bool = False,
    anonymous_ghcr_token: str | None = None,
) -> bytes:
    if (
        kind not in ("manifests", "blobs")
        or type(digest) is not str
        or _DIGEST.fullmatch(digest) is None
        or (anonymous_ghcr_token is not None and (
            host != "ghcr.io" or port != 443 or type(anonymous_ghcr_token) is not str
            or _ANON_TOKEN.fullmatch(anonymous_ghcr_token) is None
        ))
    ):
        _deny()
    # No caller URL, proxies, tags, redirects or operator credentials.
    path = "/v2/" + namespace + "/" + kind + "/" + digest
    connection = http.client.HTTPSConnection(
        host, port=port, context=context, timeout=_TIMEOUT,
    )
    try:
        headers = {
            "Accept": ", ".join(sorted(accepted_media)),
            "Accept-Encoding": "identity",
            "Cache-Control": "no-transform",
            "User-Agent": "postmaster-v10-owner-signed-preproduction",
            "Connection": "close",
        }
        if anonymous_ghcr_token is not None:
            # Only the pre-approved GHCR service sees its own short-lived,
            # anonymously obtained, repository-scoped PULL token.
            headers["Authorization"] = "Bearer " + anonymous_ghcr_token
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        # GHCR blob GET may issue one 307 to fixed GitHub package storage.
        # No auth is forwarded and the CDN response is separately re-hashed.
        # Manifest/index redirects, 302s and any second redirect still fail.
        if response.status == 307 and kind == "blobs" and host == "ghcr.io" and port == 443:
            if (
                response.getheader("WWW-Authenticate") is not None
                or response.getheader("Content-Range") is not None
                or response.getheader("Content-Encoding","identity").lower() != "identity"
            ):
                _deny()
            return _get_ghcr_cdn_digest_blob(
                response.getheader("Location"), digest, context,
                accepted_media, max_bytes,
            )
        if (
            response.status != 200
            or response.getheader("Content-Encoding", "identity").lower()
                != "identity"
            or response.getheader("Content-Range") is not None
            or response.getheader("Location") is not None
            or response.getheader("WWW-Authenticate") is not None
            or (response.getheader("Content-Type") or "").split(";", 1)[0]
                .strip().lower() not in accepted_media
        ):
            _deny()
        reported = response.getheader("Docker-Content-Digest")
        if (
            (require_docker_digest_header and reported != digest)
            or (reported is not None and reported != digest)
        ):
            _deny()
        length = response.getheader("Content-Length")
        if length is not None and (
            not length.isascii() or not length.isdecimal()
            or not 1 <= int(length) <= max_bytes
        ):
            _deny()
        body = response.read(max_bytes + 1)
        if (
            not 1 <= len(body) <= max_bytes
            or (length is not None and int(length) != len(body))
            or not hmac.compare_digest(
                "sha256:" + hashlib.sha256(body).hexdigest(),
                digest,
            )
        ):
            _deny()
        return body
    finally:
        connection.close()


def verify_v10_owner_signed_https_registry_readback(
    *,
    v1_manifest_bytes: bytes,
    v1_detached_signature: bytes,
    v2_link_manifest_bytes: bytes,
    v2_detached_signature: bytes,
    owner_policy: OriginalV10SignedFeedOwnerPolicy,
    independently_pinned_source_commit: str,
    independently_pinned_archive_sha256: str,
    independently_pinned_local_oci_leaf_sha256: str,
    independently_pinned_original_store_id_sha256: str,
    independently_pinned_rootfs_diffids: list[str],
    independently_pinned_original_runtime_config: dict[str, Any],
    ci_loopback_ca_file: Path | None = None,
    explicit_ci_loopback_only: bool = False,
    explicit_preproduction_readonly_only: bool = False,
) -> dict[str, Any]:
    """Get OCI by signed digest over verified TLS, then independently recheck.

    No remote publisher attestation, key-custody proof, OCI layer download,
    Docker image pull, production authorization, v9 migration or rollout.
    """
    try:
        if (
            explicit_preproduction_readonly_only is not True
            or not isinstance(owner_policy, OriginalV10SignedFeedOwnerPolicy)
            or type(independently_pinned_original_runtime_config) is not dict
        ):
            _deny()
        pins = dict(
            independently_pinned_source_commit=independently_pinned_source_commit,
            independently_pinned_archive_sha256=independently_pinned_archive_sha256,
            independently_pinned_local_oci_leaf_sha256=independently_pinned_local_oci_leaf_sha256,
            independently_pinned_original_store_id_sha256=independently_pinned_original_store_id_sha256,
            independently_pinned_rootfs_diffids=independently_pinned_rootfs_diffids,
        )
        # SIGNATURES FIRST. Never connect to a registry selected by a
        # malicious unsigned feed or unverified caller-origin URI.
        verified = verify_v10_independent_signed_registry_distribution_v2(
            link_manifest_bytes=v2_link_manifest_bytes,
            link_detached_signature=v2_detached_signature,
            v1_manifest_bytes=v1_manifest_bytes,
            v1_detached_signature=v1_detached_signature,
            owner_policy=owner_policy,
            **pins, explicit_offline_preproduction_only=True,
        )
        link = _json_strict(v2_link_manifest_bytes)
        top = "sha256:" + link["registry_top_manifest_sha256"]
        child = "sha256:" + link["registry_runnable_manifest_sha256"]
        config = "sha256:" + link["registry_config_sha256"]
        if verified["signed_registry_top_immutable_image_ref"] != (
            owner_policy.image_repository + "@" + top
        ):
            _deny()
        host, port, namespace, context, loopback = _transport_policy(
            owner_policy, ci_loopback_ca_file, explicit_ci_loopback_only,
        )
        # Public GHCR manifests normally require an anonymous, temporary
        # repository-scoped pull token. Fixed same-origin /token, never a
        # challenge-selected realm, username, PAT or external token service.
        public_token = (
            _anonymous_public_ghcr_pull_token(namespace, context)
            if not loopback else None
        )
        raw_top = _get_exact(
            host, port, namespace, context, "manifests", top,
            _ROOT_MEDIA, _MAX_MANIFEST, require_docker_digest_header=True,
            anonymous_ghcr_token=public_token,
        )
        raw_child = raw_top if child == top else _get_exact(
            host, port, namespace, context, "manifests", child,
            _CHILD_MEDIA, _MAX_MANIFEST,
            anonymous_ghcr_token=public_token,
        )
        raw_config = _get_exact(
            host, port, namespace, context, "blobs", config,
            _BLOB_MEDIA, _MAX_CONFIG,
            anonymous_ghcr_token=public_token,
        )
        checked = verify_v10_owner_signed_registry_raw_readback(
            v1_manifest_bytes=v1_manifest_bytes,
            v1_detached_signature=v1_detached_signature,
            v2_link_manifest_bytes=v2_link_manifest_bytes,
            v2_detached_signature=v2_detached_signature,
            owner_policy=owner_policy,
            **pins,
            independently_pinned_original_runtime_config=
                independently_pinned_original_runtime_config,
            requested_immutable_image_ref=owner_policy.image_repository+"@"+top,
            registry_docker_content_digest_header=top,
            registry_root_manifest_bytes=raw_top,
            registry_runnable_manifest_bytes=raw_child,
            registry_config_bytes=raw_config,
            explicit_offline_preproduction_only=True,
        )
        if (
            checked.get("supplied_registry_bytes_match_both_owner_signatures")
                is not True
            or checked.get(
                "remote_config_full_runtime_and_original_rootfs_pins_match"
            ) is not True
            or checked.get("production_ready") is not False
            or checked.get("live_cutover_authorized") is not False
        ):
            _deny()
        return {
            **checked,
            "kind": "postmaster.v10.preproduction.owner-signed-actual-https-registry-readback.v1",
            "requested_https_immutable_image_ref":
                verified["signed_registry_top_immutable_image_ref"],
            "actual_approved_registry_https_digest_bytes_verified": True,
            "actual_tls_origin_hostname_and_trust_chain_verified": True,
            "http_redirects_proxies_operator_credentials_or_mutable_tags_used": False,
            "anonymous_public_repository_pull_token_used": not loopback,
            "ci_ephemeral_localhost_registry_only": loopback,
            "production_publisher_oci_attestation_verified": False,
            "real_external_registry_publisher_key_custody_proven": False,
            "real_external_registry_or_GHCR_publisher_verified": False,
            "image_downloaded_or_installed": False,
            "production_ready": False,
            "live_cutover_authorized": False,
        }
    except BaseException:
        _deny()


__all__ = (
    "V10OwnerHTTPSRegistryDenied",
    "verify_v10_owner_signed_https_registry_readback",
)
