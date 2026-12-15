"""CI-only REAL source-built v10 OCI byte relay over ephemeral self-signed TLS.

This is NOT GHCR: the exact root/child/config have FIRST been pushed to
a real disposable Docker Registry v2 and independently fetched by SHA.
This second, isolated TLS test origin serves only those three immutable
bytes over a real X509-validated localhost socket, then the original
source/archive/diff IDs and two newly physically stored signatures are
verified by the same Core preproduction HTTPS verifier.

No GHCR upload, publisher identity, Docker socket in this helper,
customer machine, v9 data, SMTP, Portainer, release or image activation.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import re
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from postmaster.core_v10_registry_distribution_feed import (
    make_v10_canonical_signed_registry_distribution_link_v2,
)
from postmaster.core_v10_owner_signed_https_registry_readback import (
    verify_v10_owner_signed_https_registry_readback,
)
from postmaster.core_v10_original_oci_layer_stream import (
    _ACCEPTED,_DIGEST,_MAX_COMPRESSED,_MAX_TOTAL_COMPRESSED,_MAX_LAYERS,
)
from v10_local_dual_signed_distribution_publisher import (
    publish_v10_private_dual_signed_distribution,
    verify_v10_private_dual_signed_distribution,
    _read_private, _FILES, _MAX,
)

_NAMESPACE = "postmaster-v10-local-ci-only"
_INDEX_MEDIA = frozenset((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
))
_CHILD_MEDIA = frozenset((
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
_CONFIG_MEDIA = "application/octet-stream"
_DENIED = "original v10 source-built CI-only actual TLS registry relay refused"


def _deny() -> None:
    raise PermissionError(_DENIED)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _OriginalOCIDigestOnlyTLSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        row = self.server.source_built_oci_docs.get(self.path)
        if row is None:
            layer = self.server.source_built_oci_layer_docs.get(self.path)
            if layer is not None:
                self._actual_layer(*layer)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body, media, digest = row
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Docker-Content-Digest", digest)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _actual_layer(self,digest,size,media):
        # Only exact signed child descriptors are registered. No generic
        # proxy URL, redirect, token, mutable tag or write is supported.
        conn=http.client.HTTPConnection("127.0.0.1",port=50417,timeout=90)
        sent=False
        try:
            conn.request("GET","/v2/"+_NAMESPACE+"/blobs/"+digest,headers={
                "Accept":"application/octet-stream","Accept-Encoding":"identity",
                "Connection":"close"})
            reply=conn.getresponse()
            if (reply.status!=200 or reply.getheader("Location") is not None
                or reply.getheader("WWW-Authenticate") is not None
                or reply.getheader("Content-Range") is not None
                or reply.getheader("Content-Encoding","identity").lower()!="identity"
                or reply.getheader("Docker-Content-Digest") not in (None,digest)
                or reply.getheader("Content-Length")!=str(size)
                or (reply.getheader("Content-Type") or "").split(";",1)[0].strip().lower()
                    not in ("application/octet-stream",media)):
                _deny()
            self.send_response(200)
            self.send_header("Content-Type",media)
            self.send_header("Content-Length",str(size))
            self.send_header("Docker-Content-Digest",digest)
            self.send_header("Connection","close")
            self.end_headers()
            sent=True
            left=size
            while left:
                chunk=reply.read(min(left,128*1024))
                if not chunk:
                    _deny()
                self.wfile.write(chunk)
                left-=len(chunk)
            if reply.read(1):
                _deny()
        except Exception:
            # Partial response remains a hard refusal in the consumer's
            # length + compressed hash + decompressed diffID verifier.
            if not sent:
                self.send_response(502)
                self.send_header("Content-Length","0")
                self.send_header("Connection","close")
                self.end_headers()
        finally:
            self.close_connection=True
            conn.close()

    def log_message(self, *_: Any) -> None:
        # Never output signed payloads, private keys or request paths.
        pass


def _new_local_test_certificate(directory: Path) -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(
        x509.oid.NameOID.COMMON_NAME, "v10-source-built-CI-only-HTTPS",
    )])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert = directory / "localhost-source-built.pem"
    private = directory / "localhost-disposable-private.pem"
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    cert.chmod(0o600)
    private.chmod(0o600)
    return cert


def attest_original_source_built_registry_with_real_private_TLS(
    *,
    registry_root: bytes,
    registry_child: bytes,
    registry_config: bytes,
    signer: Ed25519PrivateKey,
    original_source_commit: str,
    original_archive_sha256: str,
    original_oci_leaf_sha256: str,
    original_image_store_sha256: str,
    original_diffids: list[str],
    original_full_runtime_config: dict[str, Any],
    explicit_ephemeral_ci_only: bool = False,
    explicit_actual_registry_witnessed_layers: bool = False,
    original_physical_archive: Path | None = None,
) -> dict[str, Any]:
    """The actual source-built image becomes two fresh signed HTTPS OCI bytes.

    Original raw bytes come only from the already separately verified real
    Docker Registry v2 fetch. This TLS relay is intentionally NOT GHCR.
    """
    try:
        if (
            explicit_ephemeral_ci_only is not True
            or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_OS") != "Linux"
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or os.geteuid() == 0
            or Path("/data").exists()
            or not isinstance(signer, Ed25519PrivateKey)
            or type(original_full_runtime_config) is not dict
            or type(original_diffids) is not list
            or type(explicit_actual_registry_witnessed_layers) is not bool
            or (explicit_actual_registry_witnessed_layers is not (original_physical_archive is not None))
        ):
            _deny()
        for raw in (registry_root, registry_child, registry_config):
            if type(raw) is not bytes or not 1 <= len(raw) <= 1024*1024:
                _deny()
        root_media = json.loads(registry_root)["mediaType"]
        child_media = json.loads(registry_child)["mediaType"]
        if (
            root_media not in _INDEX_MEDIA | _CHILD_MEDIA
            or child_media not in _CHILD_MEDIA
        ):
            _deny()
        if root_media in _CHILD_MEDIA and registry_root != registry_child:
            _deny()
        root_digest = "sha256:" + _sha(registry_root)
        child_digest = "sha256:" + _sha(registry_child)
        config_digest = "sha256:" + _sha(registry_config)
        with tempfile.TemporaryDirectory(
            prefix="v10-disposable-source-built-TLS-", dir="/tmp",
        ) as certdir:
            tls_dir = Path(certdir)
            certificate = _new_local_test_certificate(tls_dir)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(
                certfile=str(certificate),
                keyfile=str(tls_dir/"localhost-disposable-private.pem"),
            )
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0), _OriginalOCIDigestOnlyTLSHandler,
            )
            server.daemon_threads = True
            base = "/v2/" + _NAMESPACE
            docs = {
                base + "/manifests/" + root_digest:
                    (registry_root, root_media, root_digest),
                base + "/manifests/" + child_digest:
                    (registry_child, child_media, child_digest),
                base + "/blobs/" + config_digest:
                    (registry_config, _CONFIG_MEDIA, config_digest),
            }
            server.source_built_oci_docs = docs
            server.source_built_oci_layer_docs={}
            if explicit_actual_registry_witnessed_layers:
                layers=json.loads(registry_child)["layers"]
                if (type(layers) is not list or not 1<=len(layers)<=_MAX_LAYERS
                    or len(layers)!=len(original_diffids)):
                    _deny()
                total=0
                for item in layers:
                    if (type(item) is not dict or set(item)-{"mediaType","digest","size","annotations"}
                        or item.get("mediaType") not in _ACCEPTED
                        or type(item.get("digest")) is not str or _DIGEST.fullmatch(item["digest"]) is None
                        or type(item.get("size")) is not int or not 1<=item["size"]<=_MAX_COMPRESSED):
                        _deny()
                    path=base+"/blobs/"+item["digest"]
                    total+=item["size"]
                    if path in docs or path in server.source_built_oci_layer_docs or total>_MAX_TOTAL_COMPRESSED:
                        _deny()
                    server.source_built_oci_layer_docs[path]=(item["digest"],item["size"],item["mediaType"])
            server.socket = context.wrap_socket(
                server.socket, server_side=True,
            )
            worker = threading.Thread(
                target=server.serve_forever,
                name="v10-real-original-OCI-byte-TLS-relay",
                daemon=True,
            )
            worker.start()
            try:
                port = server.server_address[1]
                approved_repo = (
                    "127.0.0.1:" + str(port) + "/" + _NAMESPACE
                )
                owner = OriginalV10SignedFeedOwnerPolicy(
                    public_ed25519_key=signer.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
                    ),
                    source_repository="the-code-learner/mail-task-mcp-server",
                    image_repository=approved_repo,
                    channel="beta", sequence_floor=1,
                    previous_version="v10.0.0-beta.1",
                )
                v1 = make_original_v10_canonical_manifest_for_offline_fixtures(
                    version="v10.0.0-beta.2", channel="beta", sequence=2,
                    source_commit=original_source_commit,
                    image_repository=approved_repo,
                    oci_sha256=root_digest[7:],
                    archive_sha256=original_archive_sha256,
                )
                v2 = make_v10_canonical_signed_registry_distribution_link_v2(
                    owner_policy=owner,
                    version="v10.0.0-beta.2", sequence=2,
                    source_commit=original_source_commit,
                    v1_signed_manifest_sha256=_sha(v1),
                    original_archive_sha256=original_archive_sha256,
                    original_archive_primary_oci_leaf_sha256=original_oci_leaf_sha256,
                    original_image_store_id_sha256=original_image_store_sha256,
                    original_rootfs_diffids=original_diffids,
                    registry_top_manifest_sha256=root_digest[7:],
                    registry_runnable_manifest_sha256=child_digest[7:],
                    registry_config_sha256=config_digest[7:],
                )
                pins = dict(
                    independently_pinned_source_commit=original_source_commit,
                    independently_pinned_archive_sha256=original_archive_sha256,
                    independently_pinned_local_oci_leaf_sha256=original_oci_leaf_sha256,
                    independently_pinned_original_store_id_sha256=original_image_store_sha256,
                    independently_pinned_rootfs_diffids=original_diffids,
                )
                witness_context=nullcontext(None)
                if explicit_actual_registry_witnessed_layers:
                    from v10_ci_source_built_release_witness import separate_source_built_release_witness
                    witness_context=separate_source_built_release_witness(owner_policy=owner)
                witnessed={}
                with tempfile.TemporaryDirectory(
                    prefix="postmaster-v10-private-distribution-", dir="/tmp",
                ) as bundle_dir, witness_context as remote:
                    root = Path(bundle_dir)
                    bundle=dict(private_root=root, owner_policy=owner,
                        pre_signed_v1_manifest=v1, pre_signed_v1_signature=signer.sign(v1),
                        pre_signed_v2_link=v2, pre_signed_v2_signature=signer.sign(v2), **pins)
                    if explicit_actual_registry_witnessed_layers:
                        from v10_witnessed_release_feed import publish_witnessed_release
                        from v10_witnessed_offline_install_preflight import preflight_witnessed_distribution_for_offline_install
                        published=publish_witnessed_release(remote=remote,
                            explicit_preproduction_only=True,**bundle)
                        # Sign the local runnable leaf in its own manifest.
                        # The registry-root signature is NOT interchangeable.
                        offline=make_original_v10_canonical_manifest_for_offline_fixtures(
                            version="v10.0.0-beta.2",channel="beta",sequence=2,
                            source_commit=original_source_commit,image_repository=approved_repo,
                            oci_sha256=original_oci_leaf_sha256,archive_sha256=original_archive_sha256)
                        witnessed=preflight_witnessed_distribution_for_offline_install(
                            archive=original_physical_archive,offline_manifest_bytes=offline,
                            offline_detached_signature=signer.sign(offline),
                            offline_owner_policy=owner,feed_owner_policy=owner,
                            private_feed_root=root,remote=remote,
                            independently_pinned_source_commit=original_source_commit,
                            independently_pinned_archive_sha256=original_archive_sha256,
                            independently_pinned_original_store_id_sha256=original_image_store_sha256,
                            ci_loopback_ca_file=certificate,explicit_ci_loopback_only=True,
                            explicit_preproduction_readonly_only=True)
                        if (published["trusted_release_witness_generation"]!=1
                            or witnessed["trusted_release_pointer_sha256"]!=published["trusted_release_pointer_sha256"]
                            or witnessed["witnessed_current_release_and_complete_registry_material_verified"] is not True
                            or witnessed["same_local_artifacts_and_signed_remote_HEAD_reverified_after_stream"] is not True
                            or witnessed["layer_count"]!=len(original_diffids)
                            or witnessed["original_signed_offline_archive_and_current_witnessed_release_match"] is not True
                            or witnessed["original_archive_bytes_reverified_after_registry_stream"] is not True
                            or witnessed["installer_invoked"] is not False
                            or witnessed["automatic_install_or_activation_authorized"] is not False):
                            _deny()
                    else:
                        published=publish_v10_private_dual_signed_distribution(
                            **bundle,explicit_offline_preproduction_only=True)
                    reread = verify_v10_private_dual_signed_distribution(
                        private_root=root, owner_policy=owner,
                        **pins, explicit_offline_preproduction_only=True,
                    )
                    if (
                        published["private_v10_atomic_dual_signature_bundle_committed"]
                            is not True
                        or reread["local_monotonic_pointer_and_four_signed_files_verified"]
                            is not True
                    ):
                        _deny()
                    folder = root/"beta"/"release-2-v10.0.0-beta.2"
                    raw = [
                        _read_private(folder / name, limit)
                        for name, limit in zip(_FILES, _MAX)
                    ]
                    verified = verify_v10_owner_signed_https_registry_readback(
                        v1_manifest_bytes=raw[0],
                        v1_detached_signature=raw[1],
                        v2_link_manifest_bytes=raw[2],
                        v2_detached_signature=raw[3],
                        owner_policy=owner,
                        **pins,
                        independently_pinned_original_runtime_config=
                            original_full_runtime_config,
                        ci_loopback_ca_file=certificate,
                        explicit_ci_loopback_only=True,
                        explicit_preproduction_readonly_only=True,
                    )
                for flag in (
                    "actual_approved_registry_https_digest_bytes_verified",
                    "actual_tls_origin_hostname_and_trust_chain_verified",
                    "ci_ephemeral_localhost_registry_only",
                    "supplied_registry_bytes_match_both_owner_signatures",
                    "remote_config_full_runtime_and_original_rootfs_pins_match",
                ):
                    if verified.get(flag) is not True:
                        _deny()
                for flag in (
                    "real_external_registry_or_GHCR_publisher_verified",
                    "image_downloaded_or_installed",
                    "production_ready","live_cutover_authorized",
                ):
                    if verified.get(flag) is not False:
                        _deny()
                return {
                    "source_built_real_registry_byte_copy_reverified_over_real_CA_authenticated_TLS": True,
                    "source_built_real_registry_OCI_bytes_bound_to_physical_reopened_two_owner_test_signatures": True,
                    "source_built_actual_OCI_root_child_config_immutable_TLS_GETs_verified": True,
                    "source_built_witnessed_release_full_TLS_layers_verified": bool(witnessed),
                    "source_built_witnessed_original_offline_archive_verified": witnessed.get(
                        "original_signed_offline_archive_and_current_witnessed_release_match",False),
                    "source_built_witnessed_original_archive_rehashed_after_stream": witnessed.get(
                        "original_archive_bytes_reverified_after_registry_stream",False),
                    "source_built_witnessed_release_layer_count": witnessed.get("layer_count",0),
                    "source_built_witnessed_release_compressed_bytes": witnessed.get("compressed_layer_bytes_verified",0),
                    "source_built_witnessed_release_uncompressed_bytes": witnessed.get("uncompressed_layer_bytes_verified",0),
                    "source_built_witnessed_release_same_head_after_stream": witnessed.get(
                        "same_local_artifacts_and_signed_remote_HEAD_reverified_after_stream",False),
                    "real_GHCR_origin_or_publisher_contacted": False,
                    "real_operator_signing_key_used": False,
                    "production_ready": False,
                    "live_cutover_authorized": False,
                }
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=5)
    except BaseException:
        _deny()


__all__ = ("attest_original_source_built_registry_with_real_private_TLS",)
