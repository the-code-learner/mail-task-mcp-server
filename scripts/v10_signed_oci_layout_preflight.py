#!/usr/bin/env python3
"""Offline, NEVER deploy: signed v10 OCI-layout input provenance preflight.

A registry tag, a checksum furnished by a candidate, or an OCI index alone
does NOT attest code identity. This strict developer contract requires a
locally staged, complete OCI layout, an independently pinned OCI manifest
digest, exact 3 first-party executable byte hashes, an Ed25519 signature
verified against an independently trusted host signer key and an externally
pinned source-commit/legacy-backup identity.

This is deliberately NOT a production OCI image builder or signer:
* static synthetic-only image entrypoint explicitly exits unsuccessfully;
* one small OCI layer may contain only non-secret test fixture source;
* all outputs explicitly deny machine deployment and SMTP/Plugin dispatch;
* real OCI image verification needs full base-layer policy, registry
  signature transparency/revocation, SBOM, cgroups, host sandbox and
  separately independently witnessed actual v9 backup+rollback.
No file or link under a real /data, ~/.docker or live Portainer is touched.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_COMMIT=re.compile(r"[a-f0-9]{40}\Z")
_DOMAIN=b"postmaster.v10.dev.synthetic.oci-layout.ed25519.v1\x00"
_MAX_MANIFEST=65536
_MAX_INDEX=8192
_MAX_CONFIG=32768
_MAX_LAYER=16*1024*1024
_MAX_TEST_FILES=128
_MAX_EXE_BYTES=16*1024*1024
_EXPECTED_KEYS=frozenset({
    "format_version","artifact_kind","epoch","source_commit",
    "image_manifest_sha256","core_sha256","launcher_sha256","runner_sha256",
    "original_backup_sha256","rollback_source_sha256","ci_evidence_sha256",
    "synthetic_only","production_approved","live_cutover_authorized",
})
_KIND="postmaster.v10.development.oci-layout"
_MANIFEST_MEDIA="application/vnd.oci.image.manifest.v1+json"
_CONFIG_MEDIA="application/vnd.oci.image.config.v1+json"
_LAYER_MEDIA="application/vnd.oci.image.layer.v1.tar"
_TEST_PREFIX="opt/postmaster-v10-candidate/"
_TEST_ENTRYPOINT=["/usr/bin/python3","-I","-c","import sys;sys.exit(78)"]
_CODE_SOURCE="https://github.com/the-code-learner/mail-task-mcp-server"


class V10SignedOCILayoutDenied(RuntimeError):
    """No untrusted path, original secret, raw payload or signer material disclosed."""


@dataclass(frozen=True)
class VerifiedV10DevOCILayout:
    """No ability to authorize, run, deploy, publish or migrate real v9."""
    oci_manifest_sha256:str
    original_source_commit:str
    signer_public_key_sha256:str
    epoch:int
    signed_core_executable_sha256:str
    signed_launcher_executable_sha256:str
    signed_runner_executable_sha256:str
    signed_legacy_backup_identity_verified:bool
    original_fixture_file_count:int
    synthetic_only:bool=True
    external_signer_witness_verified:bool=True
    production_ready:bool=False
    live_cutover_authorized:bool=False
    smtp_or_plugin_execution_verified:bool=False


def _canonical(value:object)->bytes:
    return json.dumps(
        value,sort_keys=True,separators=(",",":"),ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _json_canonical(data:bytes, *, max_bytes:int)->dict:
    if type(data) is not bytes or not 1<=len(data)<=max_bytes:
        raise V10SignedOCILayoutDenied("bounded canonical offline OCI JSON required")
    try:
        # Reject duplicate keys before canonicalization, not merely
        # after they have been silently collapsed by json.loads.
        def distinct(pairs):
            obj={}
            for key,val in pairs:
                if key in obj:
                    raise ValueError("duplicate untrusted OCI JSON key")
                obj[key]=val
            return obj
        obj=json.loads(data.decode("utf-8"),object_pairs_hook=distinct)
        if type(obj) is not dict or _canonical(obj)!=data:
            raise ValueError("noncanonical or nonobject OCI payload")
        return obj
    except (UnicodeError,ValueError,TypeError,OverflowError) as exc:
        raise V10SignedOCILayoutDenied(
            "malformed canonical image/attestation metadata"
        ) from exc


def _sha(value:str)->bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _descriptor(obj:object,media:str,max_size:int)->tuple[str,int]:
    if not isinstance(obj,dict) or set(obj)!={"mediaType","digest","size"}:
        raise V10SignedOCILayoutDenied("unexpected OCI descriptor schema")
    digest=obj.get("digest")
    size=obj.get("size")
    if (
        obj.get("mediaType")!=media
        or type(digest) is not str or not digest.startswith("sha256:")
        or not _sha(digest[7:])
        or type(size) is not int or not 1<=size<=max_size
    ):
        raise V10SignedOCILayoutDenied("OCI digest/size/media type mismatch")
    return digest[7:],size


def _safe_file(path:Path,max_size:int, *, executable:bool=False)->bytes:
    if not isinstance(path,Path) or not path.is_absolute():
        raise V10SignedOCILayoutDenied("trusted absolute offline OCI file required")
    try:
        if path.is_symlink() or path.resolve(strict=True)!=path:
            raise V10SignedOCILayoutDenied("linked OCI source inode denied")
        st=path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink!=1
            or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
            or not 1<=st.st_size<=max_size
            or (executable and not st.st_mode & stat.S_IXUSR)
        ):
            raise V10SignedOCILayoutDenied("untrusted mutable/unbounded OCI file")
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW
                   |getattr(os,"O_CLOEXEC",0))
        try:
            a=os.fstat(fd)
            if (a.st_dev,a.st_ino,a.st_size)!=(st.st_dev,st.st_ino,st.st_size):
                raise V10SignedOCILayoutDenied("OCI inode changed during open")
            with os.fdopen(fd,"rb") as stream:
                raw=stream.read(max_size+1)
                b=os.fstat(stream.fileno())
                if (
                    len(raw)!=st.st_size
                    or (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,
                        st.st_ctime_ns)
                    !=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
                ):
                    raise V10SignedOCILayoutDenied("OCI inode changed during read")
                return raw
        except BaseException:
            # fdopen owns the descriptor only after successful creation.
            # All normal read paths and exceptions inside with close it.
            raise
    except (OSError,ValueError) as exc:
        raise V10SignedOCILayoutDenied(
            "offline OCI source file unavailable or modified"
        ) from exc


def _blob(layout:Path,digest:str,size:int,max_size:int)->bytes:
    data=_safe_file(layout/"blobs"/"sha256"/digest,max_size)
    if len(data)!=size or not hmac.compare_digest(
        hashlib.sha256(data).hexdigest(),digest
    ):
        raise V10SignedOCILayoutDenied("offline OCI blob not source-bound")
    return data


def _check_fixture_layer(data:bytes)->int:
    try:
        count=0
        total=0
        with tarfile.open(fileobj=BytesIO(data),mode="r:") as archive:
            for info in archive:
                count+=1
                if count>_MAX_TEST_FILES:
                    raise V10SignedOCILayoutDenied("OCI source layer exceeds budget")
                path=PurePosixPath(info.name)
                if (
                    not info.isfile()
                    or info.issym() or info.islnk() or info.isdev()
                    or info.name.startswith("/")
                    or ".." in path.parts or "." in path.parts
                    or not info.name.startswith(_TEST_PREFIX)
                    or path.name.startswith(".")
                    or path.name.lower().endswith(
                        (".key",".pem",".p12",".pfx",".env",".secret",".credentials")
                    )
                    or any(fragment in path.name.lower()
                           for fragment in ("password","credential","private-key"))
                    or info.size<0 or info.size>_MAX_LAYER
                    or info.mode & 0o022
                ):
                    raise V10SignedOCILayoutDenied(
                        "OCI dev-only source layer could contain original private data"
                    )
                total+=info.size
                if total>_MAX_LAYER:
                    raise V10SignedOCILayoutDenied("unbounded OCI fixture data")
                member=archive.extractfile(info)
                if member is None or len(member.read(info.size+1))!=info.size:
                    raise V10SignedOCILayoutDenied("corrupt original OCI source layer")
        if not count:
            raise V10SignedOCILayoutDenied("empty/unverifiable OCI source layer")
        return count
    except (tarfile.TarError,EOFError,OSError) as exc:
        raise V10SignedOCILayoutDenied(
            "OCI synthetic source layer is not a bounded regular archive"
        ) from exc


def audit_signed_v10_dev_oci_layout(
    *,layout:Path,signed_attestation:bytes,ed25519_signature:bytes,
    independent_trusted_public_key:bytes,
    independent_trusted_key_sha256:str,
    independent_original_source_commit:str,
    independent_oci_manifest_sha256:str,
    original_v3_manifest_sha256:str|None,
    exact_executables:Mapping[str,Path],
    min_accepted_epoch:int=1,
    explicit_development_opt_in:bool=False,
)->VerifiedV10DevOCILayout:
    """Verify a *test-only* synthetic OCI layout, never publish or deploy.

    Caller must supply the original trust key, OCI digest, source commit
    and v9 archive pin OUT-OF-BAND, not from the untrusted envelope.
    """
    if (
        explicit_development_opt_in is not True
        or not isinstance(layout,Path) or not layout.is_absolute()
        or type(ed25519_signature) is not bytes or len(ed25519_signature)!=64
        or type(independent_trusted_public_key) is not bytes
        or len(independent_trusted_public_key)!=32
        or not _sha(independent_trusted_key_sha256)
        or type(independent_original_source_commit) is not str
        or _COMMIT.fullmatch(independent_original_source_commit) is None
        or not _sha(independent_oci_manifest_sha256)
        or (original_v3_manifest_sha256 is not None
            and not _sha(original_v3_manifest_sha256))
        or type(min_accepted_epoch) is not int
        or not 1<=min_accepted_epoch<=10**12
        or not isinstance(exact_executables,Mapping)
        or set(exact_executables)!={"core","launcher","runner"}
    ):
        raise V10SignedOCILayoutDenied("host-pinned offline signing and original source inputs required")
    if not hmac.compare_digest(
        independent_trusted_key_sha256,
        hashlib.sha256(independent_trusted_public_key).hexdigest(),
    ):
        raise V10SignedOCILayoutDenied("untrusted host release signer")
    signed=_json_canonical(signed_attestation,max_bytes=8192)
    if set(signed)!=_EXPECTED_KEYS or any(
        type(signed[key]) is not str or not _sha(signed[key])
        for key in ("image_manifest_sha256","core_sha256",
                    "launcher_sha256","runner_sha256","ci_evidence_sha256")
    ):
        raise V10SignedOCILayoutDenied("unapproved signed release schema or hashes")
    if (
        type(signed["format_version"]) is not int
        or signed["format_version"]!=1
        or signed["artifact_kind"]!=_KIND
        or type(signed["source_commit"]) is not str
        or _COMMIT.fullmatch(signed["source_commit"]) is None
        or type(signed["epoch"]) is not int
        or signed["epoch"]<min_accepted_epoch
        or signed["synthetic_only"] is not True
        or signed["production_approved"] is not False
        or signed["live_cutover_authorized"] is not False
        or signed["original_backup_sha256"]!=original_v3_manifest_sha256
        or signed["rollback_source_sha256"]!=original_v3_manifest_sha256
        or not hmac.compare_digest(
            signed["source_commit"],independent_original_source_commit,
        )
        or not hmac.compare_digest(
            signed["image_manifest_sha256"],independent_oci_manifest_sha256,
        )
    ):
        raise V10SignedOCILayoutDenied("signed OCI provenance contradicts independent release pins")
    try:
        Ed25519PublicKey.from_public_bytes(
            independent_trusted_public_key
        ).verify(ed25519_signature,_DOMAIN+signed_attestation)
    except (InvalidSignature,ValueError,TypeError) as exc:
        raise V10SignedOCILayoutDenied("Ed25519 release identity is not authentic") from exc
    for name in ("core","launcher","runner"):
        observed=_safe_file(exact_executables[name],_MAX_EXE_BYTES,executable=True)
        if not hmac.compare_digest(
            hashlib.sha256(observed).hexdigest(),
            signed[name+"_sha256"],
        ):
            raise V10SignedOCILayoutDenied("pinned original runtime executable changed")
    try:
        if layout.resolve(strict=True)!=layout or layout.is_symlink():
            raise V10SignedOCILayoutDenied("linked OCI layout root denied")
        st=layout.stat()
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid!=os.geteuid()
            or st.st_mode & 0o022
        ):
            raise V10SignedOCILayoutDenied("untrusted OCI layout root owner/mode")
    except (OSError,ValueError) as exc:
        raise V10SignedOCILayoutDenied("offline OCI root missing") from exc
    header=_json_canonical(
        _safe_file(layout/"oci-layout",1024),max_bytes=1024
    )
    if header!={"imageLayoutVersion":"1.0.0"}:
        raise V10SignedOCILayoutDenied("unsupported OCI layout header")
    index=_json_canonical(
        _safe_file(layout/"index.json",_MAX_INDEX),max_bytes=_MAX_INDEX
    )
    if (
        set(index)!={"schemaVersion","manifests"}
        or type(index["schemaVersion"]) is not int
        or index["schemaVersion"]!=2
        or type(index["manifests"]) is not list
        or len(index["manifests"])!=1
    ):
        raise V10SignedOCILayoutDenied("unexpected OCI image index")
    head=index["manifests"][0]
    if (
        type(head) is not dict
        or set(head)!={"mediaType","digest","size","annotations"}
        or head.get("annotations")!={
            "org.opencontainers.image.ref.name":"v10-synthetic-no-deploy"
        }
    ):
        raise V10SignedOCILayoutDenied("OCI image tag/descriptor not pinned")
    image_sha,image_size=_descriptor(
        {k:head[k] for k in ("mediaType","digest","size")},
        _MANIFEST_MEDIA,_MAX_MANIFEST,
    )
    if image_sha!=independent_oci_manifest_sha256:
        raise V10SignedOCILayoutDenied("OCI index did not reference signed digest")
    image=_json_canonical(
        _blob(layout,image_sha,image_size,_MAX_MANIFEST),
        max_bytes=_MAX_MANIFEST,
    )
    if (
        set(image)!={"schemaVersion","mediaType","config","layers"}
        or type(image["schemaVersion"]) is not int or image["schemaVersion"]!=2
        or image["mediaType"]!=_MANIFEST_MEDIA
        or type(image["layers"]) is not list or len(image["layers"])!=1
    ):
        raise V10SignedOCILayoutDenied("OCI dev-only image schema not complete")
    config_sha,config_size=_descriptor(image["config"],_CONFIG_MEDIA,_MAX_CONFIG)
    layer_sha,layer_size=_descriptor(image["layers"][0],_LAYER_MEDIA,_MAX_LAYER)
    config=_json_canonical(
        _blob(layout,config_sha,config_size,_MAX_CONFIG),
        max_bytes=_MAX_CONFIG,
    )
    if (
        set(config)!={"architecture","os","config","rootfs"}
        or config["architecture"]!="amd64"
        or config["os"]!="linux"
        or config["config"]!={{
            "User":"10001:10001",
            "WorkingDir":"/opt/postmaster-v10-candidate",
            "Entrypoint":_TEST_ENTRYPOINT,
            "Env":["PYTHONDONTWRITEBYTECODE=1","PYTHONUNBUFFERED=1"],
            "Labels": {
                "org.opencontainers.image.source":_CODE_SOURCE,
                "postmaster.v10.synthetic_only":"true",
                "postmaster.v10.live_cutover_authorized":"false",
            },
        }}
        or config["rootfs"]!={{
            "type":"layers","diff_ids":["sha256:"+layer_sha]
        }}
    ):
        raise V10SignedOCILayoutDenied(
            "OCI executable/user/env/config must be inert nonroot and secret-free"
        )
    count=_check_fixture_layer(
        _blob(layout,layer_sha,layer_size,_MAX_LAYER)
    )
    return VerifiedV10DevOCILayout(
        oci_manifest_sha256=image_sha,
        original_source_commit=signed["source_commit"],
        signer_public_key_sha256=independent_trusted_key_sha256,
        epoch=signed["epoch"],
        signed_core_executable_sha256=signed["core_sha256"],
        signed_launcher_executable_sha256=signed["launcher_sha256"],
        signed_runner_executable_sha256=signed["runner_sha256"],
        signed_legacy_backup_identity_verified=original_v3_manifest_sha256 is not None,
        original_fixture_file_count=count,
    )


__all__=[
    "V10SignedOCILayoutDenied","VerifiedV10DevOCILayout",
    "audit_signed_v10_dev_oci_layout",
]
