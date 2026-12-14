"""Verify OCI index/list from REAL registry before selecting runnable linux/amd64.

A remotely served OCI index MAY contain a single executable image and a
non-runnable in-toto attestation. The index SHA, runnable child SHA, config
SHA and original Docker-save primary OCI leaf are NOT interchangeable.

All byte fetchers are host-owned, constrained to localhost Registry v2 and
must verify the full SHA-256 of their returned content. No Docker socket,
remote GHCR, plugin or origin-independent release authority is granted.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from typing import Callable

from v10_local_registry_exact_image_identity import (
    _obj,_deny,_SHA256,_MAX_MANIFEST,_MAX_CONFIG,
)

_INDEX=frozenset((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
))
_LEAF=frozenset((
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
_MAX_ATTESTATION=2*1024*1024
_INDEX_PHASE="not-entered"


@dataclass(frozen=True)
class OriginalRemoteRunnableSelection:
    root_digest:str
    runnable_digest:str
    runnable_manifest_bytes:bytes
    index_authenticated:bool
    original_in_toto_attestation_verified:bool


def _digest(raw:bytes,expected:str,limit:int)->None:
    if (
        type(raw) is not bytes or not 1<=len(raw)<=limit
        or type(expected) is not str
        or _SHA256.fullmatch(expected) is None
        or not hmac.compare_digest(
            "sha256:"+hashlib.sha256(raw).hexdigest(),expected,
        )
    ):
        _deny()


def select_original_v10_runnable_from_remote_index(
    *,root_bytes:bytes,root_digest:str,
    expected_original_docker_image_id:str,
    fetch_manifest:Callable[[str],bytes],
    fetch_blob:Callable[[str],bytes],
    allow_registry_config_reencoding:bool=False,
)->OriginalRemoteRunnableSelection:
    global _INDEX_PHASE
    _INDEX_PHASE="verify-top-digest-and-index-format"
    """Reject other-platform, duplicate runnable, foreign attestation.

    All index descendants are verified against their own full registry
    SHA256, attestation config/layer separately verified; at most two
    manifests. Returning one runnable byte-blob is NOT permission to run it.
    """
    _digest(root_bytes,root_digest,_MAX_MANIFEST)
    if (
        type(expected_original_docker_image_id) is not str
        or _SHA256.fullmatch(expected_original_docker_image_id) is None
        or not callable(fetch_manifest) or not callable(fetch_blob)
        or type(allow_registry_config_reencoding) is not bool
    ):
        _deny()
    root=_obj(root_bytes,_MAX_MANIFEST)
    _INDEX_PHASE="verify-root-direct-or-index-media-and-count"
    if root.get("mediaType") in _LEAF:
        conf=root.get("config")
        if (
            root.get("schemaVersion")!=2
            or type(conf) is not dict
            or (
                conf.get("digest")!=expected_original_docker_image_id
                and (
                    not allow_registry_config_reencoding
                    or type(conf.get("digest")) is not str
                    or _SHA256.fullmatch(conf["digest"]) is None
                )
            )
        ):
            _deny()
        return OriginalRemoteRunnableSelection(
            root_digest,root_digest,root_bytes,False,False,
        )
    if (
        root.get("mediaType") not in _INDEX
        or root.get("schemaVersion")!=2
        or set(root)-{"schemaVersion","mediaType","manifests","annotations"}
        or type(root.get("manifests")) is not list
        or not 1<=len(root["manifests"])<=2
        or (
            "annotations" in root
            and type(root["annotations"]) is not dict
        )
    ):
        _deny()
    _INDEX_PHASE="verify-index-descriptors"
    runnable=None
    references=[]
    seen=set()
    attestations=[]
    for desc in root["manifests"]:
        if (
            type(desc) is not dict
            or set(desc)-{"mediaType","digest","size","platform","annotations"}
            or desc.get("mediaType") not in _LEAF
            or type(desc.get("digest")) is not str
            or _SHA256.fullmatch(desc["digest"]) is None
            or desc["digest"] in seen
            or type(desc.get("size")) is not int
            or not 1<=desc["size"]<=_MAX_MANIFEST
            or type(desc.get("platform")) is not dict
            or (
                "annotations" in desc
                and type(desc["annotations"]) is not dict
            )
        ):
            _deny()
        seen.add(desc["digest"])
        platform=desc["platform"]
        if set(platform)!={"os","architecture"}:
            _deny()
        _INDEX_PHASE="get-verify-manifest-descriptor-child"
        child=fetch_manifest(desc["digest"])
        _digest(child,desc["digest"],_MAX_MANIFEST)
        if len(child)!=desc["size"]:
            _deny()
        cobj=_obj(child,_MAX_MANIFEST)
        if (
            cobj.get("schemaVersion")!=2
            or cobj.get("mediaType") not in _LEAF
            or cobj.get("mediaType")!=desc["mediaType"]
        ):
            _deny()
        _INDEX_PHASE="classify-original-index-child"
        if platform=={"os":"linux","architecture":"amd64"}:
            _INDEX_PHASE="verify-linux-amd64-config-and-layers"
            if runnable is not None:
                _INDEX_PHASE="reject-duplicate-runnable-platform"
                _deny()
            if type(cobj.get("config")) is not dict:
                _INDEX_PHASE="reject-missing-runnable-config-descriptor"
                _deny()
            if cobj["config"].get("digest")!=expected_original_docker_image_id:
                _INDEX_PHASE="reject-runnable-config-not-original-source-id"
                if (
                    not allow_registry_config_reencoding
                    or type(cobj["config"].get("digest")) is not str
                    or _SHA256.fullmatch(cobj["config"]["digest"]) is None
                ):
                    _deny()
                _INDEX_PHASE="require-independent-rootfs-and-runtime-contract-proof"
            if type(cobj.get("layers")) is not list or not cobj["layers"]:
                _INDEX_PHASE="reject-missing-runnable-rootfs-layers"
                _deny()
            runnable=(desc["digest"],child)
            _INDEX_PHASE="runnable-linux-amd64-child-selected"
        elif platform=={"os":"unknown","architecture":"unknown"}:
            _INDEX_PHASE="verify-attestation-descriptor-annotations"
            annotation=desc.get("annotations")
            if (
                type(annotation) is not dict
                or not {
                    "vnd.docker.reference.type",
                    "vnd.docker.reference.digest",
                }.issubset(annotation)
                or len(annotation)>12
                or any(
                    type(k) is not str or len(k)>128
                    or type(v) is not str or len(v)>512
                    for k,v in annotation.items()
                )
                or annotation.get("vnd.docker.reference.type")
                    !="attestation-manifest"
                or type(annotation.get("vnd.docker.reference.digest"))
                    is not str
                or _SHA256.fullmatch(
                    annotation["vnd.docker.reference.digest"]
                ) is None
                or attestations
            ):
                _deny()
            _INDEX_PHASE="validate-in-toto-attestation-shape"
            conf=cobj.get("config")
            layers=cobj.get("layers")
            if (
                type(conf) is not dict
                or conf.get("mediaType") not in (
                    "application/vnd.oci.empty.v1+json",
                    "application/vnd.oci.image.config.v1+json",
                )
                or type(conf.get("digest")) is not str
                or _SHA256.fullmatch(conf["digest"]) is None
                or type(conf.get("size")) is not int
                or not 1<=conf["size"]<=_MAX_CONFIG
                or type(layers) is not list
                or len(layers)!=1
                or type(layers[0]) is not dict
                or layers[0].get("mediaType")
                    !="application/vnd.in-toto+json"
                or type(layers[0].get("digest")) is not str
                or _SHA256.fullmatch(layers[0]["digest"]) is None
                or type(layers[0].get("size")) is not int
                or not 1<=layers[0]["size"]<=_MAX_ATTESTATION
            ):
                _deny()
            for item,limit in ((conf,_MAX_CONFIG),
                               (layers[0],_MAX_ATTESTATION)):
                _INDEX_PHASE="verify-in-toto-attestation-blob"
                blob=fetch_blob(item["digest"])
                _digest(blob,item["digest"],limit)
                if len(blob)!=item["size"]:
                    _deny()
            references.append(annotation["vnd.docker.reference.digest"])
            attestations.append(desc["digest"])
            _INDEX_PHASE="attestation-linked-to-runtime"
        else:
            _INDEX_PHASE="reject-other-platform-or-foreign-index-child"
            _deny()
    _INDEX_PHASE="verify-one-runnable-and-attestation-source-reference"
    if runnable is None or any(ref!=runnable[0] for ref in references):
        _deny()
    return OriginalRemoteRunnableSelection(
        root_digest,runnable[0],runnable[1],True,bool(attestations),
    )
