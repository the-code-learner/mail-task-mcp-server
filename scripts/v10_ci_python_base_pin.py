#!/usr/bin/env python3
"""Offline verification of the independently copied OCI Python base manifest.

Developer-only. A digest makes source bytes immutable but does NOT certify
the upstream registry's publisher, vulnerability status, provenance or that
the v10 service is release-ready. Never resolves mutable tags at build time.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

_IMAGE=re.compile(r"docker\.io/library/python@sha256:([a-f0-9]{64})\Z")
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_SOURCE=re.compile(r"[a-f0-9]{40}\Z")


class V10RuntimeBaseDenied(RuntimeError):
    """No production trust may be inferred from this preproduction OCI pin."""


def _pairs_without_duplicates(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise V10RuntimeBaseDenied("duplicate OCI base pin JSON property")
        result[key]=value
    return result


def audit_original_python_base_pin(pin_bytes:bytes,*,explicit_development_opt_in:bool=False):
    if explicit_development_opt_in is not True or type(pin_bytes) is not bytes:
        raise V10RuntimeBaseDenied("explicit standalone development only")
    if len(pin_bytes)>4096 or not pin_bytes.endswith(b"\n"):
        raise V10RuntimeBaseDenied("noncanonical or oversized reviewed base pin")
    try:
        doc=json.loads(pin_bytes.decode("utf-8"),
                       object_pairs_hook=_pairs_without_duplicates)
    except (UnicodeError,TypeError,ValueError) as exc:
        raise V10RuntimeBaseDenied("unreadable original runtime base pin") from exc
    if type(doc) is not dict:
        raise V10RuntimeBaseDenied("original OCI base pin must be a JSON object")
    required={
        "kind","registry","name","origin","pinned_image",
        "image_manifest_sha256","upstream_multiarch_index_sha256",
        "platform","python_version","distribution","codename",
        "docker_library_source_revision",
        "upstream_debian_base_digest_annotation","source",
        "base_image_digest_pinned","upstream_signing_and_slsa_verified",
        "runtime_dependencies_fully_verified","production_ready",
        "live_cutover_authorized",
    }
    if set(doc)!=required:
        raise V10RuntimeBaseDenied("unreviewed or missing base image provenance metadata")
    selected=doc["pinned_image"]
    match=_IMAGE.fullmatch(selected) if type(selected) is str else None
    if not match or doc["image_manifest_sha256"]!=match.group(1):
        raise V10RuntimeBaseDenied("Docker FROM must use exact immutable linux/amd64 image SHA")
    for sha in ("image_manifest_sha256","upstream_multiarch_index_sha256",
                "upstream_debian_base_digest_annotation"):
        if type(doc[sha]) is not str or not _SHA.fullmatch(doc[sha]):
            raise V10RuntimeBaseDenied("missing pinned original OCI SHA256")
    if type(doc["docker_library_source_revision"]) is not str or not _SOURCE.fullmatch(doc["docker_library_source_revision"]):
        raise V10RuntimeBaseDenied("unreviewed original Docker Library source revision")
    if (
        doc["kind"]!="postmaster.v10.preproduction.python-base-linux-amd64.v1"
        or doc["registry"]!="docker.io" or doc["name"]!="library/python"
        or doc["origin"]!="docker.io/library/python:3.12-slim-trixie"
        or doc["platform"]!="linux/amd64"
        or doc["python_version"]!="3.12.16"
        or doc["distribution"]!="debian" or doc["codename"]!="trixie"
        or type(doc["source"]) is not str or not doc["source"].startswith("GitHub Actions immutable registry inspection")
        or doc["base_image_digest_pinned"] is not True
    ):
        raise V10RuntimeBaseDenied("unexpected runtime image or Python/OS ABI selection")
    for flag in (
        "upstream_signing_and_slsa_verified","runtime_dependencies_fully_verified",
        "production_ready","live_cutover_authorized",
    ):
        if doc[flag] is not False:
            raise V10RuntimeBaseDenied("test-only OCI digest may not grant production capability")
    return {
        "original_python_base_image":selected,
        "image_manifest_sha256":doc["image_manifest_sha256"],
        "reviewed_pin_file_sha256":hashlib.sha256(pin_bytes).hexdigest(),
        "original_platform":"linux/amd64",
        "base_digest_pinned":True,
        "upstream_source_authenticity_verified":False,
        "live_cutover_authorized":False,
        "production_ready":False,
    }


__all__=["audit_original_python_base_pin","V10RuntimeBaseDenied"]
