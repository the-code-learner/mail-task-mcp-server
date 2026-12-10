"""Verify an exported Docker-save v10 CI image BEFORE independent reload.

This audits a **non-deployable**, synthetic first-party image tar using only
stdlib, read-only. An independent SHA-256 anchor is supplied by the CI
process, never read from the archive itself. The rootfs and every byte in
each layer are covered by that whole-archive digest; Docker config, layer
membership, paths and entrypoint are separately parsed and checked.

The current sandbox has NO production image signing identity: a SHA
measured immediately before verification is an anti-corruption/portability
check, not proof of upstream publisher identity. This module never executes
docker, extracts an archive, makes a network connection or loads an image.
A live image publisher, independent signing policy, release feed and
production deployment have not yet been implemented.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
from typing import Any

_SHA256=re.compile(r"[0-9a-f]{64}\Z")
_SHA1=re.compile(r"[0-9a-f]{40}\Z")
_TAG="postmaster-v10-local-ci-only:smoke"
_ENTRY=["/opt/venv/bin/python","/opt/postmaster/ci/v10_container_boot_probe.py"]
_MAX_ARCHIVE_BYTES=10*1024**3
_MAX_MEMBER_COUNT=8192
_MAX_LAYERS=256
_MAX_CONFIG_BYTES=1*1024**2
_MAX_MANIFEST_BYTES=128*1024
_FORBIDDEN_ENV=frozenset({
    "MAIL_EMAIL","MAIL_PASSWORD","SMTP_HOST","IMAP_HOST",
    "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
    "POSTMASTER_V10_DEV_ONLY","DOCKER_HOST","AWS_SECRET_ACCESS_KEY",
    "DATABASE_URL","GH_TOKEN","GITHUB_TOKEN","OPENAI_API_KEY",
})


class V10OfflineImageArchiveDenied(RuntimeError):
    """Fixed no-private-data denial; never display config or image contents."""


def _deny()->None:
    raise V10OfflineImageArchiveDenied(
        "v10 offline image archive identity, isolation or portability denied"
    )


def _json_unique(raw:bytes)->Any:
    def pairs_unique(pairs:list[tuple[str,Any]])->dict:
        obj={}
        for key,value in pairs:
            if key in obj:
                _deny()
            obj[key]=value
        return obj
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=pairs_unique,
                          parse_constant=lambda _: _deny())
    except (UnicodeError,TypeError,ValueError,RecursionError):
        _deny()


def _file_sha256(path:Path)->str:
    h=hashlib.sha256()
    with path.open("rb") as stream:
        while part:=stream.read(8*1024*1024):
            h.update(part)
    return h.hexdigest()


def _member_name(name:str)->str:
    if (
        type(name) is not str or len(name)>240
        or not name or "\x00" in name or "\\" in name
        or name.startswith("/") or name.startswith("./")
        or "//" in name or "\n" in name or "\r" in name
    ):
        _deny()
    stem=name.rstrip("/")
    parts=PurePosixPath(stem).parts
    if not stem or any(p in (".","..") for p in parts):
        _deny()
    if PurePosixPath(stem).as_posix()!=stem:
        _deny()
    return stem


def audit_original_offline_image_archive(
    *, archive:Path,expected_archive_sha256:str,
    expected_source_sha:str,expected_tag:str=_TAG,
    explicit_development_opt_in:bool=False,
)->dict[str,Any]:
    if (
        explicit_development_opt_in is not True
        or not isinstance(archive,Path) or not archive.is_absolute()
        or type(expected_archive_sha256) is not str
        or _SHA256.fullmatch(expected_archive_sha256) is None
        or type(expected_source_sha) is not str
        or _SHA1.fullmatch(expected_source_sha) is None
        or type(expected_tag) is not str or expected_tag!=_TAG
        or archive.is_symlink() or not archive.is_file()
        or os.name!="posix"
    ):
        _deny()
    info=archive.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid!=os.geteuid()
        or not 1<=info.st_size<=_MAX_ARCHIVE_BYTES
        or stat.S_IMODE(info.st_mode)&0o022
    ):
        _deny()
    if _file_sha256(archive)!=expected_archive_sha256:
        _deny()
    try:
        with tarfile.open(archive,mode="r:") as tar:
            metadata={}
            names=set()
            total_members=0
            for member in tar:
                total_members+=1
                if total_members>_MAX_MEMBER_COUNT:
                    _deny()
                name=_member_name(member.name)
                if name in names:
                    _deny()
                names.add(name)
                if not (member.isfile() or member.isdir()):
                    # No symlink, hard link, device, FIFO or PAX metadata
                    # masquerading as a package manifest.
                    _deny()
                if member.uid<0 or member.gid<0:
                    _deny()
                if not member.isfile():
                    continue
                if member.size<0 or member.size>_MAX_ARCHIVE_BYTES:
                    _deny()
                if name=="manifest.json":
                    if not 1<=member.size<=_MAX_MANIFEST_BYTES:
                        _deny()
                    f=tar.extractfile(member)
                    if f is None:
                        _deny()
                    metadata["manifest"]=_json_unique(f.read(_MAX_MANIFEST_BYTES+1))
                elif name.endswith(".json") and "/" not in name:
                    if not 1<=member.size<=_MAX_CONFIG_BYTES:
                        _deny()
                    f=tar.extractfile(member)
                    if f is None:
                        _deny()
                    metadata[name]=_json_unique(f.read(_MAX_CONFIG_BYTES+1))
            manifest=metadata.get("manifest")
            if type(manifest) is not list or len(manifest)!=1:
                _deny()
            item=manifest[0]
            if (
                type(item) is not dict
                or set(item) - {"Config","RepoTags","Layers","Parent"}
                or type(item.get("Config")) is not str
                or not re.fullmatch(r"[a-f0-9]{64}\.json",item["Config"])
                or item.get("RepoTags")!=[expected_tag]
                or type(item.get("Layers")) is not list
                or not 1<=len(item["Layers"])<=_MAX_LAYERS
                or len(set(item["Layers"]))!=len(item["Layers"])
                or item["Config"] not in names
                or "repositories" not in names
            ):
                _deny()
            layers=item["Layers"]
            for layer in layers:
                if (
                    type(layer) is not str
                    or not layer.endswith("/layer.tar")
                    or layer.count("/")!=1
                    or layer not in names
                ):
                    _deny()
            config=metadata.get(item["Config"])
            if type(config) is not dict:
                _deny()
            runtime=config.get("config")
            rootfs=config.get("rootfs")
            if (
                type(runtime) is not dict
                or config.get("os")!="linux"
                or config.get("architecture")!="amd64"
                or runtime.get("User")!="65532:65532"
                or runtime.get("Entrypoint")!=_ENTRY
                or runtime.get("WorkingDir")!="/opt/postmaster"
                or runtime.get("Cmd") not in (None,["python3"])
                or runtime.get("ExposedPorts") not in (None,{})
                or runtime.get("Volumes") not in (None,{})
                or runtime.get("OnBuild") not in (None,[])
                or type(rootfs) is not dict
                or rootfs.get("type")!="layers"
                or type(rootfs.get("diff_ids")) is not list
                or len(rootfs["diff_ids"])!=len(layers)
                or any(
                    type(v) is not str
                    or re.fullmatch(r"sha256:[a-f0-9]{64}",v) is None
                    for v in rootfs["diff_ids"]
                )
            ):
                _deny()
            labels=runtime.get("Labels")
            if (
                type(labels) is not dict
                or labels.get("com.postmaster.runtime.status")!="PREPRODUCTION-NOT-DEPLOYABLE"
                or labels.get("com.postmaster.runtime.cutover")!="DENIED"
                or labels.get("com.postmaster.runtime.network")!="DISABLED-IN-CI"
                or labels.get("com.postmaster.runtime.migration")!="NOT-PERFORMED"
                or labels.get("com.postmaster.runtime.distribution")!="NO-AUTO-UPDATE"
                or labels.get("org.opencontainers.image.revision")!=expected_source_sha
            ):
                _deny()
            env=runtime.get("Env")
            if (
                type(env) is not list or len(env)>100
                or any(
                    type(value) is not str or "=" not in value
                    or value.partition("=")[0] in _FORBIDDEN_ENV
                    or len(value)>8192
                    for value in env
                )
            ):
                _deny()
            if "POSTMASTER_V10_RUNNER_BIN=/opt/postmaster/bin/postmaster-plugin-runner" not in env:
                _deny()
    except (OSError,ValueError,tarfile.TarError,OverflowError):
        _deny()
    return {
        "kind":"postmaster.v10.preproduction.ci-only-offline-image-portability.v1",
        "original_git_commit_sha":expected_source_sha,
        "archive_sha256_verified":True,
        "archived_original_image_tag":expected_tag,
        "docker_save_single_image_verified":True,
        "docker_layer_count":len(layers),
        "nonroot_entrypoint_verified":True,
        "no_exposed_ports_or_volumes":True,
        "no_smtp_cloud_deployment_secrets":True,
        "release_feed_isolated_from_v9":False,
        "upstream_publisher_signature_verified":False,
        "image_reimport_and_boot_tested":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def main()->int:
    parser=argparse.ArgumentParser(
        description="Read-only nondeployable v10 original CI Docker-save archive gate"
    )
    parser.add_argument("--archive",required=True,type=Path)
    parser.add_argument("--expected-archive-sha256",required=True)
    parser.add_argument("--expected-source-sha",required=True)
    parser.add_argument("--explicit-ci-only",action="store_true")
    args=parser.parse_args()
    try:
        result=audit_original_offline_image_archive(
            archive=args.archive,
            expected_archive_sha256=args.expected_archive_sha256,
            expected_source_sha=args.expected_source_sha,
            explicit_development_opt_in=args.explicit_ci_only,
        )
    except V10OfflineImageArchiveDenied:
        print("v10 offline archive denied; not deployable",file=sys.stderr)
        return 71
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0


if __name__=="__main__":
    sys.exit(main())
