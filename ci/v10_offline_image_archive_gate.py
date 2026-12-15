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
_ENTRY=["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"]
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
    # CI-only source-line diagnostic; NEVER print archive JSON, env, layers,
    # credentials or text. Disabled during ordinary validation.
    if os.getenv("POSTMASTER_V10_IMAGE_CI_LINE_DIAGNOSTIC")=="1":
        import inspect
        caller=inspect.currentframe().f_back
        print("offline archive deny at reviewed source line",
              caller.f_lineno if caller is not None else -1,
              file=sys.stderr)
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
    expected_candidate_version:str|None=None,
)->dict[str,Any]:
    if (
        explicit_development_opt_in is not True
        or not isinstance(archive,Path) or not archive.is_absolute()
        or type(expected_archive_sha256) is not str
        or _SHA256.fullmatch(expected_archive_sha256) is None
        or type(expected_source_sha) is not str
        or _SHA1.fullmatch(expected_source_sha) is None
        or (expected_candidate_version is not None and (
            type(expected_candidate_version) is not str or re.fullmatch(
                r"10\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)-beta\.[1-9][0-9]*",
                expected_candidate_version) is None))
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
            # Ubuntu GitHub Docker now exports OCI-layout Docker-save
            # blobs/sha256/<digest> plus oci-layout/index.json; older
            # classic Docker save exports <sha>.json + <id>/layer.tar
            # and repositories. Audit BOTH explicit formats, never guess.
            names=set()
            members={}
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
                    # No symlink, hard link, device, FIFO or ambiguous path.
                    _deny()
                if member.uid<0 or member.gid<0:
                    _deny()
                if member.isfile():
                    if member.size<0 or member.size>_MAX_ARCHIVE_BYTES:
                        _deny()
                    members[name]=member

            def _load_bounded(name:str,limit:int)->Any:
                if (
                    type(name) is not str
                    or name not in members
                    or not 1<=members[name].size<=limit
                ):
                    _deny()
                stream=tar.extractfile(members[name])
                if stream is None:
                    _deny()
                return _json_unique(stream.read(limit+1))

            manifest=_load_bounded("manifest.json",_MAX_MANIFEST_BYTES)
            if type(manifest) is not list or len(manifest)!=1:
                _deny()
            item=manifest[0]
            if (
                type(item) is not dict
                or set(item) - {"Config","RepoTags","Layers","Parent"}
                or type(item.get("Config")) is not str
                or item.get("RepoTags")!=[expected_tag]
                or type(item.get("Layers")) is not list
                or not 1<=len(item["Layers"])<=_MAX_LAYERS
                or len(set(item["Layers"]))!=len(item["Layers"])
                or item["Config"] not in members
            ):
                _deny()
            layers=item["Layers"]
            is_modern=(
                "oci-layout" in members and "index.json" in members
                and "repositories" not in names
                and re.fullmatch(r"blobs/sha256/[a-f0-9]{64}",item["Config"]) is not None
            )
            is_classic=(
                "repositories" in members
                and "oci-layout" not in names and "index.json" not in names
                and re.fullmatch(r"[a-f0-9]{64}\.json",item["Config"]) is not None
            )
            if is_modern == is_classic:
                _deny()
            for layer in layers:
                if (
                    type(layer) is not str
                    or layer not in members
                    or not (
                        re.fullmatch(r"blobs/sha256/[a-f0-9]{64}",layer)
                        if is_modern else
                        re.fullmatch(r"[a-f0-9]{64}/layer\.tar",layer)
                    )
                ):
                    _deny()

            config=_load_bounded(item["Config"],_MAX_CONFIG_BYTES)
            if type(config) is not dict:
                _deny()
            if is_modern:
                layout=_load_bounded("oci-layout",1024)
                index=_load_bounded("index.json",_MAX_MANIFEST_BYTES)
                if (
                    type(layout) is not dict
                    or layout!={"imageLayoutVersion":"1.0.0"}
                    or type(index) is not dict
                    or index.get("schemaVersion")!=2
                    or type(index.get("manifests")) is not list
                    or len(index["manifests"])!=1
                ):
                    _deny()

                visited=set()
                located=[]
                verified_attestation_refs=[]

                def _verify_oci_blob(path:str)->None:
                    if (
                        type(path) is not str
                        or re.fullmatch(r"blobs/sha256/[a-f0-9]{64}",path)
                           is None
                        or path not in members
                    ):
                        _deny()
                    blob=tar.extractfile(members[path])
                    if blob is None:
                        _deny()
                    sha=hashlib.sha256()
                    while block:=blob.read(8*1024*1024):
                        sha.update(block)
                    if sha.hexdigest()!=path.rsplit("/",1)[1]:
                        _deny()

                def _walk_image_descriptor(desc:Any,depth:int)->None:
                    """OCI-layout can reference index -> index -> image manifest.

                    GitHub Docker Engine/containerd exports a wrapper OCI
                    image-index even for a SINGLE local image tag. Follow
                    only a bounded authenticated digest graph, exactly one
                    reachable target image manifest. Never infer trust from
                    an unvalidated JSON reference, tag or attached URL.
                    """
                    if (
                        depth>3 or type(desc) is not dict
                        or type(desc.get("digest")) is not str
                        or re.fullmatch(
                            r"sha256:[a-f0-9]{64}",desc["digest"]
                        ) is None
                    ):
                        _deny()
                    path="blobs/sha256/"+desc["digest"].removeprefix("sha256:")
                    if path in visited:
                        _deny()
                    visited.add(path)
                    if (
                        path not in members
                        or (desc.get("size") is not None
                            and (type(desc["size"]) is not int
                                 or desc["size"]!=members[path].size))
                    ):
                        _deny()
                    _verify_oci_blob(path)
                    linked=_load_bounded(path,_MAX_MANIFEST_BYTES)
                    if type(linked) is not dict or linked.get("schemaVersion")!=2:
                        _deny()
                    descendants=linked.get("manifests")
                    if descendants is not None:
                        if (
                            type(descendants) is not list
                            or not 1<=len(descendants)<=4
                            or "config" in linked or "layers" in linked
                        ):
                            _deny()
                        for child in descendants:
                            _walk_image_descriptor(child,depth+1)
                        return
                    content_layers=linked.get("layers")
                    if os.getenv("POSTMASTER_V10_IMAGE_CI_LINE_DIAGNOSTIC")=="1":
                        print("offline OCI terminal image relationship:",
                              json.dumps({
                                  "config_object":type(linked.get("config")) is dict,
                                  "layers_list":type(content_layers) is list,
                                  "layer_count":len(content_layers) if type(content_layers) is list else -1,
                                  "config_digest_exact":type(linked.get("config")) is dict and linked["config"].get("digest")=="sha256:"+item["Config"].rsplit("/",1)[1],
                                  "layer_digests_exact":type(content_layers) is list and [
                                      x.get("digest") if type(x) is dict else None
                                      for x in content_layers
                                  ]==["sha256:"+x.rsplit("/",1)[1] for x in layers],
                                  "layer_count_matches":type(content_layers) is list and len(content_layers)==len(layers),
                              },sort_keys=True),file=sys.stderr)
                    if (
                        type(desc.get("platform")) is dict
                        and desc["platform"].get("os")=="unknown"
                        and desc["platform"].get("architecture")=="unknown"
                        and type(desc.get("annotations")) is dict
                        and desc["annotations"].get("vnd.docker.reference.type")
                            =="attestation-manifest"
                    ):
                        # Modern Docker BuildKit exports a SECOND OCI leaf:
                        # a known nonrunnable in-toto attestation manifest
                        # referring to the primary image. This is NOT a
                        # second image to load. Independently validate the
                        # attestation's index, config and one layer SHA.
                        reference=desc["annotations"].get(
                            "vnd.docker.reference.digest"
                        )
                        conf=linked.get("config")
                        if os.getenv("POSTMASTER_V10_IMAGE_CI_LINE_DIAGNOSTIC")=="1":
                            print("offline OCI nonrunnable attestation markers:",json.dumps({
                                "reference_digest_valid":type(reference) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",reference) is not None,
                                "config_type_empty":type(conf) is dict and conf.get("mediaType")=="application/vnd.oci.empty.v1+json",
                                "config_type_oci_image":type(conf) is dict and conf.get("mediaType")=="application/vnd.oci.image.config.v1+json",
                                "layer_count_one":type(content_layers) is list and len(content_layers)==1,
                                "layer_media_in_toto":type(content_layers) is list and len(content_layers)==1 and type(content_layers[0]) is dict and content_layers[0].get("mediaType")=="application/vnd.in-toto+json",
                                "duplicate_attestation":bool(verified_attestation_refs),
                            },sort_keys=True),file=sys.stderr)
                        if (
                            len(verified_attestation_refs)>=1
                            or type(reference) is not str
                            or re.fullmatch(r"sha256:[a-f0-9]{64}",reference)
                                is None
                            or type(conf) is not dict
                            or conf.get("mediaType") not in (
                                "application/vnd.oci.empty.v1+json",
                                "application/vnd.oci.image.config.v1+json",
                            )
                            or type(content_layers) is not list
                            or len(content_layers)!=1
                            or type(content_layers[0]) is not dict
                            or content_layers[0].get("mediaType")
                                !="application/vnd.in-toto+json"
                        ):
                            _deny()
                        for entry in [conf,*content_layers]:
                            digest=entry.get("digest")
                            if (
                                type(digest) is not str
                                or re.fullmatch(
                                    r"sha256:[a-f0-9]{64}",digest
                                ) is None
                            ):
                                _deny()
                            evidence_path="blobs/sha256/"+digest.split(":",1)[1]
                            if (
                                evidence_path not in members
                                or (entry.get("size") is not None
                                    and (type(entry["size"]) is not int
                                        or entry["size"]!=members[evidence_path].size))
                            ):
                                _deny()
                            _verify_oci_blob(evidence_path)
                        verified_attestation_refs.append(reference)
                        return
                    if (
                        type(linked.get("config")) is not dict
                        or type(content_layers) is not list
                        or len(content_layers)!=len(layers)
                        or linked["config"].get("digest")
                           !="sha256:"+item["Config"].rsplit("/",1)[1]
                        or [
                            x.get("digest") if type(x) is dict else None
                            for x in content_layers
                        ]!=["sha256:"+x.rsplit("/",1)[1] for x in layers]
                    ):
                        _deny()
                    located.append(path)

                _walk_image_descriptor(index["manifests"][0],0)
                if (
                    len(located)!=1 or len(visited)>4
                    or any(
                        reference!="sha256:"+located[0].rsplit("/",1)[1]
                        for reference in verified_attestation_refs
                    )
                ):
                    _deny()
                # Entire TAR digest plus actual SHA-addressed config/rootfs
                # bytes are independently checked before any Docker load.
                for path in [item["Config"],*layers]:
                    _verify_oci_blob(path)
            else:
                # The older Docker-save config name must be its actual
                # SHA-256, not an arbitrary claimed image identifier.
                if hashlib.sha256(
                    tar.extractfile(members[item["Config"]]).read()
                ).hexdigest()!=item["Config"][:-5]:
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
                or runtime.get("Cmd") not in (None,[],["python3"])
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
                or (expected_candidate_version is not None and
                    labels.get("org.opencontainers.image.version")!=expected_candidate_version)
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
        **({"source_candidate_version":expected_candidate_version,
            "candidate_version_config_label_verified":True}
           if expected_candidate_version is not None else {}),
        "archive_sha256_verified":True,
        "archived_original_image_tag":expected_tag,
        "docker_save_single_image_verified":True,
        "modern_oci_layout_digests_verified":is_modern,
        "actual_oci_image_manifest_sha256":(
            located[0].rsplit("/",1)[1] if is_modern else None
        ),
        "docker_layer_count":len(layers),
        "modern_oci_manifest_index_depth_verified":is_modern,
        "modern_oci_optional_in_toto_attestation_verified":is_modern and bool(verified_attestation_refs),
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
    parser.add_argument("--expected-candidate-version")
    parser.add_argument("--explicit-ci-only",action="store_true")
    args=parser.parse_args()
    try:
        result=audit_original_offline_image_archive(
            archive=args.archive,
            expected_archive_sha256=args.expected_archive_sha256,
            expected_source_sha=args.expected_source_sha,
            expected_candidate_version=args.expected_candidate_version,
            explicit_development_opt_in=args.explicit_ci_only,
        )
    except V10OfflineImageArchiveDenied:
        print("v10 offline archive denied; not deployable",file=sys.stderr)
        return 71
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0


if __name__=="__main__":
    sys.exit(main())
