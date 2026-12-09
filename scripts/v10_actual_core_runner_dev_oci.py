#!/usr/bin/env python3
"""Actual first-party Python Core + compiled Rust Runner OCI CONTENT staging.

This is NOT a runnable/production image builder. Uses *actual committed* v10
Python source and the *actual* compiled external Rust Wasmtime Runner plus the
actual compiled native seccomp/Landlock launcher; creates a deterministic
OCI v1 scratch layout with an intentionally impossible entrypoint and records
a strictly bounded first-party SPDX 2.3 file-inventory. Never fetches remote
images, uses Docker, reads /data or copies host secrets. No SMTP or plugins run.

The optional developer verifier checks exact OCI tar bytes against the
independently selected Git commit and actual binaries and separately pinned
Ed25519 host signature. Original real Cargo.lock (128 crates) and the
Python cp312/linux x86_64 SHA256 lock (66 wheels) are now included and
source-semantically audited. Their THIRD-PARTY PACKAGED WHEELS, immutable
base image, verified compiler toolchain and production container runtime
are deliberately absent, so full image reproducibility and production
readiness MUST remain false. No production trust decision may consume this
test-only bundle without a new full-image review.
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
import subprocess
import tarfile
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from v10_frozen_rust_dependency_preflight import (
    V10FrozenCargoDenied,audit_rust_runner_lock_contents,
)
from v10_python_wheel_lock_preflight import (
    V10PythonWheelDenied,audit_python_lock_contents,
)

_SHA=re.compile(r"[0-9a-f]{64}\Z")
_COMMIT=re.compile(r"[0-9a-f]{40}\Z")
_BINARY_LIMIT=128*1024*1024
_LAYER_LIMIT=160*1024*1024
_MAX_PY=900
_MAX_FILE=1024*1024
_MAX_MANIFEST=1024*1024
_MAX_SBOM=256*1024
_PREFIX="opt/postmaster-v10-candidate/"
_RUNNER_NAME=_PREFIX+"bin/postmaster-plugin-runner"
_LAUNCHER_NAME=_PREFIX+"bin/postmaster-v10-linux-fence"
_CORE_PREFIX=_PREFIX+"src/postmaster/"
_CARGO_NAME=_PREFIX+"build/Cargo.toml"
_CARGO_LOCK_NAME=_PREFIX+"build/Cargo.lock"
_PYTHON_REQ_NAME=_PREFIX+"build/requirements.txt"
_PYTHON_LOCK_NAME=_PREFIX+"build/v10-python-linux-cp312.lock"
_NATIVE_NAME=_PREFIX+"build/v10-core-no-network-launcher.c"
_INVENTORY_NAME=_PREFIX+"SOURCE-INVENTORY.json"
_SBOM_NAME=_PREFIX+"FIRST-PARTY-SPDX.json"
_OCI_MANIFEST_MEDIA="application/vnd.oci.image.manifest.v1+json"
_OCI_CONFIG_MEDIA="application/vnd.oci.image.config.v1+json"
_OCI_LAYER_MEDIA="application/vnd.oci.image.layer.v1.tar"
_ATTEST_DOMAIN=b"postmaster.v10.dev.actual-core-runner.oci-src.v1\x00"
_KIND="postmaster.v10.preproduction.actual-first-party-sources.v1"
_TEST_ENTRYPOINT=["/nonexistent/POSTMASTER-V10-PREPRODUCTION-DO-NOT-RUN"]
_SOURCE_PATHS={
    "plugin-runner/Cargo.toml":_CARGO_NAME,
    "plugin-runner/Cargo.lock":_CARGO_LOCK_NAME,
    "requirements.txt":_PYTHON_REQ_NAME,
    "ci/v10-python-linux-cp312.lock":_PYTHON_LOCK_NAME,
    "ci/v10-core-no-network-launcher.c":_NATIVE_NAME,
}
_MIN_CORE={
    "src/postmaster/__init__.py",
    "src/postmaster/core_v10_file_app_factory.py",
    "src/postmaster/core_v10_live_readiness.py",
}


class V10ActualOCIDenied(RuntimeError):
    """Authenticated dev OCI source/payload not proven; never echo secret paths."""


def _json(obj:object)->bytes:
    return json.dumps(obj,sort_keys=True,ensure_ascii=False,
                      separators=(",",":"),allow_nan=False).encode("utf-8")


def _decode(raw:bytes)->dict:
    if type(raw) is not bytes or len(raw)>_MAX_MANIFEST:
        raise V10ActualOCIDenied("invalid bounded OCI JSON bytes")
    try:
        def unique(pairs):
            obj={}
            for key,val in pairs:
                if key in obj:
                    raise ValueError("duplicate key")
                obj[key]=val
            return obj
        doc=json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
        if type(doc) is not dict or _json(doc)!=raw:
            raise ValueError("noncanonical JSON")
        return doc
    except (ValueError,TypeError,UnicodeError,OverflowError) as exc:
        raise V10ActualOCIDenied("noncanonical first-party OCI metadata") from exc


def _git(repo:Path,*args:str)->bytes:
    try:
        p=subprocess.run(["git","-C",str(repo),*args],capture_output=True,
                         check=True,timeout=30)
        if len(p.stdout)>32*1024*1024:
            raise V10ActualOCIDenied("trusted Git source object too large")
        return p.stdout
    except (OSError,ValueError,subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as exc:
        raise V10ActualOCIDenied("independent original Git object unavailable") from exc


def _source(repo:Path,commit:str)->dict[str,bytes]:
    if not isinstance(repo,Path) or not repo.is_absolute() or (
        type(commit) is not str or not _COMMIT.fullmatch(commit)
    ):
        raise V10ActualOCIDenied("independent 40-character source SHA required")
    if _git(repo,"rev-parse","HEAD").decode("ascii").strip()!=commit:
        raise V10ActualOCIDenied("current repository HEAD contradicts pinned source")
    tree=_git(repo,"ls-tree","-r","-z",commit,"--",
              "src/postmaster","plugin-runner/Cargo.toml",
              "plugin-runner/Cargo.lock","requirements.txt",
              "ci/v10-python-linux-cp312.lock",
              "ci/v10-core-no-network-launcher.c")
    entries={}
    for item in tree.split(b"\x00"):
        if not item:
            continue
        try:
            head,raw_path=item.split(b"\t",1)
            mode,kind,blobid=head.decode("ascii").split(" ")
            path=raw_path.decode("utf-8")
        except (UnicodeError,ValueError) as exc:
            raise V10ActualOCIDenied("unrecognized historical Git file") from exc
        if (
            mode!="100644" and mode!="100755"
            or kind!="blob"
            or not _COMMIT.fullmatch(blobid)
            or path in entries
        ):
            raise V10ActualOCIDenied("unsafe original source link/mode/collision")
        if path.startswith("src/postmaster/"):
            rel=path[len("src/postmaster/"):]
            if not rel.endswith(".py"):
                continue
            if (
                len(rel)>160 or not rel
                or any(not re.fullmatch(r"[a-zA-Z0-9_.-]+",p)
                       or p.startswith(".")
                       for p in rel.split("/"))
            ):
                raise V10ActualOCIDenied("unsafe original source module name")
            image_name=_CORE_PREFIX+rel
        elif path in _SOURCE_PATHS:
            image_name=_SOURCE_PATHS[path]
        else:
            raise V10ActualOCIDenied("unreviewed original source file")
        data=_git(repo,"cat-file","blob",blobid)
        # Real Python packages legitimately contain empty __init__.py
        # files. Git already SHA-pins those zero-byte original objects;
        # only compiler input declarations require nonempty content.
        if len(data)>_MAX_FILE or (
            not data and path in _SOURCE_PATHS
        ):
            raise V10ActualOCIDenied("original source exceeds bound")
        entries[path]=(image_name,data)
    python_count=sum(name.startswith("src/postmaster/") for name in entries)
    if (
        not _MIN_CORE<=set(entries)
        or not set(_SOURCE_PATHS)<=set(entries)
        or not 3<=python_count<=_MAX_PY
    ):
        raise V10ActualOCIDenied("incomplete real v10 Core/Runner source tree")
    return entries


def _review_independent_dependency_lock_sources(
    originals: Mapping[str,tuple[str,bytes]],
) -> dict:
    """Enforce real original Git Rust+Python manifest/lock semantic closure.

    The genuine registry wheels have been checked in PR #325's separate
    CI. Here only the byte-identical Git source lock manifests enter OCI;
    we must NEVER claim an OCI containing dependency wheels or a fully
    auditable toolchain without an independent image-stage build.
    """
    required=(
        "plugin-runner/Cargo.toml","plugin-runner/Cargo.lock",
        "requirements.txt","ci/v10-python-linux-cp312.lock",
    )
    if any(key not in originals for key in required):
        raise V10ActualOCIDenied("original source dependency closure missing")
    try:
        rust=audit_rust_runner_lock_contents(
            cargo_manifest_bytes=originals["plugin-runner/Cargo.toml"][1],
            cargo_lock_bytes=originals["plugin-runner/Cargo.lock"][1],
        )
        python=audit_python_lock_contents(
            original_requirements_bytes=originals["requirements.txt"][1],
            lock_bytes=originals["ci/v10-python-linux-cp312.lock"][1],
        )
    except (V10PythonWheelDenied,V10FrozenCargoDenied) as exc:
        raise V10ActualOCIDenied(
            "original Python/Rust dependency source lock not reviewed"
        ) from exc
    if (
        rust["cargo_package_count"]<64
        or python["locked_count"]<17
        or python["direct_count"]!=17
    ):
        raise V10ActualOCIDenied("missing complete Python/Rust original lock")
    return {
        "original_rust_cargo_lock_sha256":rust["cargo_lock_sha256"],
        "original_python_wheel_lock_sha256":python["lock_sha256"],
        "original_rust_locked_package_count":rust["cargo_package_count"],
        "original_python_locked_wheel_count":python["locked_count"],
        "reviewed_rust_cargo_source_lock_in_oci":True,
        "reviewed_python_wheel_source_lock_in_oci":True,
        "registry_wheels_packaged_and_verified":False,
    }


def _binary(path:Path)->bytes:
    if not isinstance(path,Path) or not path.is_absolute():
        raise V10ActualOCIDenied("original independently built binary path required")
    try:
        if path.is_symlink() or path.resolve(strict=True)!=path:
            raise V10ActualOCIDenied("linked Runner or launcher path denied")
        st=path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink!=1
            or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
            or not st.st_mode & stat.S_IXUSR
            or not 100<=st.st_size<=_BINARY_LIMIT
        ):
            raise V10ActualOCIDenied("untrusted mutable/bogus native executable")
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW
                   |getattr(os,"O_CLOEXEC",0))
        with os.fdopen(fd,"rb") as stream:
            first=os.fstat(stream.fileno())
            data=stream.read(_BINARY_LIMIT+1)
            last=os.fstat(stream.fileno())
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")
        if (
            any(getattr(st,x)!=getattr(first,x)
                or getattr(st,x)!=getattr(last,x)
                for x in fields)
            or len(data)!=st.st_size
            or not data.startswith(b"\x7fELF")
        ):
            raise V10ActualOCIDenied("original ELF binary changed or unverified")
        return data
    except (OSError,ValueError) as exc:
        raise V10ActualOCIDenied("actual compiled executable not available") from exc


def _digest(data:bytes)->str:
    return hashlib.sha256(data).hexdigest()


def _sha(value:str)->bool:
    return type(value) is str and _SHA.fullmatch(value) is not None


def _meta(data:bytes)->dict:
    return {"size":len(data),"sha256":_digest(data)}


def _records(files:Mapping[str,bytes],*,commit:str)->dict:
    return {
        "format_version":1,
        "kind":_KIND,
        "git_source_commit":commit,
        "third_party_dependencies_locked":False,
        "container_base_image_verified":False,
        "production_ready":False,
        "live_cutover_authorized":False,
        "assets":[
            {"path":path,**_meta(files[path])}
            for path in sorted(files)
        ],
    }


def _sbom(assets:Mapping[str,bytes],source_commit:str)->bytes:
    # First-party file inventory ONLY. Do not invent resolved third-party
    # package versions: without Cargo.lock + pip hash locks they remain
    # explicitly unverified in separate signed policy metadata.
    files=[]
    for path,body in sorted(assets.items()):
        files.append({
            "SPDXID":"SPDXRef-File-"+_digest(path.encode())[:24],
            "fileName":"/"+path,
            "checksums":[{"algorithm":"SHA256","checksumValue":_digest(body)}],
            "licenseConcluded":"NOASSERTION",
            "copyrightText":"NOASSERTION",
        })
    return _json({
        "spdxVersion":"SPDX-2.3",
        "dataLicense":"CC0-1.0",
        "SPDXID":"SPDXRef-DOCUMENT",
        "name":"Postmaster v10 first-party development-only source and binaries",
        "documentNamespace":"https://postmaster.invalid/dev/source/"+source_commit,
        "creationInfo":{
            "created":"1970-01-01T00:00:00Z",
            "creators":["Tool: postmaster-v10-local-first-party-inventory"],
        },
        "files":files,
    })


def _tar(files:Mapping[str,bytes])->bytes:
    buffer=BytesIO()
    with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as out:
        for name,body in sorted(files.items()):
            if (
                type(name) is not str
                or not name.startswith(_PREFIX)
                or ".." in PurePosixPath(name).parts
                or any(c in name for c in ("\x00","\n","\r"))
                or type(body) is not bytes
            ):
                raise V10ActualOCIDenied("unsafe first-party OCI layer member")
            info=tarfile.TarInfo(name)
            info.size=len(body)
            info.mode=0o555 if "/bin/" in name else 0o444
            info.uid=10001
            info.gid=10001
            info.mtime=0
            info.uname=info.gname=""
            out.addfile(info,BytesIO(body))
    data=buffer.getvalue()
    if len(data)>_LAYER_LIMIT:
        raise V10ActualOCIDenied("actual native Core/Runner source layer exceeds budget")
    return data


def _write(path:Path,data:bytes)->None:
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    try:
        with path.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        path.chmod(0o600)
    except (OSError,ValueError) as exc:
        raise V10ActualOCIDenied("offline OCI output already exists or unavailable") from exc


def package_actual_core_runner_dev_oci(
    *,repo:Path,source_commit:str,runner_elf:Path,launcher_elf:Path,
    output:Path,explicit_development_opt_in:bool=False,
)->dict:
    """Pack exact committed first-party Core + ACTUAL compiled ELF bytes.

    Runs no images, code, mail or network. A scratch payload is NOT a
    production or even runnable service container; its OCI ENTRYPOINT
    is intentionally guaranteed to fail before any app startup.
    """
    if (
        explicit_development_opt_in is not True
        or not isinstance(output,Path) or not output.is_absolute()
        or output.exists()
        or output.resolve()!=output
    ):
        raise V10ActualOCIDenied("explicit isolated nonexistent development output required")
    originals=_source(repo,source_commit)
    reviewed_locks=_review_independent_dependency_lock_sources(originals)
    assets={
        dest:data for _,(dest,data) in originals.items()
    }
    assets[_RUNNER_NAME]=_binary(runner_elf)
    assets[_LAUNCHER_NAME]=_binary(launcher_elf)
    inventory=_json(_records(assets,commit=source_commit))
    sbom=_sbom(assets,source_commit)
    if len(sbom)>_MAX_SBOM:
        raise V10ActualOCIDenied("first-party SPDX inventory exceeds bounded metadata")
    assets[_INVENTORY_NAME]=inventory
    assets[_SBOM_NAME]=sbom
    layer=_tar(assets)
    image_config=_json({
        "architecture":"amd64","os":"linux",
        "config":{
            "User":"10001:10001",
            "WorkingDir":"/opt/postmaster-v10-candidate",
            "Entrypoint":_TEST_ENTRYPOINT,
            "Env":["POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY=1"],
            "Labels":{
                "postmaster.v10.synthetic_only":"true",
                "postmaster.v10.production_ready":"false",
                "postmaster.v10.live_cutover_authorized":"false",
                "org.opencontainers.image.revision":source_commit,
            },
        },
        "rootfs":{"type":"layers","diff_ids":["sha256:"+_digest(layer)]},
    })
    def desc(raw,media):
        return {"mediaType":media,"digest":"sha256:"+_digest(raw),"size":len(raw)}
    image_manifest=_json({
        "schemaVersion":2,
        "mediaType":_OCI_MANIFEST_MEDIA,
        "config":desc(image_config,_OCI_CONFIG_MEDIA),
        "layers":[desc(layer,_OCI_LAYER_MEDIA)],
    })
    index=_json({
        "schemaVersion":2,
        "manifests":[{
            **desc(image_manifest,_OCI_MANIFEST_MEDIA),
            "annotations":{"org.opencontainers.image.ref.name":
                           "v10-preproduction-content-do-not-deploy"},
        }],
    })
    try:
        output.mkdir(mode=0o700)
        if output.lstat().st_mode & 0o077:
            raise V10ActualOCIDenied("first-party output is not private")
        _write(output/"oci-layout",_json({"imageLayoutVersion":"1.0.0"}))
        _write(output/"index.json",index)
        for raw in (image_manifest,image_config,layer):
            _write(output/"blobs"/"sha256"/_digest(raw),raw)
        return {
            "oci_manifest_sha256":_digest(image_manifest),
            "oci_layer_sha256":_digest(layer),
            "source_commit":source_commit,
            "core_source_count":sum(p.startswith("src/postmaster/") for p in originals),
            "core_source_tree_sha256":_digest(
                _json([{"path":p,**_meta(data)}
                       for p,(dest,data) in sorted(originals.items())
                       if p.startswith("src/postmaster/")])
            ),
            "runner_sha256":_digest(assets[_RUNNER_NAME]),
            "launcher_sha256":_digest(assets[_LAUNCHER_NAME]),
            "first_party_spdx_sha256":_digest(sbom),
            **reviewed_locks,
            "third_party_dependencies_locked":False,
            "container_base_image_verified":False,
            "oci_image_can_execute":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except (OSError,ValueError) as exc:
        raise V10ActualOCIDenied("offline actual OCI payload unavailable") from exc


def _read_blob(root:Path,digest:str,limit:int)->bytes:
    if not _sha(digest):
        raise V10ActualOCIDenied("untrusted unsigned OCI content path")
    path=root/"blobs"/"sha256"/digest
    try:
        if path.resolve(strict=True)!=path or path.is_symlink():
            raise V10ActualOCIDenied("linked OCI blob denied")
        st=path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink!=1
            or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
            or st.st_size>limit
        ):
            raise V10ActualOCIDenied("invalid bounded OCI blob")
        with path.open("rb") as stream:
            data=stream.read(limit+1)
        if len(data)!=st.st_size or not hmac.compare_digest(_digest(data),digest):
            raise V10ActualOCIDenied("actual first-party OCI layer bytes changed")
        return data
    except (OSError,ValueError) as exc:
        raise V10ActualOCIDenied("OCI blob no longer independently verified") from exc


def _actual_layer_files(raw:bytes)->dict[str,bytes]:
    result={}
    try:
        with tarfile.open(fileobj=BytesIO(raw),mode="r:") as archive:
            members=archive.getmembers()
            if not 5<=len(members)<=_MAX_PY+6:
                raise V10ActualOCIDenied("actual first-party layer file count wrong")
            if [m.name for m in members]!=sorted(m.name for m in members):
                raise V10ActualOCIDenied("noncanonical first-party file ordering")
            for m in members:
                if (
                    not m.isfile() or m.issym() or m.islnk() or m.isdev()
                    or not m.name.startswith(_PREFIX)
                    or ".." in PurePosixPath(m.name).parts
                    or m.name in result
                    or m.uid!=10001 or m.gid!=10001
                    or m.mtime!=0 or m.mode!=(0o555 if "/bin/" in m.name else 0o444)
                    or m.size>_BINARY_LIMIT
                ):
                    raise V10ActualOCIDenied("unsafe first-party source tar member")
                stream=archive.extractfile(m)
                if stream is None:
                    raise V10ActualOCIDenied("OCI payload member missing")
                data=stream.read(_BINARY_LIMIT+1)
                if len(data)!=m.size:
                    raise V10ActualOCIDenied("OCI member source bytes missing")
                result[m.name]=data
        if _tar(result)!=raw:
            raise V10ActualOCIDenied("OCI tar not byte-reproducible")
        return result
    except (tarfile.TarError,EOFError,OSError) as exc:
        raise V10ActualOCIDenied("unreadable first-party OCI tar archive") from exc


def audit_actual_core_runner_dev_oci(
    *,repo:Path,layout:Path,independent_source_commit:str,
    independent_oci_manifest_sha256:str,
    exact_runner_elf:Path,exact_launcher_elf:Path,
    signed_attestation:bytes,ed25519_signature:bytes,
    independent_trusted_public_key:bytes,
    independent_signer_public_key_sha256:str,
    independent_original_v9_manifest_sha256:str|None,
    min_epoch:int=1,explicit_development_opt_in:bool=False,
)->dict:
    """No effect on v9. Verify all real first-party bytes from original Git.

    Signature is host-generated OUT OF BAND; key inside the image is never
    trusted. Zero code execution in the image. No OCI registry/deploy calls.
    """
    if (
        explicit_development_opt_in is not True
        or not isinstance(layout,Path) or not layout.is_absolute()
        or layout.resolve()!=layout or not layout.is_dir()
        or not _sha(independent_oci_manifest_sha256)
        or type(independent_source_commit) is not str
        or not _COMMIT.fullmatch(independent_source_commit)
        or type(independent_trusted_public_key) is not bytes
        or len(independent_trusted_public_key)!=32
        or not _sha(independent_signer_public_key_sha256)
        or type(ed25519_signature) is not bytes or len(ed25519_signature)!=64
        or (independent_original_v9_manifest_sha256 is not None
            and not _sha(independent_original_v9_manifest_sha256))
        or type(min_epoch) is not int or min_epoch<1
        or not hmac.compare_digest(
            independent_signer_public_key_sha256,
            _digest(independent_trusted_public_key),
        )
    ):
        raise V10ActualOCIDenied("independent dev signer, source, OCI and v9 identity required")
    signed=_decode(signed_attestation)
    if (
        set(signed)!={
            "kind","epoch","source_commit","oci_manifest_sha256",
            "runner_sha256","launcher_sha256","original_v9_manifest_sha256",
            "synthetic_only","production_ready","live_cutover_authorized",
        }
        or signed["kind"]!=_KIND
        or type(signed["epoch"]) is not int or signed["epoch"]<min_epoch
        or signed["source_commit"]!=independent_source_commit
        or signed["oci_manifest_sha256"]!=independent_oci_manifest_sha256
        or signed["original_v9_manifest_sha256"]!=independent_original_v9_manifest_sha256
        or signed["synthetic_only"] is not True
        or signed["production_ready"] is not False
        or signed["live_cutover_authorized"] is not False
        or not _sha(signed["runner_sha256"])
        or not _sha(signed["launcher_sha256"])
    ):
        raise V10ActualOCIDenied("signed source/OCI/rollback identity not independent")
    try:
        Ed25519PublicKey.from_public_bytes(
            independent_trusted_public_key
        ).verify(ed25519_signature,_ATTEST_DOMAIN+signed_attestation)
    except (InvalidSignature,ValueError,TypeError) as exc:
        raise V10ActualOCIDenied("signed actual OCI first-party evidence is invalid") from exc
    if (
        _digest(_binary(exact_runner_elf))!=signed["runner_sha256"]
        or _digest(_binary(exact_launcher_elf))!=signed["launcher_sha256"]
    ):
        raise V10ActualOCIDenied("actual original Rust/C binary differs from signed receipt")
    def local_small(rel,limit):
        path=layout/rel
        try:
            if path.resolve(strict=True)!=path or path.is_symlink():
                raise V10ActualOCIDenied("linked OCI config denied")
            st=path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_size>limit:
                raise V10ActualOCIDenied("invalid source OCI metadata")
            raw=path.read_bytes()
            if len(raw)!=st.st_size:
                raise V10ActualOCIDenied("OCI config changed while reading")
            return _decode(raw)
        except (OSError,ValueError) as exc:
            raise V10ActualOCIDenied("offline OCI source metadata missing") from exc
    if local_small("oci-layout",1024)!={"imageLayoutVersion":"1.0.0"}:
        raise V10ActualOCIDenied("invalid OCI v1 layout")
    index=local_small("index.json",8192)
    if (
        set(index)!={"schemaVersion","manifests"}
        or index["schemaVersion"]!=2
        or type(index["manifests"]) is not list
        or len(index["manifests"])!=1
    ):
        raise V10ActualOCIDenied("untrusted OCI index")
    head=index["manifests"][0]
    if (
        type(head) is not dict or set(head)!={"mediaType","digest","size","annotations"}
        or head["mediaType"]!=_OCI_MANIFEST_MEDIA
        or head["digest"]!="sha256:"+independent_oci_manifest_sha256
        or head["annotations"]!={"org.opencontainers.image.ref.name":
                                "v10-preproduction-content-do-not-deploy"}
        or type(head["size"]) is not int
    ):
        raise V10ActualOCIDenied("OCI manifest not independently pinned")
    image_raw=_read_blob(layout,independent_oci_manifest_sha256,65536)
    if len(image_raw)!=head["size"]:
        raise V10ActualOCIDenied("OCI image manifest byte count mismatch")
    image=_decode(image_raw)
    if (
        set(image)!={"schemaVersion","mediaType","config","layers"}
        or image["schemaVersion"]!=2
        or image["mediaType"]!=_OCI_MANIFEST_MEDIA
        or type(image["layers"]) is not list
        or len(image["layers"])!=1
    ):
        raise V10ActualOCIDenied("unexpected OCI image schema")
    def fetch(desc,media,limit):
        if (
            type(desc) is not dict
            or set(desc)!={"mediaType","digest","size"}
            or desc["mediaType"]!=media
            or type(desc["digest"]) is not str
            or not desc["digest"].startswith("sha256:")
            or not _sha(desc["digest"][7:])
            or type(desc["size"]) is not int
            or desc["size"]<=0 or desc["size"]>limit
        ):
            raise V10ActualOCIDenied("invalid OCI binary descriptor")
        raw=_read_blob(layout,desc["digest"][7:],limit)
        if len(raw)!=desc["size"]:
            raise V10ActualOCIDenied("OCI descriptor size mismatch")
        return raw
    config=_decode(fetch(image["config"],_OCI_CONFIG_MEDIA,32768))
    tar=fetch(image["layers"][0],_OCI_LAYER_MEDIA,_LAYER_LIMIT)
    if (
        set(config)!={"architecture","os","config","rootfs"}
        or config["architecture"]!="amd64"
        or config["os"]!="linux"
        or config["config"]!={
            "User":"10001:10001",
            "WorkingDir":"/opt/postmaster-v10-candidate",
            "Entrypoint":_TEST_ENTRYPOINT,
            "Env":["POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY=1"],
            "Labels":{
                "postmaster.v10.synthetic_only":"true",
                "postmaster.v10.production_ready":"false",
                "postmaster.v10.live_cutover_authorized":"false",
                "org.opencontainers.image.revision":independent_source_commit,
            },
        }
        or config["rootfs"]!={"type":"layers","diff_ids":["sha256:"+_digest(tar)]}
    ):
        raise V10ActualOCIDenied("OCI first-party scratch entrypoint/config not inert")
    packaged=_actual_layer_files(tar)
    originals=_source(repo,independent_source_commit)
    reviewed_locks=_review_independent_dependency_lock_sources(originals)
    expected={
        dest:data for _,(dest,data) in originals.items()
    }
    expected[_RUNNER_NAME]=_binary(exact_runner_elf)
    expected[_LAUNCHER_NAME]=_binary(exact_launcher_elf)
    encoded_inventory=packaged.get(_INVENTORY_NAME)
    sbom_raw=packaged.get(_SBOM_NAME)
    if (
        encoded_inventory!=_json(_records(expected,commit=independent_source_commit))
        or sbom_raw!=_sbom(expected,independent_source_commit)
        or packaged!={**expected,_INVENTORY_NAME:encoded_inventory,
                      _SBOM_NAME:sbom_raw}
    ):
        raise V10ActualOCIDenied("OCI content differs from original committed Core+actual Rust/C binaries")
    if (
        signed["runner_sha256"]!=_digest(expected[_RUNNER_NAME])
        or signed["launcher_sha256"]!=_digest(expected[_LAUNCHER_NAME])
    ):
        raise V10ActualOCIDenied("signed Rust Runner/native launcher payload mismatch")
    return {
        "original_source_commit":independent_source_commit,
        "oci_manifest_sha256":independent_oci_manifest_sha256,
        "original_core_python_files":sum(
            path.startswith("src/postmaster/") for path in originals
        ),
        "original_actual_runner_sha256":signed["runner_sha256"],
        "original_actual_launcher_sha256":signed["launcher_sha256"],
        "spdx_first_party_file_count":len(expected),
        **reviewed_locks,
        "actual_first_party_source_content_verified":True,
        "dev_signer_ed25519_verified":True,
        "independent_original_v9_backup_identity_verified":
            independent_original_v9_manifest_sha256 is not None,
        "third_party_dependencies_locked":False,
        "image_reproducibility_proven":False,
        "oci_image_can_execute":False,
        "synthetic_only":True,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10ActualOCIDenied",
    "package_actual_core_runner_dev_oci",
    "audit_actual_core_runner_dev_oci",
    "_json","_ATTEST_DOMAIN",
]
