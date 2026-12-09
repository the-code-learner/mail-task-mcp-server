#!/usr/bin/env python3
"""Second, verified Linux CPython3.12 wheelhouse layer on the real Git Core OCI.

DEV ONLY: no runtime image, Docker, registry, plugin execution, pip install,
migration, network calls or live Postmaster data. The first signed OCI is
independently audited BEFORE any wheel is accepted. A second signed witness
binds the newly composed two-layer OCI image to the exact original Git wheel
hash lock and exact original first-party source OCI manifest.

Wheel bytes are independently hash-pinned to the ORIGINAL Git commit. Unlike
the first-party source OCI layer, this layer includes actual third-party wheel
ZIPs, but never claims those wheels are benign, a trusted base image exists,
or that a production runtime can start.
"""
from __future__ import annotations

from io import BytesIO
import hashlib
import hmac
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from packaging.utils import canonicalize_name, parse_wheel_filename

from v10_actual_core_runner_dev_oci import (
    V10ActualOCIDenied, _COMMIT, _SHA, _PREFIX, _OCI_MANIFEST_MEDIA,
    _OCI_LAYER_MEDIA, _OCI_CONFIG_MEDIA, _TEST_ENTRYPOINT, _json,
    _decode, _digest, _read_blob, _write, _source,
    _review_independent_dependency_lock_sources,
    audit_actual_core_runner_dev_oci,
)
from v10_python_wheel_lock_preflight import (
    V10PythonWheelDenied, _LOCK_LINE, audit_actual_offline_wheelhouse,
)

_DOMAIN=b"postmaster.v10.dev.original-python-wheels.oci.v1\x00"
_KIND="postmaster.v10.preproduction.full-offline-python-wheel-layer.v1"
_WHEEL_PREFIX=_PREFIX+"wheelhouse/"
_WHEEL_INVENTORY=_PREFIX+"WHEELHOUSE-INVENTORY.json"
_LIMIT_WHEEL=160*1024*1024
_LIMIT_BUNDLE=640*1024*1024
_MAX_WHEELS=350
_FILENAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,215}\.whl\Z")


class V10WheelLayerDenied(RuntimeError):
    """No production release trust may be inferred from this artifact."""


def _deny(message):
    raise V10WheelLayerDenied(message)


def _require_sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _original_locks(repo, commit):
    try:
        originals=_source(repo,commit)
        reviewed=_review_independent_dependency_lock_sources(originals)
        requirements=originals["requirements.txt"][1]
        lock=originals["ci/v10-python-linux-cp312.lock"][1]
    except (V10ActualOCIDenied,KeyError) as exc:
        raise V10WheelLayerDenied("original independently committed Python lock unavailable") from exc
    entries={}
    for line in lock.decode("ascii").splitlines():
        if line.startswith("#") or line.startswith("--") or not line:
            continue
        match=_LOCK_LINE.fullmatch(line)
        if not match or match["name"] in entries:
            _deny("malformed original Git wheel SHA lock")
        entries[match["name"]]=(match["version"],match["hash"])
    if len(entries)!=reviewed["original_python_locked_wheel_count"]:
        _deny("original complete Python lock count mismatch")
    return requirements,lock,entries,reviewed


def _wheel_name(filename):
    if type(filename) is not str or not _FILENAME.fullmatch(filename):
        _deny("unsafe bounded wheel artifact filename")
    try:
        package,version,_,_=parse_wheel_filename(filename)
        return canonicalize_name(package),str(version)
    except (TypeError,ValueError) as exc:
        raise V10WheelLayerDenied("unrecognized original Python wheel identity") from exc


def _wheel_entries(wheelhouse,locked):
    if not isinstance(wheelhouse,Path) or not wheelhouse.is_absolute():
        _deny("private absolute offline wheelhouse required")
    try:
        st=wheelhouse.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH):
            _deny("mutable wheelhouse denied")
        result={}
        seen=set()
        total=0
        for path in sorted(wheelhouse.iterdir()):
            name,version=_wheel_name(path.name)
            st=path.lstat()
            if (
                not stat.S_ISREG(st.st_mode) or st.st_nlink!=1
                or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
                or st.st_size<=0 or st.st_size>_LIMIT_WHEEL
            ):
                _deny("untrusted mutable wheelhouse entry")
            if name in seen or name not in locked or version!=locked[name][0]:
                _deny("extra, duplicate or wrong-version Python wheel")
            seen.add(name)
            with path.open("rb") as stream:
                raw=stream.read(_LIMIT_WHEEL+1)
            if len(raw)!=st.st_size or not hmac.compare_digest(_digest(raw),locked[name][1]):
                _deny("original Git wheel SHA-256 differs from artifact")
            result[_WHEEL_PREFIX+path.name]=raw
            total+=len(raw)
            if total>_LIMIT_BUNDLE or len(result)>_MAX_WHEELS:
                _deny("bounded original wheel layer capacity exceeded")
        if seen!=set(locked):
            _deny("incomplete original pinned offline Python wheel closure")
        return result
    except (OSError,ValueError,UnicodeError) as exc:
        raise V10WheelLayerDenied("offline original wheelhouse inaccessible") from exc


def _canonical_layer(files):
    if not files or len(files)>_MAX_WHEELS+1:
        _deny("empty or oversized wheel archive")
    output=BytesIO()
    # PAX is required by real CPython platform wheel filenames longer
    # than USTAR's 100-byte basename limit. Canonical verification below
    # reserializes the exact same sorted entries and compares *all* bytes.
    with tarfile.open(fileobj=output,mode="w",format=tarfile.PAX_FORMAT) as tar:
        for path,raw in sorted(files.items()):
            if (
                type(path) is not str
                or path not in (_WHEEL_INVENTORY,) and (
                    not path.startswith(_WHEEL_PREFIX)
                    or not _FILENAME.fullmatch(path[len(_WHEEL_PREFIX):])
                )
                or type(raw) is not bytes or len(raw)>_LIMIT_WHEEL
            ):
                _deny("unexpected wheel archive member")
            info=tarfile.TarInfo(path)
            info.size=len(raw)
            info.uid=info.gid=10001
            info.mode=0o444
            info.mtime=0
            info.uname=info.gname=""
            tar.addfile(info,BytesIO(raw))
    result=output.getvalue()
    if len(result)>_LIMIT_BUNDLE:
        _deny("wheel layer bounded tar too large")
    return result


def _unpack_wheels(raw):
    if type(raw) is not bytes or len(raw)>_LIMIT_BUNDLE:
        _deny("untrusted oversized offline OCI wheel layer")
    seen={}
    try:
        with tarfile.open(fileobj=BytesIO(raw),mode="r:") as tar:
            members=tar.getmembers()
            if not 2<=len(members)<=_MAX_WHEELS+1:
                _deny("incorrect original wheel tar file count")
            if [x.name for x in members]!=sorted(x.name for x in members):
                _deny("noncanonical wheel TAR order")
            for item in members:
                if (
                    not item.isfile() or item.islnk() or item.issym()
                    or item.name in seen or item.uid!=10001
                    or item.gid!=10001 or item.mtime!=0 or item.mode!=0o444
                    or item.size>_LIMIT_WHEEL or item.size<0
                ):
                    _deny("unsafe archived wheel member")
                if item.name!=_WHEEL_INVENTORY:
                    if not item.name.startswith(_WHEEL_PREFIX):
                        _deny("untrusted wheel prefix")
                    _wheel_name(item.name[len(_WHEEL_PREFIX):])
                body=tar.extractfile(item)
                if body is None:
                    _deny("missing wheel tar content")
                bytes_=body.read(_LIMIT_WHEEL+1)
                if len(bytes_)!=item.size:
                    _deny("truncated source-authenticated wheel")
                seen[item.name]=bytes_
    except (OSError,tarfile.TarError,EOFError) as exc:
        raise V10WheelLayerDenied("invalid wheel OCI tar structure") from exc
    if _canonical_layer(seen)!=raw:
        _deny("noncanonical original wheel OCI TAR bytes")
    return seen


def _inventory(files,lock_bytes,commit,baseline_manifest):
    return _json({
        "kind":_KIND,"source_commit":commit,
        "baseline_first_party_manifest_sha256":baseline_manifest,
        "original_python_lock_sha256":_digest(lock_bytes),
        "wheel_count":len(files),
        "wheel_assets":[
            {"filename":name[len(_WHEEL_PREFIX):],
             "size":len(raw),"sha256":_digest(raw)}
            for name,raw in sorted(files.items())
        ],
        "not_executable":True,"production_ready":False,
        "live_cutover_authorized":False,
    })


def _baseline(*,repo,first_party_layout,source_commit,baseline_manifest,
              runner_elf,launcher_elf,baseline_attestation,baseline_signature,
              trusted_key,trusted_key_sha,original_v9_manifest,min_epoch):
    try:
        proof=audit_actual_core_runner_dev_oci(
            repo=repo,layout=first_party_layout,
            independent_source_commit=source_commit,
            independent_oci_manifest_sha256=baseline_manifest,
            exact_runner_elf=runner_elf,exact_launcher_elf=launcher_elf,
            signed_attestation=baseline_attestation,
            ed25519_signature=baseline_signature,
            independent_trusted_public_key=trusted_key,
            independent_signer_public_key_sha256=trusted_key_sha,
            independent_original_v9_manifest_sha256=original_v9_manifest,
            min_epoch=min_epoch,explicit_development_opt_in=True,
        )
        if proof["production_ready"] or proof["oci_image_can_execute"]:
            _deny("first-party OCI is unexpectedly executable")
        base=_decode(_read_blob(first_party_layout,baseline_manifest,65536))
        config=_decode(_read_blob(first_party_layout,base["config"]["digest"][7:],32768))
        first_layer=base["layers"][0]
        first_raw=_read_blob(first_party_layout,first_layer["digest"][7:],160*1024*1024)
        return config,first_layer,first_raw,proof
    except (V10ActualOCIDenied,KeyError,IndexError,TypeError) as exc:
        raise V10WheelLayerDenied("independent original first-party OCI witness invalid") from exc


def _composite(base_config,first_desc,first_raw,wheel_layer,source_commit):
    config=dict(base_config)
    config["config"]=dict(base_config["config"])
    config["config"]["Labels"]=dict(base_config["config"]["Labels"])
    config["config"]["Labels"]["postmaster.v10.offline_wheels_staged_only"]="true"
    config["rootfs"]={"type":"layers","diff_ids":[
        "sha256:"+_digest(first_raw),"sha256:"+_digest(wheel_layer)]}
    if config["config"]["Entrypoint"]!=_TEST_ENTRYPOINT:
        _deny("OCI executable-entrypoint substitution denied")
    cfg=_json(config)
    def descriptor(raw,media):
        return {"mediaType":media,"digest":"sha256:"+_digest(raw),"size":len(raw)}
    manifest=_json({
        "schemaVersion":2,"mediaType":_OCI_MANIFEST_MEDIA,
        "config":descriptor(cfg,_OCI_CONFIG_MEDIA),
        "layers":[first_desc,descriptor(wheel_layer,_OCI_LAYER_MEDIA)],
    })
    index=_json({
        "schemaVersion":2,
        "manifests":[{
            **descriptor(manifest,_OCI_MANIFEST_MEDIA),
            "annotations":{"org.opencontainers.image.ref.name":
                           "v10-inert-full-wheelhouse-do-not-run"},
        }],
    })
    return cfg,manifest,index


def stage_original_locked_wheels_oci(
    *,repo:Path,first_party_layout:Path,output:Path,
    source_commit:str,baseline_manifest:str,runner_elf:Path,launcher_elf:Path,
    baseline_attestation:bytes,baseline_signature:bytes,
    trusted_key:bytes,trusted_key_sha:str,original_v9_manifest:str|None,
    wheelhouse:Path,min_epoch:int=1,explicit_development_opt_in:bool=False,
):
    """Materialize exact hashed wheels in a SECOND OCI layer, never execute it."""
    if (
        explicit_development_opt_in is not True
        or not isinstance(output,Path) or not output.is_absolute()
        or output.exists() or output.resolve()!=output
        or not _require_sha(baseline_manifest)
        or type(source_commit) is not str or not _COMMIT.fullmatch(source_commit)
    ):
        _deny("explicit isolated development OCI output required")
    base,first_desc,first_raw,_=_baseline(
        repo=repo,first_party_layout=first_party_layout,
        source_commit=source_commit,baseline_manifest=baseline_manifest,
        runner_elf=runner_elf,launcher_elf=launcher_elf,
        baseline_attestation=baseline_attestation,baseline_signature=baseline_signature,
        trusted_key=trusted_key,trusted_key_sha=trusted_key_sha,
        original_v9_manifest=original_v9_manifest,min_epoch=min_epoch)
    req,lock,locked,reviewed=_original_locks(repo,source_commit)
    files=_wheel_entries(wheelhouse,locked)
    try:
        audit_actual_offline_wheelhouse(
            wheelhouse=wheelhouse,original_requirements_bytes=req,
            original_lock_bytes=lock,explicit_development_opt_in=True)
    except V10PythonWheelDenied as exc:
        raise V10WheelLayerDenied("untrusted original Python wheel ZIP metadata/PEP508 closure") from exc
    inventory=_inventory(files,lock,source_commit,baseline_manifest)
    layer=_canonical_layer({**files,_WHEEL_INVENTORY:inventory})
    cfg,manifest,index=_composite(base,first_desc,first_raw,layer,source_commit)
    try:
        output.mkdir(mode=0o700)
        _write(output/"oci-layout",_json({"imageLayoutVersion":"1.0.0"}))
        _write(output/"index.json",index)
        for raw in (cfg,manifest,first_raw,layer):
            _write(output/"blobs"/"sha256"/_digest(raw),raw)
    except (OSError,V10ActualOCIDenied) as exc:
        raise V10WheelLayerDenied("inert wheel OCI staging failed closed") from exc
    return {
        "oci_manifest_sha256":_digest(manifest),
        "original_first_party_manifest_sha256":baseline_manifest,
        "wheel_layer_sha256":_digest(layer),
        "original_python_lock_sha256":_digest(lock),
        "wheel_count":len(files),
        **{key:reviewed[key] for key in ("original_rust_cargo_lock_sha256",)},
        "actual_original_wheel_bytes_in_oci":True,
        "oci_image_can_execute":False,"production_ready":False,
        "live_cutover_authorized":False,
    }


def audit_original_locked_wheels_oci(
    *,repo:Path,first_party_layout:Path,layout:Path,
    source_commit:str,baseline_manifest:str,expected_composite_manifest:str,
    runner_elf:Path,launcher_elf:Path,
    baseline_attestation:bytes,baseline_signature:bytes,
    signed_composite:bytes,composite_signature:bytes,
    trusted_key:bytes,trusted_key_sha:str,original_v9_manifest:str|None,
    min_epoch:int=1,explicit_development_opt_in:bool=False,
):
    """Independent host-signed second-layer audit with original Git wheel hashes."""
    if (
        explicit_development_opt_in is not True
        or not isinstance(layout,Path) or not layout.is_absolute()
        or layout.resolve()!=layout or not layout.is_dir()
        or not _require_sha(expected_composite_manifest)
        or not _require_sha(baseline_manifest)
        or type(trusted_key) is not bytes or len(trusted_key)!=32
        or not _require_sha(trusted_key_sha)
        or not hmac.compare_digest(_digest(trusted_key),trusted_key_sha)
        or type(composite_signature) is not bytes or len(composite_signature)!=64
        or type(min_epoch) is not int or min_epoch<1
    ):
        _deny("independent composed OCI trust pins required")
    base,first_desc,first_raw,_=_baseline(
        repo=repo,first_party_layout=first_party_layout,
        source_commit=source_commit,baseline_manifest=baseline_manifest,
        runner_elf=runner_elf,launcher_elf=launcher_elf,
        baseline_attestation=baseline_attestation,baseline_signature=baseline_signature,
        trusted_key=trusted_key,trusted_key_sha=trusted_key_sha,
        original_v9_manifest=original_v9_manifest,min_epoch=min_epoch)
    req,lock,locked,_=_original_locks(repo,source_commit)
    try:
        att=_decode(signed_composite)
        if (
            set(att)!={"kind","epoch","source_commit",
                      "baseline_first_party_manifest_sha256",
                      "oci_manifest_sha256","wheel_layer_sha256",
                      "original_python_lock_sha256","original_v9_manifest_sha256",
                      "synthetic_only","production_ready","live_cutover_authorized"}
            or att["kind"]!=_KIND
            or type(att["epoch"]) is not int or att["epoch"]<min_epoch
            or att["source_commit"]!=source_commit
            or att["baseline_first_party_manifest_sha256"]!=baseline_manifest
            or att["oci_manifest_sha256"]!=expected_composite_manifest
            or not _require_sha(att["wheel_layer_sha256"])
            or att["original_python_lock_sha256"]!=_digest(lock)
            or att["original_v9_manifest_sha256"]!=original_v9_manifest
            or att["synthetic_only"] is not True
            or att["production_ready"] is not False
            or att["live_cutover_authorized"] is not False
        ):
            _deny("invalid second OCI independent signature envelope")
        Ed25519PublicKey.from_public_bytes(trusted_key).verify(
            composite_signature,_DOMAIN+signed_composite)
        def small(name,limit):
            path=layout/name
            if path.resolve(strict=True)!=path or path.is_symlink():
                _deny("untrusted linked OCI metadata")
            st=path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or (
                st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)) or st.st_size>limit:
                _deny("untrusted OCI metadata file")
            return _decode(path.read_bytes())
        if small("oci-layout",1024)!={"imageLayoutVersion":"1.0.0"}:
            _deny("invalid staged OCI layout")
        index=small("index.json",8192)
        if (
            set(index)!={"schemaVersion","manifests"}
            or index["schemaVersion"]!=2
            or type(index["manifests"]) is not list
            or len(index["manifests"])!=1
            or type(index["manifests"][0]) is not dict
        ):
            _deny("noncanonical second layer OCI index")
        head=index["manifests"][0]
        if (
            set(head)!={"mediaType","digest","size","annotations"}
            or head["mediaType"]!=_OCI_MANIFEST_MEDIA
            or head["digest"]!="sha256:"+expected_composite_manifest
            or type(head["size"]) is not int
            or not 0<head["size"]<=65536
            or head["annotations"]!={"org.opencontainers.image.ref.name":
                                    "v10-inert-full-wheelhouse-do-not-run"}
        ):
            _deny("noncanonical second layer OCI index")
        raw_manifest=_read_blob(layout,expected_composite_manifest,65536)
        if len(raw_manifest)!=head["size"]:
            _deny("manifest OCI size not authenticated")
        image=_decode(raw_manifest)
        if (
            set(image)!={"schemaVersion","mediaType","config","layers"}
            or image["schemaVersion"]!=2
            or image["mediaType"]!=_OCI_MANIFEST_MEDIA
            or type(image["layers"]) is not list or len(image["layers"])!=2
            or image["layers"][0]!=first_desc
            or type(image["layers"][1]) is not dict
            or set(image["layers"][1])!={"mediaType","digest","size"}
            or image["layers"][1]["mediaType"]!=_OCI_LAYER_MEDIA
            or image["layers"][1]["digest"]!="sha256:"+att["wheel_layer_sha256"]
            or type(image["config"]) is not dict
            or set(image["config"])!={"mediaType","digest","size"}
            or image["config"]["mediaType"]!=_OCI_CONFIG_MEDIA
            or type(image["config"]["digest"]) is not str
            or not image["config"]["digest"].startswith("sha256:")
            or not _require_sha(image["config"]["digest"][7:])
            or type(image["config"]["size"]) is not int
            or not 0<image["config"]["size"]<=32768
        ):
            _deny("wheel OCI manifest does not compose source-trusted layer")
        wheel_desc=image["layers"][1]
        if (
            type(wheel_desc["size"]) is not int
            or wheel_desc["size"]<=0 or wheel_desc["size"]>_LIMIT_BUNDLE
        ):
            _deny("invalid wheel OCI layer size")
        wheel_raw=_read_blob(layout,att["wheel_layer_sha256"],_LIMIT_BUNDLE)
        if len(wheel_raw)!=wheel_desc["size"]:
            _deny("wheel OCI descriptor size mismatch")
        config_raw=_read_blob(layout,image["config"]["digest"][7:],32768)
        if len(config_raw)!=image["config"]["size"]:
            _deny("OCI config size mismatch")
        cfg,expected_manifest,expected_index=_composite(base,first_desc,first_raw,wheel_raw,source_commit)
        if config_raw!=cfg or raw_manifest!=expected_manifest or small("index.json",8192)!=_decode(expected_index):
            _deny("staged second-layer OCI not deterministic")
        if _read_blob(layout,first_desc["digest"][7:],160*1024*1024)!=first_raw:
            _deny("original first-party layer replaced")
        expected_names={
            "oci-layout","index.json",
            "blobs","blobs/sha256",
            "blobs/sha256/"+_digest(first_raw),
            "blobs/sha256/"+_digest(wheel_raw),
            "blobs/sha256/"+_digest(cfg),
            "blobs/sha256/"+_digest(raw_manifest),
        }
        try:
            actual_names={p.relative_to(layout).as_posix() for p in layout.rglob("*")}
            for rel in ("blobs","blobs/sha256"):
                sub=layout/rel
                if sub.is_symlink() or not stat.S_ISDIR(sub.lstat().st_mode):
                    _deny("unsafe OCI blob directory")
            if actual_names!=expected_names:
                _deny("unexpected unverified OCI layout member")
        except OSError as exc:
            raise V10WheelLayerDenied("unbounded OCI layout") from exc
        files=_unpack_wheels(wheel_raw)
        inventory=files.pop(_WHEEL_INVENTORY,None)
        if inventory!=_inventory(files,lock,source_commit,baseline_manifest):
            _deny("wheelhouse inventory not original-commit authenticated")
        seen=set()
        for name,raw in files.items():
            package,version=_wheel_name(name[len(_WHEEL_PREFIX):])
            if package in seen or package not in locked:
                _deny("unexpected Python wheel in signed OCI")
            if version!=locked[package][0] or not hmac.compare_digest(
                _digest(raw),locked[package][1]):
                _deny("signed wheel bytes are NOT the committed original artifact")
            seen.add(package)
        if seen!=set(locked):
            _deny("missing original Python wheel in composed OCI")
        # All files now hash-verified to ORIGINAL Git committed lock; run the
        # original ZIP METADATA + dependency graph verifier independently too.
        with tempfile.TemporaryDirectory(prefix="v10-oci-offline-wheels-") as temp:
            path=Path(temp)
            for name,raw in files.items():
                dest=path/name[len(_WHEEL_PREFIX):]
                dest.write_bytes(raw)
                dest.chmod(0o400)
            audit_actual_offline_wheelhouse(
                wheelhouse=path,original_requirements_bytes=req,
                original_lock_bytes=lock,explicit_development_opt_in=True)
        return {
            "original_first_party_manifest_sha256":baseline_manifest,
            "oci_manifest_sha256":expected_composite_manifest,
            "original_python_lock_sha256":_digest(lock),
            "original_wheel_count":len(files),
            "actual_original_wheel_bytes_in_oci":True,
            "original_offline_PEP508_closure_verified":True,
            "second_oci_ed25519_signature_verified":True,
            "oci_image_can_execute":False,
            "container_base_image_verified":False,
            "production_ready":False,"live_cutover_authorized":False,
        }
    except (V10ActualOCIDenied,V10PythonWheelDenied,InvalidSignature,
            OSError,TypeError,ValueError,KeyError,IndexError,UnicodeError) as exc:
        raise V10WheelLayerDenied("staged OCI wheel layer not independently verified") from exc


__all__=[
    "V10WheelLayerDenied","stage_original_locked_wheels_oci",
    "audit_original_locked_wheels_oci","_DOMAIN","_KIND",
    "_canonical_layer","_unpack_wheels",
]
