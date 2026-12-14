"""Atomic LOCAL v10-only owner-private distribution of BOTH signed release files.

A release candidate is not usable until v1 and its v2 source-archive/registry
link have both independently verified under the preinstalled Ed25519 root,
and are atomically published together. This does not sign: the owner keeps
the signing key in a SEPARATE offline process/HSM. It never writes to the
v9 GitHub Releases feed, GHCR, Portainer, any /data mount, SMTP or Docker.

Each release is immutable (four files, mode 0600). A single owner-locked,
fsynced current pointer advances monotonically. An orphan release or pending
transaction refuses further commits, rather than silently replaying.
Restoring entire private filesystem state can roll back a local pointer;
production requires an independent monotonic policy witness.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    _ordered_version,
    _json_strict,
)
from postmaster.core_v10_registry_distribution_feed import (
    verify_v10_independent_signed_registry_distribution_v2,
)

_ROOT_PREFIX="postmaster-v10-private-distribution-"
_LOCK=".independent-v10-dual-signature.lock"
_CURRENT="current.v2.json"
_POINTER_SCHEMA="postmaster.v10.private-dual-signed-current.v2"
_NAME=re.compile(r"release-([1-9][0-9]{0,18})-(v10\.[0-9]+\.[0-9]+(?:-beta\.[1-9][0-9]*)?)\Z")
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_FILES=("v1-manifest.json","v1-signature.ed25519",
        "v2-registry-link.json","v2-signature.ed25519")
_MAX=(4096,64,35000,64)
_POINTER_MAX=2048


class V10PrivateDualDistributionDenied(PermissionError):
    """Fixed refusal: no filenames, IDs, key bytes or source rows."""


def _deny()->None:
    raise V10PrivateDualDistributionDenied(
        "independent v10 private dual signed distribution refused"
    )


def _owner_dir(path:Path)->None:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or path.resolve(strict=True)!=path
    ):
        _deny()
    s=path.lstat()
    if (
        not stat.S_ISDIR(s.st_mode)
        or s.st_uid!=os.geteuid()
        or stat.S_IMODE(s.st_mode)!=0o700
    ):
        _deny()


def _sync(path:Path)->None:
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def _write_once(path:Path,data:bytes,limit:int)->None:
    if (
        type(data) is not bytes
        or not 1<=len(data)<=limit
    ):
        _deny()
    fd=os.open(
        path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
        0o600,
    )
    try:
        try:
            n=os.write(fd,data)
            if n!=len(data):
                _deny()
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        _deny()


def _read_private(path:Path,limit:int)->bytes:
    try:
        if path.is_symlink() or path.resolve(strict=True)!=path:
            _deny()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            a=os.fstat(fd)
            if (
                not stat.S_ISREG(a.st_mode)
                or a.st_uid!=os.geteuid()
                or stat.S_IMODE(a.st_mode)!=0o600
                or a.st_nlink!=1
                or not 1<=a.st_size<=limit
            ):
                _deny()
            raw=os.read(fd,limit+1)
            b=os.fstat(fd)
            c=path.lstat()
            fields=lambda x:(
                x.st_dev,x.st_ino,x.st_mode,x.st_uid,
                x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns,
            )
            if (
                len(raw)!=a.st_size or fields(a)!=fields(b)
                or fields(a)!=fields(c)
            ):
                _deny()
            return raw
        finally:
            os.close(fd)
    except (OSError,ValueError,TypeError):
        _deny()


def _require_root(root:Path)->None:
    try:
        if (
            not isinstance(root,Path)
            or not root.is_absolute()
            or not root.name.startswith(_ROOT_PREFIX)
            or root.is_relative_to(Path("/data"))
            or root.is_relative_to(Path("/var/run"))
            or Path("/data").exists()
            or Path("/var/run/docker.sock").exists()
        ):
            _deny()
        _owner_dir(root)
    except (OSError,ValueError,TypeError):
        _deny()


def _verify_pair(
    *,v1:bytes,v1sig:bytes,v2:bytes,v2sig:bytes,
    owner:OriginalV10SignedFeedOwnerPolicy,
    pins:dict[str,Any],
)->dict[str,Any]:
    try:
        return verify_v10_independent_signed_registry_distribution_v2(
            link_manifest_bytes=v2,link_detached_signature=v2sig,
            v1_manifest_bytes=v1,v1_detached_signature=v1sig,
            owner_policy=owner,
            **pins,explicit_offline_preproduction_only=True,
        )
    except BaseException:
        _deny()


def _verify_dir(
    *,folder:Path,owner:OriginalV10SignedFeedOwnerPolicy,
    pins:dict[str,Any],
)->dict[str,Any]:
    _owner_dir(folder)
    if {p.name for p in folder.iterdir()}!=set(_FILES):
        _deny()
    raw=[_read_private(folder/n,lim) for n,lim in zip(_FILES,_MAX)]
    return _verify_pair(v1=raw[0],v1sig=raw[1],
                        v2=raw[2],v2sig=raw[3],owner=owner,pins=pins)


def _read_current(
    *,feed:Path,owner:OriginalV10SignedFeedOwnerPolicy,
    pins:dict[str,Any]|None,
)->dict[str,Any]|None:
    path=feed/_CURRENT
    if not path.exists() and not path.is_symlink():
        if list(feed.iterdir()):
            _deny()
        return None
    raw=_read_private(path,_POINTER_MAX)
    try:
        obj=_json_strict(raw)
        if (
            type(obj) is not dict
            or set(obj)!={"schema","version","sequence","release_dir",
                           "manifest_sha256","signature_sha256",
                           "link_sha256","link_signature_sha256"}
            or obj.get("schema")!=_POINTER_SCHEMA
            or type(obj.get("sequence")) is not int
            or not 1<=obj["sequence"]<=2**63-1
            or type(obj.get("version")) is not str
            or type(obj.get("release_dir")) is not str
            or _NAME.fullmatch(obj["release_dir"]) is None
            or obj["release_dir"]!=f"release-{obj['sequence']}-{obj['version']}"
            or any(
                type(obj[k]) is not str or _SHA.fullmatch(obj[k]) is None
                for k in (
                    "manifest_sha256","signature_sha256",
                    "link_sha256","link_signature_sha256",
                )
            )
            or json.dumps(obj,sort_keys=True,separators=(",",":")).encode()!=raw
        ):
            _deny()
        all_rows=[]
        for entry in feed.iterdir():
            if entry.name==_CURRENT:
                continue
            if entry.is_symlink() or _NAME.fullmatch(entry.name) is None:
                _deny()
            _owner_dir(entry)
            all_rows.append((int(_NAME.fullmatch(entry.name).group(1)),entry))
        if not all_rows or max(x for x,_ in all_rows)!=obj["sequence"]:
            _deny()
        folder=feed/obj["release_dir"]
        current_owner=owner
        if pins is None:
            # Writer advance: independently authenticate PREVIOUS
            # immutable signature under owner root, without forcing a
            # new source SHA/OCI leaf onto a valid earlier release.
            # The old signed bytes supply readback comparison pins;
            # they become trusted only AFTER both signatures pass.
            previous_link=_json_strict(_read_private(
                folder/_FILES[2],_MAX[2],
            ))
            pins={
                "independently_pinned_source_commit":
                    previous_link.get("source_commit"),
                "independently_pinned_archive_sha256":
                    previous_link.get("original_archive_sha256"),
                "independently_pinned_local_oci_leaf_sha256":
                    previous_link.get("original_archive_primary_oci_leaf_sha256"),
                "independently_pinned_original_store_id_sha256":
                    previous_link.get("original_image_store_id_sha256"),
                "independently_pinned_rootfs_diffids":
                    previous_link.get("original_rootfs_diffids"),
            }
            current_owner=OriginalV10SignedFeedOwnerPolicy(
                public_ed25519_key=owner.public_ed25519_key,
                source_repository=owner.source_repository,
                image_repository=owner.image_repository,
                channel=owner.channel,sequence_floor=0,
            )
        evidence=_verify_dir(folder=folder,owner=current_owner,pins=pins)
        raw2=[_read_private(folder/n,lim) for n,lim in zip(_FILES,_MAX)]
        if any(
            hashlib.sha256(raw2[i]).hexdigest()!=obj[field]
            for i,field in enumerate((
                "manifest_sha256","signature_sha256","link_sha256",
                "link_signature_sha256",
            ))
        ):
            _deny()
        if (
            evidence["release_sequence"]!=obj["sequence"]
            or evidence["release_version"]!=obj["version"]
        ):
            _deny()
        return obj
    except BaseException:
        _deny()


def verify_v10_private_dual_signed_distribution(
    *,private_root:Path,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    independently_pinned_source_commit:str,
    independently_pinned_archive_sha256:str,
    independently_pinned_local_oci_leaf_sha256:str,
    independently_pinned_original_store_id_sha256:str,
    independently_pinned_rootfs_diffids:list[str],
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    if explicit_offline_preproduction_only is not True:
        _deny()
    try:
        _require_root(private_root)
        if not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy):
            _deny()
        feed=private_root/owner_policy.channel
        _owner_dir(feed)
        pins={
            "independently_pinned_source_commit":
                independently_pinned_source_commit,
            "independently_pinned_archive_sha256":
                independently_pinned_archive_sha256,
            "independently_pinned_local_oci_leaf_sha256":
                independently_pinned_local_oci_leaf_sha256,
            "independently_pinned_original_store_id_sha256":
                independently_pinned_original_store_id_sha256,
            "independently_pinned_rootfs_diffids":
                independently_pinned_rootfs_diffids,
        }
        pointer=_read_current(feed=feed,owner=owner_policy,pins=pins)
        if pointer is None:
            _deny()
        reviewed=_verify_dir(
            folder=feed/pointer["release_dir"],owner=owner_policy,pins=pins,
        )
        return {
            **reviewed,
            "private_v10_atomic_dual_signature_bundle_committed":True,
            "local_monotonic_pointer_and_four_signed_files_verified":True,
            "remote_image_was_published_or_pulled":False,
            "github_v9_release_feed_changed":False,
            "actual_GHCR_publisher_identity_proven":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


def publish_v10_private_dual_signed_distribution(
    *,private_root:Path,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    pre_signed_v1_manifest:bytes,
    pre_signed_v1_signature:bytes,
    pre_signed_v2_link:bytes,
    pre_signed_v2_signature:bytes,
    independently_pinned_source_commit:str,
    independently_pinned_archive_sha256:str,
    independently_pinned_local_oci_leaf_sha256:str,
    independently_pinned_original_store_id_sha256:str,
    independently_pinned_rootfs_diffids:list[str],
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """No private signer accepted. Four already-signed files, ONE atomic dir.

    Exactly one local writer owns the lock. Production requires external
    anti-rollback witness before a real cutover, not this local pointer.
    """
    fd=-1
    try:
        if explicit_offline_preproduction_only is not True:
            _deny()
        _require_root(private_root)
        if not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy):
            _deny()
        pins={
            "independently_pinned_source_commit":
                independently_pinned_source_commit,
            "independently_pinned_archive_sha256":
                independently_pinned_archive_sha256,
            "independently_pinned_local_oci_leaf_sha256":
                independently_pinned_local_oci_leaf_sha256,
            "independently_pinned_original_store_id_sha256":
                independently_pinned_original_store_id_sha256,
            "independently_pinned_rootfs_diffids":
                independently_pinned_rootfs_diffids,
        }
        signed=_verify_pair(
            v1=pre_signed_v1_manifest,v1sig=pre_signed_v1_signature,
            v2=pre_signed_v2_link,v2sig=pre_signed_v2_signature,
            owner=owner_policy,pins=pins,
        )
        fd=os.open(private_root/_LOCK,
                   os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        info=os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o600
            or info.st_nlink!=1
        ):
            _deny()
        fcntl.flock(fd,fcntl.LOCK_EX)
        _require_root(private_root)
        feed=private_root/owner_policy.channel
        if not feed.exists() and not feed.is_symlink():
            os.mkdir(feed,0o700)
            _sync(private_root)
        _owner_dir(feed)
        previous=_read_current(feed=feed,owner=owner_policy,pins=None)
        if previous is not None and (
            signed["release_sequence"]<=previous["sequence"]
            or not _ordered_version(signed["release_version"])>
                _ordered_version(previous["version"])
        ):
            _deny()
        name=f"release-{signed['release_sequence']}-{signed['release_version']}"
        if _NAME.fullmatch(name) is None or (feed/name).exists():
            _deny()
        pending=feed/(".pending-"+secrets.token_hex(16))
        os.mkdir(pending,0o700)
        try:
            for filename,data,limit in zip(
                _FILES,(
                    pre_signed_v1_manifest,pre_signed_v1_signature,
                    pre_signed_v2_link,pre_signed_v2_signature,
                ),_MAX,
            ):
                _write_once(pending/filename,data,limit)
            _sync(pending)
            os.rename(pending,feed/name)
            _sync(feed)
        except BaseException:
            _deny()
        pointer={
            "schema":_POINTER_SCHEMA,
            "version":signed["release_version"],
            "sequence":signed["release_sequence"],
            "release_dir":name,
            "manifest_sha256":hashlib.sha256(pre_signed_v1_manifest).hexdigest(),
            "signature_sha256":hashlib.sha256(pre_signed_v1_signature).hexdigest(),
            "link_sha256":hashlib.sha256(pre_signed_v2_link).hexdigest(),
            "link_signature_sha256":
                hashlib.sha256(pre_signed_v2_signature).hexdigest(),
        }
        raw=json.dumps(
            pointer,sort_keys=True,separators=(",",":"),
        ).encode("ascii")
        tmp=feed/(".pending-"+secrets.token_hex(16))
        _write_once(tmp,raw,_POINTER_MAX)
        os.replace(tmp,feed/_CURRENT)
        _sync(feed)
        record=verify_v10_private_dual_signed_distribution(
            private_root=private_root,owner_policy=owner_policy,
            **pins,explicit_offline_preproduction_only=True,
        )
        if (
            record["release_sequence"]!=signed["release_sequence"]
            or record["signed_registry_top_immutable_image_ref"]!=
                signed["signed_registry_top_immutable_image_ref"]
        ):
            _deny()
        return record
    except BaseException:
        _deny()
    finally:
        if fd>=0:
            try: fcntl.flock(fd,fcntl.LOCK_UN)
            finally: os.close(fd)


__all__=(
    "V10PrivateDualDistributionDenied",
    "publish_v10_private_dual_signed_distribution",
    "verify_v10_private_dual_signed_distribution",
)
