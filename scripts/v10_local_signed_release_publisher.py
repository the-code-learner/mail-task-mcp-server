"""Independent v10 release metadata: actual offline local Ed25519 publisher.

Writes an immutable, signed and byte-backed release manifest into a private
local staging feed, using a locked monotonic current pointer and crash-safe
same-filesystem rename. No network, GitHub Release, OCI registry, Portainer,
Docker, daemon, SMTP, live v9 paths or auto-update is ever accessed.

Caller owns the private signer (ideally a signing process/HSM adapter) and
a separately pinned public trust anchor. This writer NEVER loads a signing
key from a repository, env, file, plugin or MCP request. It cannot certify
an upstream OCI build, nor make currently nondeployable v10 production ready.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
    verify_original_v10_independent_signed_release,
)
from v10_operator_signed_staging_preview import _verified_archive

_SHA1=re.compile(r"[0-9a-f]{40}\Z")
_SHA256=re.compile(r"[0-9a-f]{64}\Z")
_NAME=re.compile(r"release-([1-9][0-9]{0,18})-(v10\.[0-9]+\.[0-9]+(?:-beta\.[0-9]+)?)\Z")
_CURRENT="current.json"
_MANIFEST="manifest.json"
_SIG="manifest.ed25519"
_LOCK=".independent-v10-offline-release.lock"
_POINTER_SCHEMA="postmaster.v10.offline-signed-feed-current.v1"
_MAX_POINTER=2048


class V10OfflineReleasePublishDenied(RuntimeError):
    """Fixed redacted denial, deliberately excluding names, secrets and paths."""


def _deny()->None:
    raise V10OfflineReleasePublishDenied(
        "independent v10 offline release publication refused; no deployment"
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
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_bytes(path:Path,max_bytes:int)->bytes:
    if path.is_symlink() or path.resolve(strict=True)!=path:
        _deny()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        if (
            not stat.S_ISREG(a.st_mode) or a.st_uid!=os.geteuid()
            or stat.S_IMODE(a.st_mode)!=0o600 or a.st_nlink!=1
            or not 1<=a.st_size<=max_bytes
        ):
            _deny()
        raw=b""
        while len(raw)<=max_bytes:
            chunk=os.read(fd,min(4096,max_bytes+1-len(raw)))
            if not chunk:
                break
            raw+=chunk
        b=os.fstat(fd)
        c=path.lstat()
        fields=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_uid,
                         x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if fields(a)!=fields(b) or fields(a)!=fields(c) or len(raw)!=a.st_size:
            _deny()
        return raw
    finally:
        os.close(fd)


def _write_once(path:Path,body:bytes)->None:
    if type(body) is not bytes or not 1<=len(body)<=4096:
        _deny()
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as out:
            out.write(body)
            out.flush()
            os.fsync(out.fileno())
    finally:
        os.close(fd)


def _unique_pairs(pairs:list[tuple[str,Any]])->dict:
    result={}
    for k,v in pairs:
        if k in result:
            _deny()
        result[k]=v
    return result


def _read_pointer(feed:Path,owner:OriginalV10SignedFeedOwnerPolicy)->dict|None:
    path=feed/_CURRENT
    if not path.exists() and not path.is_symlink():
        # A release directory without a current pointer means the first
        # publisher crashed after rename; quarantine, never auto-retry.
        if list(feed.iterdir()):
            _deny()
        return None
    raw=_private_bytes(path,_MAX_POINTER)
    try:
        obj=json.loads(raw.decode("ascii"),object_pairs_hook=_unique_pairs)
        if (
            type(obj) is not dict
            or set(obj)!={"schema","version","sequence","release_dir",
                           "manifest_sha256","signature_sha256"}
            or obj["schema"]!=_POINTER_SCHEMA
            or type(obj["sequence"]) is not int
            or not 1<=obj["sequence"]<=2**63-1
            or type(obj["release_dir"]) is not str
            or _NAME.fullmatch(obj["release_dir"]) is None
            or obj["release_dir"]!=f"release-{obj['sequence']}-{obj['version']}"
            or any(
                type(obj[k]) is not str or _SHA256.fullmatch(obj[k]) is None
                for k in ("manifest_sha256","signature_sha256")
            )
            or json.dumps(obj,sort_keys=True,separators=(",",":")).encode()!=raw
        ):
            _deny()
        # A private directory must not contain interrupted / orphaned
        # transactions. Prior immutable releases are retained; every one
        # must be signed and current must point to the highest sequence.
        releases=[]
        for entry in feed.iterdir():
            if entry.name==_CURRENT:
                continue
            if entry.is_symlink() or _NAME.fullmatch(entry.name) is None:
                _deny()
            _owner_dir(entry)
            releases.append((int(_NAME.fullmatch(entry.name).group(1)),entry))
        if not releases or max(i for i,_ in releases)!=obj["sequence"]:
            _deny()
        current=feed/obj["release_dir"]
        _owner_dir(current)
        if {p.name for p in current.iterdir()}!={_MANIFEST,_SIG}:
            _deny()
        manifest=_private_bytes(current/_MANIFEST,4096)
        signature=_private_bytes(current/_SIG,64)
        if (
            hashlib.sha256(manifest).hexdigest()!=obj["manifest_sha256"]
            or hashlib.sha256(signature).hexdigest()!=obj["signature_sha256"]
        ):
            _deny()
        prior=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=owner.public_ed25519_key,
            source_repository=owner.source_repository,
            image_repository=owner.image_repository,
            channel=owner.channel,
            sequence_floor=0,
        )
        verified=verify_original_v10_independent_signed_release(
            manifest_bytes=manifest,detached_signature=signature,
            owner_policy=prior,explicit_offline_verification=True,
        )
        if (
            verified["release_sequence"]!=obj["sequence"]
            or verified["release_version"]!=obj["version"]
        ):
            _deny()
        return obj
    except (OSError,ValueError,TypeError,KeyError,UnicodeError):
        _deny()


def _publish_locked(
    *,root:Path,owner:OriginalV10SignedFeedOwnerPolicy,
    signer:Ed25519PrivateKey,source_commit:str,version:str,sequence:int,
    oci_manifest_sha256:str,archive_path:Path,archive_sha256:str,
)->dict[str,Any]:
    feed=root/owner.channel
    if not feed.exists() and not feed.is_symlink():
        os.mkdir(feed,0o700)
        _sync(root)
    _owner_dir(feed)
    previous=_read_pointer(feed,owner)
    last_seq=previous["sequence"] if previous is not None else 0
    last_ver=previous["version"] if previous is not None else None
    if (
        type(sequence) is not int
        or sequence<=max(last_seq,owner.sequence_floor)
        or type(oci_manifest_sha256) is not str
        or _SHA256.fullmatch(oci_manifest_sha256) is None
        or type(source_commit) is not str
        or _SHA1.fullmatch(source_commit) is None
        or type(archive_sha256) is not str
        or _SHA256.fullmatch(archive_sha256) is None
        or not isinstance(signer,Ed25519PrivateKey)
        or not isinstance(owner,OriginalV10SignedFeedOwnerPolicy)
    ):
        _deny()
    pub=signer.public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw,
    )
    if not hmac.compare_digest(pub,owner.public_ed25519_key):
        _deny()
    # Read actual physical archive bytes rather than signing a claimed hash.
    archive_digest=_verified_archive(archive_path,archive_sha256)
    body=make_original_v10_canonical_manifest_for_offline_fixtures(
        version=version,channel=owner.channel,
        source_commit=source_commit,sequence=sequence,
        image_repository=owner.image_repository,
        oci_sha256=oci_manifest_sha256,archive_sha256=archive_digest,
    )
    signature=signer.sign(body)
    prior_version=last_ver if last_ver is not None else owner.previous_version
    if last_ver is not None and owner.previous_version is not None:
        # Owner policy must advance from at least the durable current
        # version, never silently supply an incompatible clock/version.
        from postmaster.core_v10_signed_release_feed import _ordered_version
        if _ordered_version(owner.previous_version)>_ordered_version(prior_version):
            prior_version=owner.previous_version
    policy=OriginalV10SignedFeedOwnerPolicy(
        public_ed25519_key=owner.public_ed25519_key,
        source_repository=owner.source_repository,
        image_repository=owner.image_repository,
        channel=owner.channel,previous_version=prior_version,
        sequence_floor=max(last_seq,owner.sequence_floor),
    )
    verified=verify_original_v10_independent_signed_release(
        manifest_bytes=body,detached_signature=signature,
        owner_policy=policy,explicit_offline_verification=True,
    )
    if (
        verified["archive_sha256"]!=archive_digest
        or verified["image_ref"]!=owner.image_repository+"@sha256:"+oci_manifest_sha256
        or verified["production_ready"] is not False
        or verified["live_cutover_authorized"] is not False
    ):
        _deny()
    dirname=f"release-{sequence}-{version}"
    destination=feed/dirname
    if destination.exists() or destination.is_symlink():
        _deny()
    pending=feed/(".pending-"+secrets.token_hex(16))
    os.mkdir(pending,0o700)
    try:
        _write_once(pending/_MANIFEST,body)
        _write_once(pending/_SIG,signature)
        _sync(pending)
        os.rename(pending,destination)
        _sync(feed)
    except BaseException:
        # A crash can leave a named .pending dir: next call will refuse
        # until operator reviews it. Never replay a partial publish.
        _deny()
    pointer={
        "schema":_POINTER_SCHEMA,
        "version":version,"sequence":sequence,
        "release_dir":dirname,
        "manifest_sha256":hashlib.sha256(body).hexdigest(),
        "signature_sha256":hashlib.sha256(signature).hexdigest(),
    }
    raw=json.dumps(pointer,sort_keys=True,separators=(",",":")).encode("ascii")
    temp=feed/(".pending-"+secrets.token_hex(16))
    _write_once(temp,raw)
    os.replace(temp,feed/_CURRENT)
    _sync(feed)
    # Mandatory full independent readback after publication.
    got=_read_pointer(feed,owner)
    if got!=pointer:
        _deny()
    return {
        "kind":"postmaster.v10.preproduction.independent-local-signed-feed-publisher.v1",
        "channel":owner.channel,
        "version":version,
        "sequence":sequence,
        "source_commit":source_commit,
        "archive_sha256":archive_digest,
        "immutable_image_ref":verified["image_ref"],
        "manifest_sha256":pointer["manifest_sha256"],
        "local_signed_manifest_committed":True,
        "local_monotonic_feed_readback_verified":True,
        "remote_oci_registry_published":False,
        "github_v9_release_feed_changed":False,
        "upstream_oci_builder_provenance_verified":False,
        "real_v10_production_release_published":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def publish_v10_local_signed_feed(
    *,private_release_root:Path,owner_policy:OriginalV10SignedFeedOwnerPolicy,
    offline_signer:Ed25519PrivateKey,
    independently_pinned_source_commit:str,version:str,sequence:int,
    pinned_oci_manifest_sha256:str,archive_path:Path,
    independently_pinned_archive_sha256:str,
    operator_offline_signing_opt_in:bool=False,
)->dict[str,Any]:
    """Actually commit a signed local release, without remote publication.

    Operator must separately keep the key outside the repo/Core/Runner.
    Release directory and archive path are distinct private roots.
    """
    if operator_offline_signing_opt_in is not True:
        _deny()
    fd=-1
    try:
        _owner_dir(private_release_root)
        if (
            not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or not isinstance(offline_signer,Ed25519PrivateKey)
            or not isinstance(archive_path,Path)
            or archive_path.is_relative_to(private_release_root)
            or private_release_root.is_relative_to(archive_path.parent)
        ):
            _deny()
        lock=private_release_root/_LOCK
        fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        m=os.fstat(fd)
        if (
            not stat.S_ISREG(m.st_mode) or m.st_uid!=os.geteuid()
            or stat.S_IMODE(m.st_mode)!=0o600 or m.st_nlink!=1
        ):
            _deny()
        fcntl.flock(fd,fcntl.LOCK_EX)
        _owner_dir(private_release_root)
        return _publish_locked(
            root=private_release_root,owner=owner_policy,
            signer=offline_signer,
            source_commit=independently_pinned_source_commit,
            version=version,sequence=sequence,
            oci_manifest_sha256=pinned_oci_manifest_sha256,
            archive_path=archive_path,
            archive_sha256=independently_pinned_archive_sha256,
        )
    except Exception:
        _deny()
    finally:
        if fd>=0:
            try:
                fcntl.flock(fd,fcntl.LOCK_UN)
            finally:
                os.close(fd)



def verify_v10_local_signed_feed_for_staging(
    *,private_release_root:Path,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    independently_pinned_source_commit:str,
    archive_path:Path,independently_pinned_archive_sha256:str,
)->dict[str,Any]:
    """Independently verify the local publisher's committed output.

    Not a publisher: NO private signing key, Docker registry, GitHub Release,
    plugin install, v9 source mount, SMTP delivery or activation capability.
    This is the intended future offline installer *input*, never its consent.
    """
    try:
        _owner_dir(private_release_root)
        if (
            not isinstance(owner_policy,OriginalV10SignedFeedOwnerPolicy)
            or type(independently_pinned_source_commit) is not str
            or _SHA1.fullmatch(independently_pinned_source_commit) is None
            or type(independently_pinned_archive_sha256) is not str
            or _SHA256.fullmatch(independently_pinned_archive_sha256) is None
            or not isinstance(archive_path,Path)
            or archive_path.is_relative_to(private_release_root)
            or private_release_root.is_relative_to(archive_path.parent)
        ):
            _deny()
        feed=private_release_root/owner_policy.channel
        _owner_dir(feed)
        pointer=_read_pointer(feed,owner_policy)
        if pointer is None:
            _deny()
        target=feed/pointer["release_dir"]
        manifest=_private_bytes(target/_MANIFEST,4096)
        signature=_private_bytes(target/_SIG,64)
        # Re-evaluate the *caller's* independently selected monotonic floor
        # and prior-version policy, not just the published ledger's history.
        metadata=verify_original_v10_independent_signed_release(
            manifest_bytes=manifest,detached_signature=signature,
            owner_policy=owner_policy,explicit_offline_verification=True,
        )
        expected_archive=_verified_archive(
            archive_path,independently_pinned_archive_sha256,
        )
        if (
            not hmac.compare_digest(
                metadata["source_commit"],independently_pinned_source_commit
            )
            or not hmac.compare_digest(metadata["archive_sha256"],expected_archive)
            or metadata["release_sequence"]!=pointer["sequence"]
            or metadata["release_version"]!=pointer["version"]
            or metadata["detached_ed25519_verified"] is not True
            or metadata["production_ready"] is not False
            or metadata["live_cutover_authorized"] is not False
            or metadata["operator_migration_required"] is not True
        ):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.independent-local-signed-feed-readback.v1",
            "source_commit":metadata["source_commit"],
            "release_version":metadata["release_version"],
            "release_sequence":metadata["release_sequence"],
            "immutable_image_ref":metadata["image_ref"],
            "archive_sha256":expected_archive,
            "trusted_public_ed25519_verified":True,
            "local_publisher_monotonic_pointer_verified":True,
            "current_archive_physical_bytes_verified":True,
            "external_source_commit_anchor_verified":True,
            "host_operator_approval_verified":False,
            "operator_host_writers_fenced":False,
            "original_v9_data_code_migrated":False,
            "registry_image_publisher_provenance_verified":False,
            "real_v10_production_release_published":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except Exception:
        _deny()
