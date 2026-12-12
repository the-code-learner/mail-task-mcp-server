#!/usr/bin/env python3
"""Offline operator-only local v10 publisher/reader CLI, never auto-deploy.

Use an independent host-provisioned 0600 PEM Ed25519 private key for local
publication; a SEPARATE 0600 raw 32-byte public trust anchor is mandatory.
The private signer is never accepted in 'verify' mode or from an environment
variable, MCP/HTTP request, CI secret, GitHub Release or Docker runtime.

Only local private files are accessed. No OCI registry, Portainer, v9 volume,
live SMTP/IMAP, cloud token, network request, plugin install or cutover.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from postmaster.core_v10_signed_release_feed import OriginalV10SignedFeedOwnerPolicy
from v10_local_signed_release_publisher import (
    publish_v10_local_signed_feed,
    verify_v10_local_signed_feed_for_staging,
)


class V10OfflineReleaseCLIDenied(RuntimeError):
    """Fixed redacted output; never echo signer, original files or tokens."""


def _deny()->None:
    raise V10OfflineReleaseCLIDenied(
        "independent v10 operator offline release CLI refused; no deployment"
    )


def _owner_file(path:Path,max_bytes:int)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or path.parent.is_symlink()
        or path.resolve(strict=True)!=path
        or path.parent.resolve(strict=True)!=path.parent
    ):
        _deny()
    fd=-1
    try:
        folder=path.parent.lstat()
        if (
            not stat.S_ISDIR(folder.st_mode)
            or folder.st_uid!=os.geteuid()
            or stat.S_IMODE(folder.st_mode)!=0o700
        ):
            _deny()
        before=path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid!=os.geteuid()
            or stat.S_IMODE(before.st_mode)!=0o600
            or before.st_nlink!=1
            or not 1<=before.st_size<=max_bytes
        ):
            _deny()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        opened=os.fstat(fd)
        identity=lambda s:(
            s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,
            s.st_size,s.st_ctime_ns,s.st_mtime_ns,
        )
        if identity(opened)!=identity(before):
            _deny()
        result=os.read(fd,max_bytes+1)
        if (
            len(result)!=before.st_size
            or identity(os.fstat(fd))!=identity(before)
            or identity(path.lstat())!=identity(before)
        ):
            _deny()
        return result
    except (OSError,ValueError,TypeError):
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def run_offline_release_cli(argv:list[str])->dict:
    if (
        os.name!="posix" or os.geteuid()==0
        or not isinstance(argv,list)
        or any(type(a) is not str for a in argv)
    ):
        _deny()
    parser=argparse.ArgumentParser(
        description="Operator-only, PRIVATE LOCAL signed v10 release; no live deployment"
    )
    parser.add_argument("--action",choices=("publish","verify"),required=True)
    parser.add_argument("--release-root",type=Path,required=True)
    parser.add_argument("--trusted-public-file",type=Path,required=True)
    parser.add_argument("--signer-private-pem",type=Path)
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--archive-sha256",required=True)
    parser.add_argument("--image-repository",required=True)
    parser.add_argument("--oci-manifest-sha256")
    parser.add_argument("--source-commit",required=True)
    parser.add_argument("--channel",choices=("stable","beta"),required=True)
    parser.add_argument("--version")
    parser.add_argument("--sequence",type=int)
    parser.add_argument("--sequence-floor",type=int,default=0)
    parser.add_argument("--previous-version")
    parser.add_argument("--explicit-offline-sign",action="store_true")
    try:
        args=parser.parse_args(argv)
        if (
            not args.release_root.is_absolute()
            or not args.archive.is_absolute()
            or not args.trusted_public_file.is_absolute()
            or args.trusted_public_file.is_relative_to(args.release_root)
            or args.trusted_public_file==args.archive
        ):
            _deny()
        public=_owner_file(args.trusted_public_file,32)
        if len(public)!=32:
            _deny()
        policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=public,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=args.image_repository,
            channel=args.channel,
            sequence_floor=args.sequence_floor,
            previous_version=args.previous_version,
        )
        if args.action=="publish":
            if (
                args.signer_private_pem is None
                or not args.signer_private_pem.is_absolute()
                or args.signer_private_pem.is_relative_to(args.release_root)
                or args.signer_private_pem==args.trusted_public_file
                or args.signer_private_pem==args.archive
                or args.version is None or args.sequence is None
                or args.oci_manifest_sha256 is None
                or args.explicit_offline_sign is not True
            ):
                _deny()
            secret=_owner_file(args.signer_private_pem,8192)
            signer=serialization.load_pem_private_key(secret,password=None)
            if not isinstance(signer,Ed25519PrivateKey):
                _deny()
            # The core publisher compares signer and separately provisioned
            # trust anchor before any signature or on-disk release commit.
            return publish_v10_local_signed_feed(
                private_release_root=args.release_root,
                owner_policy=policy,
                offline_signer=signer,
                independently_pinned_source_commit=args.source_commit,
                version=args.version,
                sequence=args.sequence,
                pinned_oci_manifest_sha256=args.oci_manifest_sha256,
                archive_path=args.archive,
                independently_pinned_archive_sha256=args.archive_sha256,
                operator_offline_signing_opt_in=True,
            )
        # Read-only verification never accepts *or opens* a private signer,
        # publish opt-in or another purported image/version/sequence.
        if any((
            args.signer_private_pem is not None,
            args.explicit_offline_sign is True,
            args.version is not None,
            args.sequence is not None,
            args.oci_manifest_sha256 is not None,
        )):
            _deny()
        return verify_v10_local_signed_feed_for_staging(
            private_release_root=args.release_root,
            owner_policy=policy,
            independently_pinned_source_commit=args.source_commit,
            archive_path=args.archive,
            independently_pinned_archive_sha256=args.archive_sha256,
        )
    except Exception:
        _deny()


def main()->int:
    try:
        # Keep stdout intentionally constrained to the redacted receipt:
        # never print key path, PEM/seed/JWKS, original v9 data or mail.
        result=run_offline_release_cli(sys.argv[1:])
        print(json.dumps(result,sort_keys=True,separators=(",",":")))
        return 0
    except V10OfflineReleaseCLIDenied as exc:
        print(str(exc),file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
