"""Operator-only real file-backed trust bootstrap for BOTH v10 install modes.

Read the separately provisioned Ed25519 public key, client bearer token and
pinned TLS CA from distinct private files and construct the trusted HOST
client used by the existing signed Core fresh/upgrade one-entrypoint factory.
All values stay out of MCP/browser/guest/provider/CLI environment variables.
This is ONLY an admission bridge, not a production installer or cutover.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from v10_remote_monotonic_head_client import (
    V10TrustedRemoteHeadClient,
    expected_remote_head_stream_for_host,
)

_SHA=re.compile(r"[0-9a-f]{64}\Z")
_KIND="postmaster.v10.preproduction.trusted-host-remote-head-bootstrap.v1"


class V10OperatorRemoteHeadTrustDenied(PermissionError):
    """Fixed refusal; no paths, credentials, signed HEAD or names disclosed."""


def _deny()->None:
    raise V10OperatorRemoteHeadTrustDenied(
        "independent v10 operator trust bootstrap denied"
    )


def _owner_file(path:Path,*,max_bytes:int)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or not path.parent.is_absolute() or path.parent.is_symlink()
        or not path.parent.is_dir()
        or path.is_symlink() or not path.is_file()
        or path.parent.resolve(strict=True)!=path.parent
        or max_bytes<1 or max_bytes>32768
    ):
        _deny()
    parent=path.parent.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid!=os.geteuid()
        or stat.S_IMODE(parent.st_mode)!=0o700
    ):
        _deny()
    fd=-1
    try:
        fd=os.open(str(path),os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
        st=os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid!=os.geteuid()
            or stat.S_IMODE(st.st_mode) not in (0o600,0o400)
            or st.st_nlink!=1
            or not 1<=st.st_size<=max_bytes
        ):
            _deny()
        raw=os.read(fd,max_bytes+1)
        after=os.fstat(fd)
        if (
            len(raw)!=st.st_size
            or (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)!=(
                after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns
            )
            or path.lstat().st_ino!=st.st_ino
        ):
            _deny()
        return raw
    except BaseException:
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def build_original_v10_operator_trusted_remote_client_by_host(
    *,mode:str,verified_private_core_root:Path,
    endpoint_https_url:str,
    operator_token_file:Path,
    pinned_public_key_file:Path,
    pinned_tls_ca_file:Path,
    explicit_development_opt_in:bool=False,
)->V10TrustedRemoteHeadClient:
    """One host trust bootstrap; caller MUST derive private root from install.

    Only the original/fresh Core HOST factory may attach this typed client
    before first writable SQLite. It rechecks stream identity independently,
    so a foreign root/mode/tenant cannot be silently substituted. Returning
    a client is NOT a clean or production-ready host/startup receipt.
    """
    try:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()!=65532
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or mode not in ("fresh","upgrade") or type(mode) is not str
            or not isinstance(verified_private_core_root,Path)
            or not verified_private_core_root.is_absolute()
            or verified_private_core_root.is_symlink()
            or (
                mode=="upgrade" and (
                    not verified_private_core_root.exists()
                    or not verified_private_core_root.is_dir()
                )
            )
            or (
                mode=="fresh" and verified_private_core_root.exists()
                and not verified_private_core_root.is_dir()
            )
        ):
            _deny()
        # A first-install fresh Core must be absent, while an explicitly
        # recovered fresh generation already has a trusted private root.
        # The remote signed generation discriminates before SQLite opens.
        anchor=(verified_private_core_root if mode=="upgrade"
                else verified_private_core_root.parent)
        if (
            anchor.is_symlink() or not anchor.is_dir()
            or anchor.resolve(strict=True)!=anchor
        ):
            _deny()
        owner=anchor.lstat()
        if (
            not stat.S_ISDIR(owner.st_mode)
            or owner.st_uid!=os.geteuid()
            or stat.S_IMODE(owner.st_mode)!=0o700
        ):
            _deny()
        roots=(
            operator_token_file,pinned_public_key_file,pinned_tls_ca_file,
        )
        if (
            len(set(roots))!=3
            or len({p.resolve(strict=True) for p in roots})!=3
            or any(p==verified_private_core_root or
                   verified_private_core_root in p.parents
                   for p in roots)
        ):
            _deny()
        token_bytes=_owner_file(operator_token_file,max_bytes=65)
        if token_bytes.endswith(b"\n"):
            token_bytes=token_bytes[:-1]
        token=token_bytes.decode("ascii")
        if _SHA.fullmatch(token) is None:
            _deny()
        raw_public=_owner_file(pinned_public_key_file,max_bytes=32)
        if len(raw_public)!=32:
            _deny()
        public=Ed25519PublicKey.from_public_bytes(raw_public)
        ca_bytes=_owner_file(pinned_tls_ca_file,max_bytes=32768)
        if not (
            ca_bytes.startswith(b"-----BEGIN CERTIFICATE-----\n")
            and ca_bytes.rstrip().endswith(b"-----END CERTIFICATE-----")
        ):
            _deny()
        client=V10TrustedRemoteHeadClient(
            url=endpoint_https_url,
            stream=expected_remote_head_stream_for_host(
                mode=mode,private_core_root=verified_private_core_root,
            ),
            operator_token=token,
            trust_public_key=public,
            ca_file=pinned_tls_ca_file,
        )
        if mode=="fresh":
            # Never mistake an already existing source-free native Core
            # private state for an unstarted NEW installation, and never
            # silently create an empty Core after a non-genesis remote
            # witness. The actual Core host still requires the separate
            # exact signed local HEAD and recovery proof before writable
            # SQL on generation >=2. This only enforces state shape.
            gen,head,_=client.read()
            if (
                (not verified_private_core_root.exists()
                 and (gen!=0 or head is not None))
                or (verified_private_core_root.exists()
                    and (gen<1 or head is None))
            ):
                _deny()
        return client
    except BaseException:
        _deny()


def audit_original_v10_host_external_head_before_mutation(
    *,client:V10TrustedRemoteHeadClient,
    original_or_fresh_outside_head:Any,
    expected_private_root:Path,mode:str,
)->dict[str,Any]:
    """Independently reverify the locked LOCAL HEAD and REMOTE signer.

    This call must occur after the host has acquired its actual local 0700
    outside HEAD Linux flock and before opening ANY writable original Core
    SQLite. An HMAC-valid stale local snapshot remains denied by remote.
    """
    try:
        from v10_original_external_head_anchor import OriginalOutsideHostHead
        from v10_fresh_external_head_anchor import FreshOutsideHostHead
        if (
            not isinstance(client,V10TrustedRemoteHeadClient)
            or mode not in ("fresh","upgrade")
            or type(mode) is not str
            or (
                mode=="upgrade" and
                not isinstance(original_or_fresh_outside_head,
                               OriginalOutsideHostHead)
            )
            or (
                mode=="fresh" and
                not isinstance(original_or_fresh_outside_head,
                               FreshOutsideHostHead)
            )
            or not isinstance(expected_private_root,Path)
            or original_or_fresh_outside_head.private_root!=expected_private_root
            or client._stream!=expected_remote_head_stream_for_host(
                mode=mode,private_core_root=expected_private_root,
            )
            or original_or_fresh_outside_head._remote is not client
        ):
            _deny()
        # Checks entire local append HMAC chain, actual kernel lock,
        # exact remote TLS CA, pinned signer and signed fresh nonce.
        original_or_fresh_outside_head._active()
        local=original_or_fresh_outside_head.prior()
        gen,head,checkpoint=client.assert_prior(local)
        return {
            "kind":_KIND,"mode":mode,
            "trusted_external_generation":gen,
            "trusted_external_head_sha256":head,
            "trusted_external_checkpoint_sha256":checkpoint,
            "host_lifetime_FLOCK_and_remote_signer_were_reverified":True,
            "first_party_mutable_Core_SQLite_started":False,
            "original_v9_DATA_or_CODE_mutated":False,
            "automatic_restart_or_effect_replay_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=(
    "V10OperatorRemoteHeadTrustDenied",
    "build_original_v10_operator_trusted_remote_client_by_host",
    "audit_original_v10_host_external_head_before_mutation",
)
