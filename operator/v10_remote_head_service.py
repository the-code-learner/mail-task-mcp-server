#!/usr/bin/env python3
"""Independent v10 monotonic HEAD authority process entrypoint (PREPRODUCTION).

Explicit operator-run service separate from BOTH Postmaster Core and v9
source, with its own 0700 storage root, Ed25519 signing key, pinned public
trust anchor and confidential token. Loopback by default; explicitly
scoped RFC1918 TLS preproduction listener is available to the operator.
An independent security and rollback domain must be provisioned separately.
Never publish an OCI image, change Portainer, send mail or run a plugin.

There is NO default daemon auto-start, no environment token/key, no guest
path selection, no permissive client cert policy and no automatic restart.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import sys
import threading
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from v10_remote_monotonic_head_authority import (
    V10RemoteMonotonicAuthority,V10RemoteMonotonicHTTPServer,_private_ipv4,
)

_HEX=re.compile(r"[0-9a-f]{64}\Z")
_KIND="postmaster.v10.preproduction.independent-authority-host-only-cli.v1"


class V10IndependentAuthorityCLIDenied(PermissionError):
    """Fixed diagnostic. Never prints key filenames, paths or private bytes."""


def _deny()->None:
    raise V10IndependentAuthorityCLIDenied(
        "independent v10 operator authority service refused"
    )


def _read_private(path:Path,*,max_bytes:int)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or not path.is_file()
        or max_bytes<1 or max_bytes>32*1024
        or path.parent.is_symlink()
        or path.parent.resolve(strict=True)!=path.parent
    ):
        _deny()
    fd=-1
    try:
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        pre=os.fstat(fd)
        if (
            not stat.S_ISREG(pre.st_mode)
            or pre.st_uid!=os.geteuid()
            or stat.S_IMODE(pre.st_mode) not in (0o600,0o400)
            or pre.st_nlink!=1
            or not 1<=pre.st_size<=max_bytes
        ):
            _deny()
        data=os.read(fd,max_bytes+1)
        post=os.fstat(fd)
        if (
            len(data)!=pre.st_size
            or (pre.st_dev,pre.st_ino,pre.st_size,pre.st_mtime_ns)!=(
                post.st_dev,post.st_ino,post.st_size,post.st_mtime_ns
            )
        ):
            _deny()
        return data
    except BaseException:
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _signer(data:bytes)->Ed25519PrivateKey:
    try:
        if len(data)==32:
            return Ed25519PrivateKey.from_private_bytes(data)
        key=serialization.load_pem_private_key(data,password=None)
        if not isinstance(key,Ed25519PrivateKey):
            _deny()
        return key
    except BaseException:
        _deny()


def _run(argv:list[str])->int:
    parser=argparse.ArgumentParser(
        description="preproduction independent nonroot v10 signed HEAD service",
    )
    parser.add_argument("--private-authority-root",type=Path,required=True)
    parser.add_argument("--signer-private-key",type=Path,required=True)
    parser.add_argument("--pinned-public-key",type=Path,required=True)
    parser.add_argument("--operator-token-file",type=Path,required=True)
    parser.add_argument("--tls-server-cert",type=Path,required=True)
    parser.add_argument("--tls-private-key",type=Path,required=True)
    parser.add_argument("--explicit-development-opt-in",action="store_true")
    parser.add_argument("--explicit-private-network-preproduction",action="store_true")
    parser.add_argument("--bind-private-ip")
    parser.add_argument("--bind-port",type=int)
    parser.add_argument("--allowed-stream")
    args=parser.parse_args(argv)
    if (
        not args.explicit_development_opt_in
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
    ):
        _deny()

    private=args.explicit_private_network_preproduction
    if private:
        if (not _private_ipv4(args.bind_private_ip)
            or type(args.bind_port) is not int or not 1024<=args.bind_port<=65535
            or type(args.allowed_stream) is not str or _HEX.fullmatch(args.allowed_stream) is None):
            _deny()
    elif any(x is not None for x in (args.bind_private_ip,args.bind_port,args.allowed_stream)):
        _deny()

    # Keys must be in separately operator-provisioned owner-only files.
    signer=_signer(_read_private(args.signer_private_key,max_bytes=16*1024))
    trust=_read_private(args.pinned_public_key,max_bytes=32)
    if len(trust)!=32 or not hmac.compare_digest(
        trust,signer.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        ),
    ):
        _deny()
    token=_read_private(args.operator_token_file,max_bytes=65)
    if token.endswith(b"\n"):
        token=token[:-1]
    try:
        token_str=token.decode("ascii")
    except UnicodeError:
        _deny()
    if _HEX.fullmatch(token_str) is None:
        _deny()
    # Protect the server TLS PEM bytes and ensure the private key is
    # never silently read from environment/relative paths.
    _read_private(args.tls_server_cert,max_bytes=16*1024)
    _read_private(args.tls_private_key,max_bytes=16*1024)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version=ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(
        str(args.tls_server_cert),str(args.tls_private_key),
    )
    authority=V10RemoteMonotonicAuthority(
        directory=args.private_authority_root,
        signer=signer,operator_token=token_str,
    )
    server=V10RemoteMonotonicHTTPServer(
        authority=authority,tls=tls,operator_token=token_str,
        bind_host=args.bind_private_ip if private else "127.0.0.1",
        bind_port=args.bind_port if private else 0,
        allowed_stream=args.allowed_stream if private else None,
        explicit_private_network_preproduction=private,
    )
    def request_shutdown(*_unused):
        # BaseServer.shutdown() must execute outside serve_forever thread.
        # This is only this separate authority process, never Core/Runner.
        threading.Thread(
            target=server.shutdown,daemon=True,
        ).start()
    signal.signal(signal.SIGTERM,request_shutdown)
    signal.signal(signal.SIGINT,request_shutdown)
    try:
        print(json.dumps({
            "kind":_KIND,"status":"private_network_tls_ready" if private else "loopback_tls_ready",
            **({"private_network_port":server.server_address[1],
                "single_stream_network_scope_enforced":True} if private else
                {"loopback_port":server.server_address[1]}),
            "independent_authority_process_pid":os.getpid(),
            "private_signer_not_exposed":True,
            "original_v9_data_code_access_enabled":False,
            "operator_host_cutover_authorized":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        },sort_keys=True,separators=(",",":")),flush=True)
        server.serve_forever(poll_interval=0.1)
        return 0
    finally:
        server.server_close()


def main(argv:list[str]|None=None)->int:
    try:
        return _run(sys.argv[1:] if argv is None else argv)
    except BaseException:
        print("independent v10 operator authority service refused",
              file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())
