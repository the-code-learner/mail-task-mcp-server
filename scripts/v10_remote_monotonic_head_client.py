"""Trusted HOST-only TLS/Ed25519 v10 remote monotonic HEAD client.

Only an operator-controlled host bootstrap can instantiate this object.
No MCP/HTTP/plugin parameters, Docker socket, SMTP, v9 SQL, automatic retry
or background retry. Signatures cover fresh 256-bit challenges: a replayed
old response, even from a once-valid signer, is rejected.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
from typing import Any
from urllib.parse import urlencode,urlsplit
from urllib.request import build_opener,HTTPSHandler,HTTPRedirectHandler,ProxyHandler,Request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from v10_remote_monotonic_head_authority import _KIND,_HEX,_ZERO,_MAX_GENERATIONS,_bytes,_head,_strict,_private_ipv4


class V10RemoteHeadClientDenied(PermissionError):
    """Fixed refusal; remote DNS, URL, source, key or state never disclosed."""


def _deny()->None:
    raise V10RemoteHeadClientDenied("trusted remote v10 HEAD receipt denied")


class _RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        # Never forward the private bearer or CAS to another URL.
        _deny()


def expected_remote_head_stream_for_host(*,mode:str,private_core_root:Path)->str:
    """Stable mode + private Core installation identity, not a release SHA.

    A future independent operator controller must provision the same root
    identity over every source/image update of this one installation. It is
    never an MCP or guest-chosen tenant, project or plugin handle.
    """
    if (
        mode not in ("fresh","upgrade")
        or not isinstance(private_core_root,Path)
        or not private_core_root.is_absolute()
        or private_core_root.is_symlink()
    ):
        _deny()
    return hashlib.sha256(_bytes({
        "kind":"postmaster.v10.remote.installation-stream.v1",
        "mode":mode,"private_core_root":str(private_core_root),
    })).hexdigest()


class V10TrustedRemoteHeadClient:
    """Remote monotonic CAS is an additional independent host commitment."""

    def __init__(
        self,*,url:str,stream:str,operator_token:str,
        trust_public_key:Ed25519PublicKey,ca_file:Path,
        expected_remote_server_name:str="localhost",
        expected_ca_sha256:str|None=None,
        explicit_private_network_preproduction:bool=False,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or type(stream) is not str or _HEX.fullmatch(stream) is None
            or type(operator_token) is not str
            or _HEX.fullmatch(operator_token) is None
            or not isinstance(trust_public_key,Ed25519PublicKey)
            or not isinstance(ca_file,Path) or not ca_file.is_absolute()
            or ca_file.is_symlink() or not ca_file.is_file()
            or type(expected_remote_server_name) is not str
            or type(url) is not str
        ):
            _deny()
        parsed=urlsplit(url)
        if (
            parsed.scheme!="https" or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path not in ("","/")
            or parsed.hostname!=expected_remote_server_name
            or parsed.port is None or not 1<=parsed.port<=65535
            or parsed.netloc!=f"{expected_remote_server_name}:{parsed.port}"
        ):
            _deny()
        # No implicit change to the localhost-only existing callers.
        # The operator may explicitly pin a literal RFC1918 endpoint and
        # private CA; no DNS, proxy, redirect, public or wildcard address.
        if type(explicit_private_network_preproduction) is not bool:
            _deny()
        if explicit_private_network_preproduction:
            if (not _private_ipv4(expected_remote_server_name)
                or parsed.port<1024
                or type(expected_ca_sha256) is not str
                or _HEX.fullmatch(expected_ca_sha256) is None):
                _deny()
        elif expected_remote_server_name!="localhost":
            _deny()
        st=ca_file.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid!=os.geteuid()
            or stat.S_IMODE(st.st_mode) not in (0o600,0o400)
            or st.st_nlink!=1
        ):
            _deny()
        try:
            if expected_ca_sha256 is None:
                tls=ssl.create_default_context(cafile=str(ca_file))
            else:
                if type(expected_ca_sha256) is not str or _HEX.fullmatch(expected_ca_sha256) is None:
                    _deny()
                fd=os.open(ca_file,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
                try:
                    pinned=os.fstat(fd)
                    if (
                        (pinned.st_dev,pinned.st_ino)!=(st.st_dev,st.st_ino)
                        or not stat.S_ISREG(pinned.st_mode) or pinned.st_uid!=os.geteuid()
                        or pinned.st_nlink!=1 or stat.S_IMODE(pinned.st_mode) not in (0o600,0o400)
                        or not 1<=pinned.st_size<=16384
                    ):
                        _deny()
                    with os.fdopen(fd,"rb",closefd=False) as ca:
                        data=ca.read(16385)
                    after=os.fstat(fd)
                    if (
                        len(data)!=pinned.st_size
                        or (after.st_size,after.st_mtime_ns,after.st_ctime_ns)!=(
                            pinned.st_size,pinned.st_mtime_ns,pinned.st_ctime_ns
                        )
                        or not hmac.compare_digest(hashlib.sha256(data).hexdigest(),expected_ca_sha256)
                    ):
                        _deny()
                    tls=ssl.create_default_context(cadata=data.decode("ascii"))
                finally:
                    os.close(fd)
            if explicit_private_network_preproduction:
                tls.minimum_version=ssl.TLSVersion.TLSv1_3
            tls.check_hostname=True
            tls.verify_mode=ssl.CERT_REQUIRED
        except BaseException:
            _deny()
        self._opener=build_opener(ProxyHandler({}),HTTPSHandler(context=tls),_RejectRedirect())
        self._base=url.rstrip("/")
        self._stream=stream
        self._token=operator_token
        self._public=trust_public_key
        self._owner=os.getpid()
        self._seen:tuple[int,str|None,str]|None=None

    def _invoke(self,*,path:str,payload:dict|None,nonce:str)->tuple[int,str|None,str]:
        if os.getpid()!=self._owner:
            _deny()
        url=self._base+path
        if payload is None:
            url+="?"+urlencode({"stream":self._stream,"nonce":nonce})
        try:
            request=Request(
                url,
                data=_bytes(payload) if payload is not None else None,
                method="POST" if payload is not None else "GET",
                headers={
                    "Authorization":"Bearer "+self._token,
                    "Accept":"application/json",
                    "Content-Type":"application/json",
                    "Cache-Control":"no-store",
                },
            )
            with self._opener.open(request,timeout=3) as reply:
                if reply.status!=200 or (
                    reply.headers.get("Content-Type")!="application/json"
                ):
                    _deny()
                raw=reply.read(2049)
                if len(raw)>2048:
                    _deny()
            obj=_strict(raw)
            if set(obj)!={"receipt","signature"}:
                _deny()
            signed=obj["receipt"]
            signature=obj["signature"]
            if (
                type(signed) is not dict
                or set(signed)!={
                    "kind","stream","nonce","generation","head","checkpoint",
                }
                or signed["kind"]!=_KIND
                or signed["stream"]!=self._stream
                or signed["nonce"]!=nonce
                or type(signature) is not str
                or re.fullmatch(r"[a-f0-9]{128}",signature) is None
            ):
                _deny()
            self._public.verify(bytes.fromhex(signature),_bytes(signed))
            gen=signed["generation"]
            head=signed["head"]
            checkpoint=signed["checkpoint"]
            if (
                type(gen) is not int or not 0<=gen<=_MAX_GENERATIONS
                or (head is None)!=(gen==0)
                or (head is not None and (
                    type(head) is not str or _HEX.fullmatch(head) is None
                ))
                or type(checkpoint) is not str
                or _HEX.fullmatch(checkpoint) is None
                or (gen==0 and not hmac.compare_digest(
                    checkpoint,_head(self._stream,0,None,_ZERO)
                ))
            ):
                _deny()
            latest=(gen,head,checkpoint)
            if self._seen is not None:
                old_gen,old_head,old_checkpoint=self._seen
                if (
                    gen<old_gen or
                    (gen==old_gen and (
                        head!=old_head
                        or not hmac.compare_digest(
                            checkpoint,old_checkpoint
                        )
                    ))
                ):
                    _deny()
            self._seen=latest
            return latest
        except BaseException:
            _deny()

    def read(self)->tuple[int,str|None,str]:
        return self._invoke(
            path="/v1/head",payload=None,nonce=secrets.token_hex(32),
        )

    def assert_prior(self,prior:tuple[int,str]|None)->tuple[int,str|None,str]:
        gen,head,checkpoint=self.read()
        if (
            (prior is None and (gen!=0 or head is not None))
            or (prior is not None and (
                type(prior) is not tuple or len(prior)!=2
                or gen!=prior[0] or head!=prior[1]
            ))
        ):
            _deny()
        return gen,head,checkpoint

    def publish(
        self,*,generation:int,head_sha256:str,
        expected_previous_head_sha256:str|None,
    )->dict[str,Any]:
        """One network CAS, NEVER retried on timeout or uncertain commit."""
        prior=None
        if generation>1:
            prior=(generation-1,expected_previous_head_sha256)
        current_gen,current_head,checkpoint=self.assert_prior(prior)
        nonce=secrets.token_hex(32)
        new=self._invoke(
            path="/v1/advance",
            payload={
                "stream":self._stream,
                "nonce":nonce,
                "expected_generation":current_gen,
                "expected_head":current_head,
                "expected_checkpoint":checkpoint,
                "next_generation":generation,
                "next_head":head_sha256,
            },
            nonce=nonce,
        )
        expected_check=_head(self._stream,generation,head_sha256,checkpoint)
        if (
            new!=(generation,head_sha256,expected_check)
            or not hmac.compare_digest(new[2],expected_check)
        ):
            _deny()
        return {
            "independent_signed_remote_monotonic_HEAD_committed":True,
            "trusted_external_generation":generation,
            "trusted_external_head_sha256":head_sha256,
            "production_ready":False,
            "live_cutover_authorized":False,
        }


__all__=("V10TrustedRemoteHeadClient","V10RemoteHeadClientDenied","expected_remote_head_stream_for_host")
