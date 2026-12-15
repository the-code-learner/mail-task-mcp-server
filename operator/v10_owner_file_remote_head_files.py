"""Owner-signed, optional independent HEAD authority for native file-only CI.

No remote URL or key can be selected by an MCP request. The original owner
approval binds all private config bytes, directory identity and derived
installation stream. Only the reviewed localhost HTTPS transport is admitted.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from v10_offline_handoff_cli import _private_bytes, _require_owner_context
from v10_owner_file_first_party_runtime_profile import _identity
from v10_remote_monotonic_head_client import (
    V10TrustedRemoteHeadClient, expected_remote_head_stream_for_host,
)

_REMOTE_DIR="remote-head"
_FILES={"url.txt","operator-token.hex","signer.pub","ca.pem"}


class V10OwnerRemoteHeadFilesDenied(PermissionError):
    pass


def _deny():
    raise V10OwnerRemoteHeadFilesDenied("v10 private remote HEAD configuration refused")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def allowed_native_files(root,required):
    names={p.name for p in root.iterdir()}
    return names==required or names==(required|{_REMOTE_DIR})


@dataclass(repr=False,frozen=True)
class OwnerRemoteHeadFiles:
    root:Path
    identity:tuple[int,int]
    stream:str
    url:str
    token:str
    public:bytes
    ca_sha256:str
    claim:dict

    def client_by_host(self):
        if _identity(self.root)!=self.identity:
            _deny()
        return V10TrustedRemoteHeadClient(
            url=self.url,stream=self.stream,operator_token=self.token,
            trust_public_key=Ed25519PublicKey.from_public_bytes(self.public),
            ca_file=self.root/"ca.pem",expected_ca_sha256=self.ca_sha256,
        )


def load_optional_owner_remote_head_files_by_host(*,native_root,mode,stage,
                                                  excluded_keys,excluded_public_keys):
    try:
        _require_owner_context()
        root=native_root/_REMOTE_DIR
        if not root.exists() and not root.is_symlink():
            return None
        identity=_identity(root)
        if {p.name for p in root.iterdir()}!=_FILES:
            _deny()
        raw={
            "url.txt":_private_bytes(str(root/"url.txt"),limit=128),
            "operator-token.hex":_private_bytes(str(root/"operator-token.hex"),limit=64,exact=64),
            "signer.pub":_private_bytes(str(root/"signer.pub"),limit=32,exact=32),
            "ca.pem":_private_bytes(str(root/"ca.pem"),limit=16384),
        }
        url=raw["url.txt"].decode("ascii")
        token=raw["operator-token.hex"].decode("ascii")
        public=raw["signer.pub"]
        if (
            re.fullmatch(r"https://localhost:[1-9][0-9]{0,4}",url) is None
            or not 1<=int(url.rsplit(":",1)[1])<=65535
            or re.fullmatch(r"[a-f0-9]{64}",token) is None
            or bytes.fromhex(token) in excluded_keys or bytes.fromhex(token) in excluded_public_keys
            or public in excluded_keys or public in excluded_public_keys
            or bytes.fromhex(token)==public
        ):
            _deny()
        workspace=stage["workspace"]
        if mode=="fresh":
            core=workspace/("fresh-first-party-native-core-"+stage["job_id"])
        elif mode=="upgrade":
            core=workspace
        else:
            _deny()
        stream=expected_remote_head_stream_for_host(mode=mode,private_core_root=core)
        claim={
            "first_party_native_independent_remote_HEAD_required":True,
            "first_party_native_independent_remote_HEAD_config_sha256":_sha(json.dumps({
                "directory":identity,"stream":stream,
                "files":{name:_sha(data) for name,data in raw.items()},
            },sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")),
        }
        if (
            _identity(root)!=identity or {p.name for p in root.iterdir()}!=_FILES
            or any(_private_bytes(str(root/name),limit=len(data),exact=len(data))!=data
                   for name,data in raw.items())
        ):
            _deny()
        result=OwnerRemoteHeadFiles(root,identity,stream,url,token,public,_sha(raw["ca.pem"]),claim)
        # Parse and pin the CA without connecting to the authority on preview.
        result.client_by_host()
        return result
    except BaseException:
        _deny()
