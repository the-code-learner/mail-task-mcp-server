"""Read-only, first-boot native Core/Rust wiring from fixed private files.

No data-selected Python classes, callbacks, plugins, provider settings,
v9 source, remote endpoints or recovery HEAD. All native authority files
and directory identities are included in the independent activation claim.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from dataclasses import dataclass

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from v10_offline_handoff_cli import _private_bytes, _require_owner_context
from v10_owner_file_first_party_runtime_profile import _identity, _disjoint
from v10_owner_file_remote_head_files import OwnerRemoteHeadFiles, allowed_native_files

_RUNNER=Path("/opt/postmaster/bin/postmaster-plugin-runner")
_KEYS=("fresh-witness","knowledge-event","scheduler-event","outside-head")
_ANCHOR="v10-outside-fresh-head-native"
_FILES=frozenset(("runner.sha256","tls.pem","tls.key",_ANCHOR,
                  *(name+".key" for name in _KEYS)))


class V10FreshNativeBootstrapDenied(PermissionError):
    """Fixed redacted bootstrap denial."""


def _deny()->None:
    raise V10FreshNativeBootstrapDenied("v10 private native fresh bootstrap refused")


def _sha(raw:bytes)->str:
    return hashlib.sha256(raw).hexdigest()


@dataclass(repr=False)
class FreshNativeBootstrap:
    root:Path
    ipc_root:Path
    identities:dict[str,tuple[int,int]]
    keys:dict[str,bytes]
    runner_sha:str
    claim:dict
    remote_head:OwnerRemoteHeadFiles|None=None

    def assert_first_boot_by_host(self,workspace:Path,job_id:str)->None:
        if (
            _identity(self.root)!=self.identities["root"]
            or _identity(self.ipc_root)!=self.identities["ipc"]
            or _identity(self.root/_ANCHOR)!=self.identities["outside_head"]
            or tuple((self.ipc_root).iterdir())
            or tuple((self.root/_ANCHOR).iterdir())
            or (workspace/("fresh-first-party-native-core-"+job_id)).exists()
        ):
            _deny()

    def core_args(self)->dict:
        return dict(
            fresh_witness_host_key=self.keys["fresh-witness"],
            fresh_knowledge_event_host_key=self.keys["knowledge-event"],
            fresh_scheduler_event_host_key=self.keys["scheduler-event"],
            explicit_development_opt_in=True,
        )

    def runner_args(self)->dict:
        args=dict(
            runner_binary=_RUNNER,expected_original_runner_sha256=self.runner_sha,
            runner_private_directory=self.ipc_root,
            startup_signed_wit_identity=VerifiedArtifact(
                "com.postmaster.smoke","inst_smoke123",
                _sha(b"\0asm\r\0\x01\0"),
            ),
            tls_cert_file=self.root/"tls.pem",tls_key_file=self.root/"tls.key",
            external_anchor_root=self.root/_ANCHOR,
            external_anchor_host_key=self.keys["outside-head"],
            explicit_development_opt_in=True,
        )
        if self.remote_head is not None:
            args["remote_monotonic_head_client_by_host"]=self.remote_head.client_by_host()
        return args


def load_fresh_native_bootstrap_by_host(
    *,root:Path,ipc_root:Path,excluded_roots:tuple[Path,...],
)->FreshNativeBootstrap:
    try:
        _require_owner_context()
        identities={"root":_identity(root),"ipc":_identity(ipc_root),
                    "outside_head":_identity(root/_ANCHOR)}
        if (
            ipc_root.parent!=Path("/tmp")
            or not _disjoint(root,ipc_root)
            or any(not _disjoint(path,other) for path in (root,ipc_root)
                   for other in excluded_roots)
            or not allowed_native_files(root,_FILES)
            or len(set(identities.values()))!=3
            or not _RUNNER.is_file() or _RUNNER.is_symlink()
        ):
            _deny()
        pin=_private_bytes(str(root/"runner.sha256"),limit=64,exact=64)
        digest=pin.decode("ascii")
        if re.fullmatch(r"[a-f0-9]{64}",digest) is None:
            _deny()
        with _RUNNER.open("rb") as f:
            if hashlib.file_digest(f,"sha256").hexdigest()!=digest:
                _deny()
        keys={name:_private_bytes(str(root/(name+".key")),limit=32,exact=32)
              for name in _KEYS}
        if len(set(keys.values()))!=len(keys):
            _deny()
        file_hashes={
            name+".key":_sha(key) for name,key in keys.items()
        }
        for name in ("tls.pem","tls.key"):
            file_hashes[name]=_sha(_private_bytes(str(root/name),limit=16384))
        file_hashes["runner.sha256"]=_sha(pin)
        if (
            _identity(root)!=identities["root"]
            or _identity(ipc_root)!=identities["ipc"]
            or _identity(root/_ANCHOR)!=identities["outside_head"]
            or not allowed_native_files(root,_FILES)
        ):
            _deny()
        claim={
            "first_party_native_fresh_bootstrap_sha256":_sha(json.dumps(
                {"files":file_hashes,"directories":identities},
                sort_keys=True,separators=(",",":"),ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")),
            "first_party_native_fresh_initial_boot_only":True,
        }
        return FreshNativeBootstrap(root,ipc_root,identities,keys,digest,claim)
    except BaseException:
        _deny()
