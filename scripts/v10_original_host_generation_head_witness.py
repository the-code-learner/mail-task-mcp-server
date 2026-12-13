"""Host-owned persistent anti-torn witness for original mutable Core generations.

The HMAC witness is independently stored OUTSIDE original v9 DATA+CODE,
immutable backup, private SQLite/blob candidates and writable generation
journal. This is a PREPRODUCTION offline trusted-host API, never MCP/HTTP/
guest controlled. It records a strictly increasing generation HEAD with
independent host key and signed predecessor digest. No SMTP/IMAP/network.

A separate external trusted head SHA is STILL required to rule out an
attacker rolling back BOTH the witness directory and all private data.
A crash after sealing SQL/blob generation but BEFORE witness append denies
automatic restart, never discards unsealed committed user writes.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Any

from v10_original_eight_db_private_derivative import (
    _regular_private,_sync_dir,_write_once,
)
from v10_original_mutable_generation_recovery import (
    _admit,_canonical,_pinned_private_file,_source_fingerprint,_unique_pairs,
    _entry as _generation_entry,_SHA as _SHA_RE,
    load_original_clean_mutable_generation_by_host,
    OriginalV10CleanGeneration,
)
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)

_SCHEMA="postmaster.v10.preproduction.signed-host-generation-head.v1"
_DOMAIN=b"postmaster.v10.host-generation-head-witness.v1\x00"
_MAX=256
_SHA=re.compile(r"[a-f0-9]{64}\Z")


class OriginalV10HostGenerationWitnessDenied(PermissionError):
    """Fixed diagnostic with no original source/account/private key data."""


def _deny()->None:
    raise OriginalV10HostGenerationWitnessDenied(
        "original source-migrated v10 host generation witness denied"
    )


def _entry(index:int)->str:
    if type(index) is not int or not 1<=index<=_MAX:
        _deny()
    return f"host-head-{index:08d}.json"


def _root(source:OriginalV10MigratedCoreReadOnlyFileStore,root:Path,
          key:bytes,explicit:bool)->None:
    try:
        if (
            explicit is not True or os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(source,OriginalV10MigratedCoreReadOnlyFileStore)
            or not isinstance(root,Path) or not root.is_absolute()
            or root!=source._mount._stage.parents[1]/"candidate-host-generation-head-witness"
            or root.is_symlink() or root.is_relative_to(source._mount._stage)
            or root.is_relative_to(source._mount._backup)
            or type(key) is not bytes or len(key)<32
            or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
        ):
            _deny()
        _source_fingerprint(source)
    except BaseException:
        _deny()


def _verify_host_chain(*,root:Path,key:bytes,candidate:str,generation:int,
                       sha256:str,source_fingerprint:str,
                       generation_journal:Path|None=None)->dict:
    if (
        type(sha256) is not str or _SHA.fullmatch(sha256) is None
        or type(source_fingerprint) is not str
        or _SHA.fullmatch(source_fingerprint) is None
    ):
        _deny()
    _regular_private(root,directory=True)
    observed=sorted(p.name for p in root.iterdir())
    required=[_entry(i) for i in range(1,generation+1)]
    if observed!=required:
        _deny()
    previous=None
    last=None
    prior_native_extension_bound=False
    for i in range(1,generation+1):
        raw=_pinned_private_file(root/_entry(i),minimum=100,maximum=10240)
        doc=json.loads(raw,object_pairs_hook=_unique_pairs,
                       parse_constant=lambda value:_deny())
        if type(doc) is not dict or set(doc)!={"payload","mac"}:
            _deny()
        payload=doc["payload"]
        mac=doc["mac"]
        if (
            type(payload) is not dict
            or set(payload) not in (
                {
                    "schema","candidate","source_fingerprint","generation",
                    "generation_receipt_sha256","previous_head_sha256",
                    "original_v9_data_and_rollback_unchanged",
                    "live_cutover_authorized",
                },
                {
                    "schema","candidate","source_fingerprint","generation",
                    "generation_receipt_sha256","previous_head_sha256",
                    "original_v9_data_and_rollback_unchanged",
                    "live_cutover_authorized","native_extension_snapshot_sha256",
                },
            )
            or (
                "native_extension_snapshot_sha256" in payload
                and (
                    type(payload["native_extension_snapshot_sha256"]) is not str
                    or _SHA.fullmatch(payload["native_extension_snapshot_sha256"])
                        is None
                )
            )
            or payload["schema"]!=_SCHEMA
            or payload["candidate"]!=candidate
            or payload["source_fingerprint"]!=source_fingerprint
            or type(payload["generation"]) is not int
            or payload["generation"]!=i
            or type(payload["generation_receipt_sha256"]) is not str
            or _SHA.fullmatch(payload["generation_receipt_sha256"]) is None
            or payload["previous_head_sha256"]!=previous
            or payload["original_v9_data_and_rollback_unchanged"] is not True
            or payload["live_cutover_authorized"] is not False
            or type(mac) is not str or _SHA.fullmatch(mac) is None
            or not hmac.compare_digest(
                mac,hmac.new(key,_DOMAIN+_canonical(payload),
                             hashlib.sha256).hexdigest(),
            )
        ):
            _deny()
        # Once the original signed Core begins attesting its native
        # event WAL, later host HEADs MUST retain this binding. An
        # upgrade/disable/rollback can never silently strip the extension
        # witness and reenable an old in_doubt or revoked consent.
        if (
            prior_native_extension_bound
            and "native_extension_snapshot_sha256" not in payload
        ):
            _deny()
        if "native_extension_snapshot_sha256" in payload:
            prior_native_extension_bound=True
        if generation_journal is not None:
            # Head journal and Core data journal are independent HMAC
            # domains; every host head must reference the EXACT physical
            # signed Core-generation receipt in its matching position.
            generation_raw=_pinned_private_file(
                generation_journal/_generation_entry(i),minimum=100,
            )
            if (
                hashlib.sha256(generation_raw).hexdigest()
                !=payload["generation_receipt_sha256"]
            ):
                _deny()
        previous=hashlib.sha256(raw).hexdigest()
        last=payload
    if previous!=sha256:
        _deny()
    return last


@dataclass
class OriginalV10HostHeadGuard:
    """Live SDK thread-safe independent host HEAD chain, no source SQL."""
    root:Path
    generation_journal:Path
    witness_host_key:bytes
    candidate:str
    source_fingerprint:str
    generation:int
    expected_witness_sha256:str
    owner_pid:int
    expected_native_extension_snapshot_sha256:str|None=None

    def assert_active(self)->None:
        try:
            if self.owner_pid!=os.getpid():
                _deny()
            payload=_verify_host_chain(
                root=self.root,key=self.witness_host_key,
                candidate=self.candidate,generation=self.generation,
                sha256=self.expected_witness_sha256,
                source_fingerprint=self.source_fingerprint,
                generation_journal=self.generation_journal,
            )
            if (
                payload.get("native_extension_snapshot_sha256")
                !=self.expected_native_extension_snapshot_sha256
            ):
                _deny()
        except BaseException:
            _deny()


def _append_host_head(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root:Path,witness_host_key:bytes,
    generation_root_db:Path,generation_root_blobs:Path,
    generation_journal:Path,candidate:str,generation_host_key:bytes,
    generation:int,generation_sha256:str,
    previous_witness_sha256:str|None=None,
    native_extension_snapshot_sha256:str|None=None,
    explicit_development_opt_in:bool=False,
)->dict[str,Any]:
    _root(source,root,witness_host_key,explicit_development_opt_in)
    _generation_entry(generation)
    if (
        native_extension_snapshot_sha256 is not None
        and (
            type(native_extension_snapshot_sha256) is not str
            or _SHA.fullmatch(native_extension_snapshot_sha256) is None
        )
    ):
        _deny()
    if generation==1:
        if previous_witness_sha256 is not None or root.exists() or root.is_symlink():
            _deny()
    else:
        if type(previous_witness_sha256) is not str or _SHA.fullmatch(previous_witness_sha256) is None:
            _deny()
        previous=_verify_host_chain(
            root=root,key=witness_host_key,candidate=candidate,
            generation=generation-1,sha256=previous_witness_sha256,
            source_fingerprint=_source_fingerprint(source),
            generation_journal=generation_journal,
        )
        if (
            previous["generation"]!=generation-1
            or (
                previous.get("native_extension_snapshot_sha256") is not None
                and native_extension_snapshot_sha256 is None
            )
        ):
            _deny()
    # Read and verify EVERY true original HMAC generation ancestor and
    # ALL current physical SQLite/blob bytes BEFORE we acknowledge its
    # existence with our independently signed host-head witness.
    proof=load_original_clean_mutable_generation_by_host(
        source=source,root_db=generation_root_db,
        root_blobs=generation_root_blobs,journal=generation_journal,
        candidate=candidate,host_key=generation_host_key,
        expected_sha256=generation_sha256,
        expected_generation=generation,
        explicit_development_opt_in=True,
    )
    if proof.payload["generation"]!=generation:
        _deny()
    payload={
        "schema":_SCHEMA,
        "candidate":candidate,
        "source_fingerprint":_source_fingerprint(source),
        "generation":generation,
        "generation_receipt_sha256":generation_sha256,
        "previous_head_sha256":previous_witness_sha256,
        "original_v9_data_and_rollback_unchanged":True,
        "live_cutover_authorized":False,
    }
    if native_extension_snapshot_sha256 is not None:
        payload["native_extension_snapshot_sha256"]=native_extension_snapshot_sha256
    raw=_canonical({
        "payload":payload,
        "mac":hmac.new(witness_host_key,_DOMAIN+_canonical(payload),
                       hashlib.sha256).hexdigest(),
    })
    if not 100<=len(raw)<=10240:
        _deny()
    if generation==1:
        root.mkdir(mode=0o700)
    _regular_private(root,directory=True)
    if sorted(p.name for p in root.iterdir())!=[
        _entry(i) for i in range(1,generation)
    ]:
        _deny()
    _write_once(root/_entry(generation),raw)
    _sync_dir(root)
    _sync_dir(root.parent)
    sha=hashlib.sha256(raw).hexdigest()
    return {
        "kind":"postmaster.v10.preproduction.host-head-witness-receipt.v1",
        "generation":generation,
        "host_witness_sha256":sha,
        "generation_receipt_sha256":generation_sha256,
        "separate_host_head_HMAC_and_source_identity_pinned":True,
        "all_current_original_private_SQLite_and_blobs_reverified":True,
        "prior_generation_head_sha256":previous_witness_sha256,
        "external_monotonic_anchor_still_required":True,
        "original_native_extension_snapshot_sha256":native_extension_snapshot_sha256,
        "original_v9_data_and_rollback_untouched":True,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def append_original_v10_host_generation_head_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root:Path,witness_host_key:bytes,
    generation_root_db:Path,generation_root_blobs:Path,
    generation_journal:Path,candidate:str,generation_host_key:bytes,
    generation:int,generation_sha256:str,
    previous_witness_sha256:str|None=None,
    native_extension_snapshot_sha256:str|None=None,
    explicit_development_opt_in:bool=False,
)->dict[str,Any]:
    """Append one durable independent host-owned HMAC HEAD after clean seal."""
    try:
        return _append_host_head(
            source=source,root=root,witness_host_key=witness_host_key,
            generation_root_db=generation_root_db,
            generation_root_blobs=generation_root_blobs,
            generation_journal=generation_journal,candidate=candidate,
            generation_host_key=generation_host_key,generation=generation,
            generation_sha256=generation_sha256,
            previous_witness_sha256=previous_witness_sha256,
            native_extension_snapshot_sha256=native_extension_snapshot_sha256,
            explicit_development_opt_in=explicit_development_opt_in,
        )
    except BaseException:
        _deny()


def load_original_v10_host_witness_bound_generation_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root:Path,witness_host_key:bytes,
    generation_root_db:Path,generation_root_blobs:Path,
    generation_journal:Path,candidate:str,generation_host_key:bytes,
    expected_generation:int,expected_host_witness_sha256:str,
    expected_native_extension_snapshot_sha256:str|None=None,
    explicit_development_opt_in:bool=False,
)->OriginalV10CleanGeneration:
    """Trusted Core boot requires externally supplied witness HEAD, never latest file."""
    try:
        _root(source,root,witness_host_key,explicit_development_opt_in)
        payload=_verify_host_chain(
            root=root,key=witness_host_key,candidate=candidate,
            generation=expected_generation,sha256=expected_host_witness_sha256,
            source_fingerprint=_source_fingerprint(source),
            generation_journal=generation_journal,
        )
        if (
            payload.get("native_extension_snapshot_sha256")
            !=expected_native_extension_snapshot_sha256
        ):
            _deny()
        proof=load_original_clean_mutable_generation_by_host(
            source=source,root_db=generation_root_db,
            root_blobs=generation_root_blobs,journal=generation_journal,
            candidate=candidate,host_key=generation_host_key,
            expected_generation=expected_generation,
            expected_sha256=payload["generation_receipt_sha256"],
            explicit_development_opt_in=True,
        )
        proof.host_head_guard=OriginalV10HostHeadGuard(
            root=root,generation_journal=generation_journal,
            witness_host_key=witness_host_key,candidate=candidate,
            source_fingerprint=payload["source_fingerprint"],
            generation=expected_generation,
            expected_witness_sha256=expected_host_witness_sha256,
            owner_pid=os.getpid(),
            expected_native_extension_snapshot_sha256=
                expected_native_extension_snapshot_sha256,
        )
        proof.host_head_guard.assert_active()
        return proof
    except BaseException:
        _deny()
