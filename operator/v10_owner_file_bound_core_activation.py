"""Independent owner-file approval for ONE signed fresh/upgrade Core lifetime.

Host-only, networkless CI. This is the runtime activation adapter to the
existing file-backed installer, not a second installer, a production CLI,
a plugin or a Portainer controller. Typed access/gateway construction is
still trusted host code, not data-selected imports or callbacks.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from v10_offline_handoff_cli import (
    _private_bytes, _json_unique, _path, load_private_install_intent_by_host,
)
from v10_owner_file_first_party_runtime_profile import (
    FirstPartyRuntimeProfile, _WIRING_KEYS, load_first_party_runtime_profile_by_host,
)
from v10_fresh_native_bootstrap_files import (
    FreshNativeBootstrap, load_fresh_native_bootstrap_by_host,
)
from v10_owner_file_clean_profile_state import (
    seal_first_party_clean_profile_by_host, verify_first_party_clean_profile_by_host,
    consume_fresh_profile_recovery_by_host,
)
from v10_owner_file_remote_head_files import load_optional_owner_remote_head_files_by_host
from v10_remote_monotonic_head_authority import _MAX_GENERATIONS as _REMOTE_MAX_GENERATIONS
from v10_upgrade_native_bootstrap_files import (
    UpgradeNativeBootstrap, load_upgrade_native_bootstrap_by_host,
)
from v10_both_modes_receipt_bound_core_runner_host import (
    _signed_receipt, OriginalV10BothModesReceiptBoundHost,
    assemble_original_v10_both_modes_receipt_bound_host_by_host,
)

_SCHEMA="postmaster.v10.preproduction.owner-file-core-activation.v1"
_DOMAIN=b"postmaster.v10.owner-file-core-activation.v1\x00"
_DECISION="APPROVE_ONE_ORIGINAL_NETWORKLESS_CORE_RUST_LIFETIME"
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_RUNNER=Path("/opt/postmaster/bin/postmaster-plugin-runner")


class V10OwnerFileCoreActivationDenied(PermissionError):
    """Fixed diagnostic. Never disclose key, path, source or receipt contents."""


def _deny()->None:
    raise V10OwnerFileCoreActivationDenied(
        "v10 owner-file signed Core activation refused; no deployment"
    )


def _canonical(value:Any)->bytes:
    return json.dumps(value,sort_keys=True,separators=(",",":"),
                      ensure_ascii=True,allow_nan=False).encode("ascii")


def _sha(raw:bytes)->str:
    return hashlib.sha256(raw).hexdigest()


def _disjoint(a:Path,b:Path)->bool:
    return a!=b and a not in b.parents and b not in a.parents


def _directory_identity(info:os.stat_result)->tuple[int,int,int,int,int]:
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid!=65532
        or stat.S_IMODE(info.st_mode)!=0o700
    ):
        _deny()
    return (info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode)


def _ledger_identity(root:Path)->tuple[int,int,int,int,int]:
    if (
        not isinstance(root,Path) or not root.is_absolute()
        or root.resolve(strict=True)!=root
    ):
        _deny()
    return _directory_identity(root.lstat())


def _runtime_claim_fields(
    *,mode:str,upgrade_host_parameters:dict[str,Any]|None,
    fresh_core_parameters:dict[str,Any]|None,
    fresh_runner_parameters:dict[str,Any]|None,
    profile:FirstPartyRuntimeProfile|None=None,
)->dict[str,Any]:
    if mode=="fresh":
        if (
            upgrade_host_parameters is not None
            or type(fresh_core_parameters) is not dict
            or type(fresh_runner_parameters) is not dict
        ):
            _deny()
        core=fresh_core_parameters
        runner=fresh_runner_parameters
    elif mode=="upgrade":
        if (
            type(upgrade_host_parameters) is not dict
            or fresh_core_parameters is not None or fresh_runner_parameters is not None
            or upgrade_host_parameters.get("register_process_signals",False) is not False
        ):
            _deny()
        core=runner=upgrade_host_parameters
    else:
        _deny()
    if profile is not None:
        if set(core)&_WIRING_KEYS:
            _deny()  # No typed caller override of the signed profile.
        public_host=profile.public_host
    else:
        public_host=core.get("public_host")
    if (
        runner.get("runner_binary")!=_RUNNER
        or not _RUNNER.is_file() or _RUNNER.is_symlink()
        or type(runner.get("expected_original_runner_sha256")) is not str
        or _SHA.fullmatch(runner["expected_original_runner_sha256"]) is None
        or type(public_host) is not str
        or not 1<=len(public_host)<=253
        or re.fullmatch(r"[a-z0-9.-]+",public_host) is None
    ):
        _deny()
    # The existing native Runner constructor independently rechecks
    # these exact bytes. No new executable can be selected by the intent.
    with _RUNNER.open("rb") as source:
        runner_sha=hashlib.file_digest(source,"sha256").hexdigest()
    if not hmac.compare_digest(runner_sha,runner["expected_original_runner_sha256"]):
        _deny()
    cert=runner.get("tls_cert_file")
    key=runner.get("tls_key_file")
    if not isinstance(cert,Path) or not isinstance(key,Path) or cert==key:
        _deny()
    return {
        "original_runner_sha256":runner_sha,
        "server_tls_certificate_sha256":_sha(_private_bytes(str(cert),limit=16384)),
        "server_tls_key_sha256":_sha(_private_bytes(str(key),limit=16384)),
        "public_host":public_host,
    }


def _verified_material(
    *,intent_file:Path,trusted_release_root_file:Path,
    operator_public_key_file:Path,independent_operator_key_sha256:str,
    ledger_root:Path,upgrade_host_parameters:dict[str,Any]|None=None,
    fresh_core_parameters:dict[str,Any]|None=None,
    fresh_runner_parameters:dict[str,Any]|None=None,
    runtime_profile_file:Path|None=None,
    runtime_profile_key_root:Path|None=None,
    runtime_profile_state_root:Path|None=None,
    fresh_native_bootstrap_root:Path|None=None,
    fresh_native_ipc_root:Path|None=None,
    upgrade_native_bootstrap_root:Path|None=None,
    upgrade_native_ipc_root:Path|None=None,
    packaged_runtime_image_pin:tuple[str,str,str]|None=None,
    explicit_preproduction_only:bool=False,
)->tuple[dict[str,Any],dict[str,Any],bytes,tuple[int,int,int,int,int],
         FirstPartyRuntimeProfile|None,FreshNativeBootstrap|UpgradeNativeBootstrap|None]:
    if explicit_preproduction_only is not True:
        _deny()
    raw,preview,stage,planned,compose,receipt=load_private_install_intent_by_host(
        intent_file=intent_file,trusted_release_root_file=trusted_release_root_file,
        explicit_preproduction_only=True,
    )
    if (
        not isinstance(operator_public_key_file,Path)
        or type(independent_operator_key_sha256) is not str
        or _SHA.fullmatch(independent_operator_key_sha256) is None
        or not _disjoint(operator_public_key_file.parent,intent_file.parent)
        or not _disjoint(operator_public_key_file.parent,stage["workspace"])
        or not _disjoint(operator_public_key_file.parent,compose.parent)
        or not _disjoint(operator_public_key_file.parent,trusted_release_root_file.parent)
        or not _disjoint(ledger_root,stage["workspace"])
        or not _disjoint(ledger_root,intent_file.parent)
        or not _disjoint(ledger_root,compose.parent)
        or not _disjoint(ledger_root,trusted_release_root_file.parent)
        or not _disjoint(ledger_root,operator_public_key_file.parent)
    ):
        _deny()
    ledger_identity=_ledger_identity(ledger_root)
    public=_private_bytes(str(operator_public_key_file),limit=32,exact=32)
    if (
        not hmac.compare_digest(_sha(public),independent_operator_key_sha256)
        or hmac.compare_digest(public,preview["owner_release_policy"].public_ed25519_key)
    ):
        _deny()
    args=dict(
        mode=preview["mode"],preview_parameters=preview,
        offline_install_parameters=stage,planned_new_volume_names=planned,
        output_compose=compose,output_receipt=receipt,
        expected_source_commit=preview["expected_source_commit"],
    )
    signed=_signed_receipt(**args)
    packaged_claim={}
    if packaged_runtime_image_pin is not None:
        if (type(packaged_runtime_image_pin) is not tuple or len(packaged_runtime_image_pin)!=3
            or packaged_runtime_image_pin!=(signed["source_commit"],signed["archive_sha256"],
                signed["immutable_signed_OCI_image_ref"].rsplit("@sha256:",1)[1])):
            _deny()
        packaged_claim={"packaged_owner_runtime_image_bytes_verified":True,
                        "packaged_owner_runtime_OCI_leaf_sha256":packaged_runtime_image_pin[2]}
    paths=(runtime_profile_file,runtime_profile_key_root,runtime_profile_state_root)
    profile=None
    native=None
    if upgrade_native_bootstrap_root is not None or upgrade_native_ipc_root is not None:
        if (
            preview["mode"]!="upgrade" or not all(isinstance(p,Path) for p in paths)
            or not isinstance(upgrade_native_bootstrap_root,Path)
            or not isinstance(upgrade_native_ipc_root,Path)
            or any(p is not None for p in (upgrade_host_parameters,fresh_core_parameters,
                       fresh_runner_parameters,fresh_native_bootstrap_root,fresh_native_ipc_root))
        ):
            _deny()
        native=load_upgrade_native_bootstrap_by_host(
            root=upgrade_native_bootstrap_root,ipc_root=upgrade_native_ipc_root,
            workspace=stage["workspace"],excluded_roots=(
                intent_file.parent,compose.parent,trusted_release_root_file.parent,
                operator_public_key_file.parent,ledger_root,runtime_profile_file.parent,
                runtime_profile_key_root,runtime_profile_state_root,stage["original_backup"],
                stage["candidate_environment"],stage["old_environment"],
            ),
        )
        upgrade_host_parameters={**native.runner_args(),**native.layout()}
    if any(p is not None for p in paths):
        if not all(isinstance(p,Path) for p in paths):
            _deny()
        upgrade_layout={}
        if preview["mode"]=="upgrade":
            if type(upgrade_host_parameters) is not dict:
                _deny()
            derivative=upgrade_host_parameters["blob_derivative_parameters"]
            generation=upgrade_host_parameters["generation_seal_host_parameters"]
            head=upgrade_host_parameters["host_head_witness_parameters"]
            if derivative["database_derivative_parameters"]["root"].parent!=stage["workspace"]:
                _deny()
            upgrade_layout=dict(
                upgrade_workspace=stage["workspace"],upgrade_job_id=stage["job_id"],
                upgrade_protected_roots=(
                    stage["original_backup"],stage["workspace"]/stage["job_id"],
                    stage["candidate_environment"],stage["old_environment"],
                    derivative["database_derivative_parameters"]["root"],derivative["root"],
                    generation["root_db"],generation["root_blobs"],generation["journal"],
                    head["root"],
                ),
            )
        profile=load_first_party_runtime_profile_by_host(
            profile_file=runtime_profile_file,key_root=runtime_profile_key_root,
            state_root=runtime_profile_state_root,
            excluded_roots=(
                intent_file.parent,stage["workspace"],compose.parent,
                trusted_release_root_file.parent,operator_public_key_file.parent,
                ledger_root,
            ),**upgrade_layout,
        )
        if any(value in profile._keys.values() for value in (
            preview["host_evidence_key"],stage["admission_host_key"],
            stage.get("no_send_host_key"),stage.get("adoption_host_key"),
        ) if value is not None):
            _deny()
    if isinstance(native,UpgradeNativeBootstrap):
        other_keys=tuple(profile._keys.values())+tuple(k for k in (
            preview["host_evidence_key"],stage["admission_host_key"],
            stage.get("no_send_host_key"),stage.get("adoption_host_key"),
        ) if k is not None)
        if any(key in other_keys for key in native.keys.values()):
            _deny()
    if fresh_native_bootstrap_root is not None or fresh_native_ipc_root is not None:
        if (
            preview["mode"]!="fresh" or profile is None
            or not isinstance(fresh_native_bootstrap_root,Path)
            or not isinstance(fresh_native_ipc_root,Path)
            or upgrade_host_parameters is not None
            or fresh_core_parameters is not None
            or fresh_runner_parameters is not None
        ):
            _deny()
        native=load_fresh_native_bootstrap_by_host(
            root=fresh_native_bootstrap_root,ipc_root=fresh_native_ipc_root,
            excluded_roots=(
                intent_file.parent,stage["workspace"],compose.parent,
                trusted_release_root_file.parent,operator_public_key_file.parent,
                ledger_root,runtime_profile_file.parent,runtime_profile_key_root,
                runtime_profile_state_root,
            ),
        )
        other_keys=tuple(profile._keys.values())+(
            preview["host_evidence_key"],stage["admission_host_key"],
        )
        if any(key in other_keys for key in native.keys.values()):
            _deny()
        fresh_core_parameters=native.core_args()
        fresh_runner_parameters=native.runner_args()
    if native is not None:
        native.remote_head=load_optional_owner_remote_head_files_by_host(
            native_root=native.root,mode=args["mode"],stage=stage,
            excluded_keys=tuple(native.keys.values())+tuple(profile._keys.values())+
                tuple(k for k in (preview["host_evidence_key"],stage["admission_host_key"],
                    stage.get("no_send_host_key"),stage.get("adoption_host_key")) if k is not None),
            excluded_public_keys=(public,preview["owner_release_policy"].public_ed25519_key),
        )
        if native.remote_head is not None:
            native.claim.update(native.remote_head.claim)
    wiring=_runtime_claim_fields(
        mode=preview["mode"],upgrade_host_parameters=upgrade_host_parameters,
        fresh_core_parameters=fresh_core_parameters,
        fresh_runner_parameters=fresh_runner_parameters,profile=profile,
    )
    claim={
        "schema":_SCHEMA,"decision":_DECISION,
        "mode":preview["mode"],"source_commit":signed["source_commit"],
        "installation_intent_sha256":_sha(raw),
        "original_handoff_receipt_hmac_sha256":signed["hmac_sha256"],
        "original_signed_archive_sha256":signed["archive_sha256"],
        "immutable_compose_sha256":signed["single_immutable_image_compose_sha256"],
        "original_held_mail_count":signed["original_pending_mail_in_core_full_WAL_held"],
        "independent_operator_public_key_sha256":independent_operator_key_sha256,
        "consumption_ledger_device":ledger_identity[0],
        "consumption_ledger_inode":ledger_identity[1],
        **packaged_claim,**wiring,**(profile.claim if profile is not None else {}),
        **(native.claim if native is not None else {}),
        "production_ready":False,"live_cutover_authorized":False,
    }
    if len(_canonical(claim))>4096:
        _deny()
    return claim,args,public,ledger_identity,profile,native


def preview_original_v10_owner_file_core_activation_by_host(**parameters)->dict[str,Any]:
    """Private deterministic claim for an OUTSIDE operator to sign; no write."""
    try:
        claim,_,_,_,_,_=_verified_material(**parameters)
        return claim
    except BaseException:
        _deny()


def _verify_approval(
    *,claim:dict[str,Any],public:bytes,approval_file:Path,
)->bytes:
    raw=_private_bytes(str(approval_file),limit=8192)
    envelope=_json_unique(raw)
    if (
        type(envelope) is not dict
        or set(envelope)!={"claim","signature_ed25519_base64"}
        or _canonical(envelope)!=raw
        or type(envelope["claim"]) is not dict
        or not hmac.compare_digest(_canonical(envelope["claim"]),_canonical(claim))
        or type(envelope["signature_ed25519_base64"]) is not str
    ):
        _deny()
    encoded=envelope["signature_ed25519_base64"]
    sig=base64.b64decode(encoded,validate=True)
    if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=encoded:
        _deny()
    Ed25519PublicKey.from_public_bytes(public).verify(sig,_DOMAIN+_canonical(claim))
    return raw


def _consumption_body(claim,signed):
    return _canonical({
        "schema":_SCHEMA,"state":"CONSUMED_BEFORE_CORE_CONSTRUCTION",
        "claim_sha256":_sha(_canonical(claim)),"signed_approval_sha256":_sha(signed),
        "original_handoff_receipt_hmac_sha256":claim["original_handoff_receipt_hmac_sha256"],
    })


def _consume_once(
    *,ledger_root:Path,identity:tuple[int,int,int,int,int],
    claim:dict[str,Any],signed:bytes,
)->tuple[Path,bytes]:
    # Name is per original install HMAC, NOT per new approval or caller
    # nonce: even a second valid signature cannot rearm this install.
    name=claim["original_handoff_receipt_hmac_sha256"]+".consumed.json"
    if _SHA.fullmatch(name.removesuffix(".consumed.json")) is None:
        _deny()
    marker=ledger_root/name
    body=_consumption_body(claim,signed)
    dirfd=fd=-1
    try:
        if _ledger_identity(ledger_root)!=identity:
            _deny()
        dirfd=os.open(ledger_root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        if _directory_identity(os.fstat(dirfd))!=identity:
            _deny()
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                   0o600,dir_fd=dirfd)
        with os.fdopen(fd,"wb",closefd=False) as out:
            out.write(body)
            out.flush()
            os.fsync(fd)
        os.fsync(dirfd)
        if (
            _ledger_identity(ledger_root)!=identity
            or _directory_identity(os.fstat(dirfd))!=identity
            or _private_bytes(str(marker),limit=4096)!=body
        ):
            _deny()
        return marker,body
    finally:
        if fd>=0:
            os.close(fd)
        if dirfd>=0:
            os.close(dirfd)
        # NEVER unlink a partial or consumed marker on error.


class OriginalV10OwnerFileCoreActivation:
    """One-use host adapter; no public network, no automatic recovery."""

    def __init__(
        self,*,host:OriginalV10BothModesReceiptBoundHost,
        material_parameters:dict[str,Any],approval_file:Path,
        expected_claim:dict[str,Any],expected_approval:bytes,
        marker:Path,marker_bytes:bytes,owned_source_mount=None,
        recovery_lease=None,recovery_approval=None,recovery_claim=None,recovery_signed=None,
    ):
        self._host=host
        self._owner=os.getpid()
        self._material=material_parameters
        self._approval_file=approval_file
        self._claim=expected_claim
        self._approval=expected_approval
        self._marker=marker
        self._marker_bytes=marker_bytes
        self._started=False
        self._owned_source_mount=owned_source_mount
        self._recovery_lease=recovery_lease
        self._recovery_approval=recovery_approval
        self._recovery_claim=recovery_claim
        self._recovery_signed=recovery_signed

    def _verify(self):
        if os.getpid()!=self._owner:
            _deny()
        claim,args,public,identity,profile,native=_verified_material(**self._material)
        if (
            not hmac.compare_digest(_canonical(claim),_canonical(self._claim))
            or not hmac.compare_digest(
                _verify_approval(claim=claim,public=public,approval_file=self._approval_file),
                self._approval,
            )
            or not hmac.compare_digest(
                _private_bytes(str(self._marker),limit=4096),self._marker_bytes,
            )
            or (profile is not None and not hmac.compare_digest(
                _private_bytes(str(profile._state/"first-party-bootstrap.consumed"),
                               limit=64,exact=64),
                _sha(_canonical(claim)).encode("ascii"),
            ))
        ):
            _deny()
        if self._recovery_lease is not None:
            self._recovery_lease.assert_spent(profile,_sha(_canonical(claim)))
            if not hmac.compare_digest(_verify_approval(claim=self._recovery_claim,public=public,
                    approval_file=self._recovery_approval),self._recovery_signed):
                _deny()
        return claim,args,identity,profile,native

    async def serve(self)->dict[str,Any]:
        owns_lifetime=False
        try:
            if self._started:
                _deny()
            self._started=True
            owns_lifetime=True
            self._verify()
            done=await self._host.serve_with_process_signals_by_host()
            claim,args,identity,profile,native=self._verify()
            if (
                done.get("clean_process_signal_shutdown_by_host") is not True
                or done.get("original_held_mail_count_unchanged") is not True
                or done.get("production_ready") is not False
                or done.get("live_cutover_authorized") is not False
            ):
                _deny()
            clean_profile={}
            if native is not None:
                if native.remote_head is not None and done.get(
                    "independent_signed_remote_monotonic_HEAD_committed"
                ) is not True:
                    _deny()
                clean_profile=seal_first_party_clean_profile_by_host(
                    profile=profile,native=native,args=args,claim=claim,
                    signed=self._approval,marker=self._marker_bytes,
                    ledger_root=self._material["ledger_root"],ledger_identity=identity,
                    generation=done["clean_signed_generation"],
                    head=done["trusted_independent_host_generation_head_sha256"],
                    lease=self._recovery_lease,
                )
            return {**done,**clean_profile,"independent_owner_file_activation_signature_verified":True,
                    "explicit_native_recovery_performed":self._recovery_lease is not None,
                    "one_use_activation_consumption_preserved":True,
                    "packaged_owner_runtime_image_bytes_verified":self._claim.get(
                        "packaged_owner_runtime_image_bytes_verified") is True,
                    "first_party_runtime_identity_loaded_from_signed_profile":
                        "first_party_runtime_profile_sha256" in self._claim,
                    "first_party_native_fresh_loaded_from_signed_files":
                        "first_party_native_fresh_bootstrap_sha256" in self._claim,
                    "first_party_native_upgrade_loaded_from_signed_files":
                        "first_party_native_upgrade_bootstrap_sha256" in self._claim}
        except BaseException:
            # Approval may fail after construction but before native
            # start. Retire only the unstarted owned candidate; never
            # remove the consumed record or try the installer again.
            try:
                native=self._host._host
                if (
                    os.getpid()==self._owner
                    and native.runner_pid is None and not native._served
                ):
                    if self._host.mode=="fresh" and not native.core._closed:
                        native.core.close()
                    elif self._host.mode=="upgrade":
                        native.host.close_unstarted_by_host()
            except BaseException:
                pass
            _deny()
        finally:
            if owns_lifetime and os.getpid()==self._owner:
                try:
                    if self._owned_source_mount is not None:
                        self._owned_source_mount.close()
                finally:
                    if self._recovery_lease is not None:
                        self._recovery_lease.close()

    async def wait_until_ready(self)->int:
        if os.getpid()!=self._owner:
            _deny()
        return await self._host.wait_until_ready()


def _approval_path(signed_operator_approval_file,args,parameters,profile,native):
    ledger=parameters["ledger_root"]
    approval=_path(str(signed_operator_approval_file))
    if (
        not _disjoint(approval,ledger)
        or not _disjoint(approval,args["offline_install_parameters"]["workspace"])
        or approval in (args["output_compose"],args["output_receipt"],
                        parameters["operator_public_key_file"],
                        parameters["trusted_release_root_file"])
        or (profile is not None and (
            approval==parameters["runtime_profile_file"]
            or not _disjoint(approval,parameters["runtime_profile_key_root"])
            or not _disjoint(approval,parameters["runtime_profile_state_root"])
        ))
    ):
        _deny()
    if native is not None and (
        not _disjoint(approval,native.root)
        or not _disjoint(approval,native.ipc_root)
    ):
        _deny()
    return approval


def verify_stopped_original_v10_owner_file_core_by_host(
    *,signed_operator_approval_file:Path,expected_clean_head_sha256:str,
    expected_clean_profile_receipt_sha256:str,expected_clean_generation:int=1,**parameters,
)->dict[str,Any]:
    """Independently verify one clean native generation; never restart it."""
    try:
        claim,args,public,identity,profile,native=_verified_material(**parameters)
        if profile is None or native is None:
            _deny()
        approval=_approval_path(signed_operator_approval_file,args,parameters,profile,native)
        signed=_verify_approval(claim=claim,public=public,approval_file=approval)
        marker=_consumption_body(claim,signed)
        report=verify_first_party_clean_profile_by_host(
            profile=profile,native=native,args=args,claim=claim,signed=signed,
            marker=marker,ledger_root=parameters["ledger_root"],ledger_identity=identity,
            generation=expected_clean_generation,head=expected_clean_head_sha256,
            expected_receipt_sha256=expected_clean_profile_receipt_sha256,
        )
        return {**report,"install_mode":args["mode"],"read_only_recovery_admission":True}
    except BaseException:
        _deny()


def _native_recovery_material(*,mode,signed_operator_approval_file,expected_clean_head_sha256,
                             expected_clean_profile_receipt_sha256,expected_clean_generation,
                             parameters):
    claim,args,public,identity,profile,native=_verified_material(**parameters)
    if (
        mode not in ("fresh","upgrade") or args["mode"]!=mode
        or type(native) is not (FreshNativeBootstrap if mode=="fresh" else UpgradeNativeBootstrap)
        or profile is None
        or type(expected_clean_generation) is not int or not 1<=expected_clean_generation<10000
        or (native.remote_head is not None and expected_clean_generation>=_REMOTE_MAX_GENERATIONS)
        or any(type(pin) is not str or _SHA.fullmatch(pin) is None for pin in (
            expected_clean_head_sha256,expected_clean_profile_receipt_sha256))
    ):
        _deny()
    approval=_approval_path(signed_operator_approval_file,args,parameters,profile,native)
    signed=_verify_approval(claim=claim,public=public,approval_file=approval)
    recovery_claim={
        "schema":"postmaster.v10.preproduction."+mode+"-file-recovery.v1",
        "decision":"RECOVER_EXACT_CLEAN_GENERATION_ONCE",
        "mode":mode,"original_claim_sha256":_sha(_canonical(claim)),
        "original_owner_approval_sha256":_sha(signed),
        "original_handoff_receipt_hmac_sha256":claim["original_handoff_receipt_hmac_sha256"],
        "prior_generation":expected_clean_generation,
        "next_generation":expected_clean_generation+1,
        "prior_core_head_sha256":expected_clean_head_sha256,
        "prior_profile_receipt_sha256":expected_clean_profile_receipt_sha256,
        "production_ready":False,"live_cutover_authorized":False,
    }
    marker=_consumption_body(claim,signed)
    proof=dict(profile=profile,native=native,args=args,claim=claim,signed=signed,marker=marker,
               ledger_root=parameters["ledger_root"],ledger_identity=identity,
               generation=expected_clean_generation,head=expected_clean_head_sha256,
               expected_receipt_sha256=expected_clean_profile_receipt_sha256)
    return recovery_claim,proof,public,approval


def _preview_native_owner_file_recovery_by_host(
    *,mode,signed_operator_approval_file:Path,expected_clean_head_sha256:str,
    expected_clean_profile_receipt_sha256:str,expected_clean_generation:int,**parameters,
):
    try:
        claim,proof,_,_=_native_recovery_material(
            mode=mode,signed_operator_approval_file=signed_operator_approval_file,
            expected_clean_head_sha256=expected_clean_head_sha256,
            expected_clean_profile_receipt_sha256=expected_clean_profile_receipt_sha256,
            expected_clean_generation=expected_clean_generation,parameters=parameters,
        )
        verified=verify_first_party_clean_profile_by_host(**proof)
        if verified.get(mode+"_full_Core_generation_read_only_verified") is not True:
            _deny()
        return claim
    except BaseException:
        _deny()


def _assemble_native_owner_file_recovery_by_host(
    *,mode,signed_operator_approval_file:Path,signed_recovery_approval_file:Path,
    expected_clean_head_sha256:str,expected_clean_profile_receipt_sha256:str,
    expected_clean_generation:int,**parameters,
):
    """New owner signature per prior generation; spend before any profile SQLite."""
    lease=host=mount=None
    try:
        recovery,proof,public,approval=_native_recovery_material(
            mode=mode,signed_operator_approval_file=signed_operator_approval_file,
            expected_clean_head_sha256=expected_clean_head_sha256,
            expected_clean_profile_receipt_sha256=expected_clean_profile_receipt_sha256,
            expected_clean_generation=expected_clean_generation,parameters=parameters,
        )
        profile,native,args,claim=(proof[k] for k in ("profile","native","args","claim"))
        recovery_file=_approval_path(signed_recovery_approval_file,args,parameters,profile,native)
        if recovery_file==approval:
            _deny()
        recovery_signed=_verify_approval(claim=recovery,public=public,approval_file=recovery_file)
        lease=consume_fresh_profile_recovery_by_host(
            **proof,recovery_claim=recovery,recovery_approval=recovery_signed,
        )
        wiring=profile.construct_wiring_by_host(
            consumed_claim_sha256=_sha(_canonical(claim)),recovery_lease=lease,
        )
        runner=native.runner_args()
        runner["runner_private_directory"]=lease.new_runner_directory_by_host(
            profile,_sha(_canonical(claim)),
        )
        if mode=="fresh":
            fresh={**native.core_args(),**wiring,
                   "externally_pinned_fresh_head_sha256":expected_clean_head_sha256,
                   "expected_prior_clean_fresh_generation":expected_clean_generation}
            host=assemble_original_v10_both_modes_receipt_bound_host_by_host(
                **args,fresh_core_parameters=fresh,fresh_runner_parameters=runner,
                explicit_preproduction_only=True,
            )
        else:
            upgrade,mount=native.construct_recovered_upgrade_by_host(
                preview=args["preview_parameters"],stage=args["offline_install_parameters"],
                settings=wiring["settings"],generation=expected_clean_generation,
                head=expected_clean_head_sha256,
            )
            host=assemble_original_v10_both_modes_receipt_bound_host_by_host(
                **args,upgrade_host_parameters={**upgrade,**wiring,**runner},
                explicit_preproduction_only=True,
            )
        marker=parameters["ledger_root"]/(claim["original_handoff_receipt_hmac_sha256"]+".consumed.json")
        result=OriginalV10OwnerFileCoreActivation(
            host=host,material_parameters=dict(parameters),approval_file=approval,
            expected_claim=claim,expected_approval=proof["signed"],marker=marker,
            marker_bytes=proof["marker"],recovery_lease=lease,owned_source_mount=mount,
            recovery_approval=recovery_file,recovery_claim=recovery,recovery_signed=recovery_signed,
        )
        result._verify()
        return result
    except BaseException:
        try:
            if host is not None and host._host.runner_pid is None and not host._host._served:
                if mode=="fresh":
                    host._host.core.close()
                else:
                    host._host.host.close_unstarted_by_host()
        finally:
            try:
                if mount is not None:
                    mount.close()
            finally:
                if lease is not None:
                    lease.close()
        _deny()


def preview_fresh_owner_file_recovery_by_host(**parameters):
    return _preview_native_owner_file_recovery_by_host(mode="fresh",**parameters)


def assemble_fresh_owner_file_recovery_by_host(**parameters):
    return _assemble_native_owner_file_recovery_by_host(mode="fresh",**parameters)


def preview_upgrade_owner_file_recovery_by_host(**parameters):
    return _preview_native_owner_file_recovery_by_host(mode="upgrade",**parameters)


def assemble_upgrade_owner_file_recovery_by_host(**parameters):
    return _assemble_native_owner_file_recovery_by_host(mode="upgrade",**parameters)


def assemble_original_v10_owner_file_core_activation_by_host(
    *,signed_operator_approval_file:Path,**parameters,
)->OriginalV10OwnerFileCoreActivation:
    """Consume external operator approval BEFORE the canonical native ctor."""
    host=None
    owned_mount=None
    try:
        claim,args,public,identity,profile,native=_verified_material(**parameters)
        ledger=parameters["ledger_root"]
        approval=_approval_path(signed_operator_approval_file,args,parameters,profile,native)
        signed=_verify_approval(claim=claim,public=public,approval_file=approval)
        if native is not None:
            native.assert_first_boot_by_host(
                args["offline_install_parameters"]["workspace"],
                args["offline_install_parameters"]["job_id"],
            )
            if native.remote_head is not None:
                # Refuse stale/unavailable authority before consuming or opening profile SQL.
                native.remote_head.client_by_host().assert_prior(None)
        marker,body=_consume_once(ledger_root=ledger,identity=identity,
                                  claim=claim,signed=signed)
        # File-backed profile mode eliminates caller-provided identity,
        # settings and gateway objects. Construction is AFTER consumption.
        upgrade=parameters.get("upgrade_host_parameters")
        fresh=parameters.get("fresh_core_parameters")
        runner=parameters.get("fresh_runner_parameters")
        if isinstance(native,FreshNativeBootstrap):
            fresh=native.core_args()
            runner=native.runner_args()
        if profile is not None:
            wiring=profile.construct_wiring_by_host(
                consumed_claim_sha256=_sha(_canonical(claim)),
            )
            if args["mode"]=="upgrade":
                if isinstance(native,UpgradeNativeBootstrap):
                    upgrade,owned_mount=native.construct_upgrade_by_host(
                        preview=args["preview_parameters"],stage=args["offline_install_parameters"],
                        settings=wiring["settings"],
                    )
                upgrade={**upgrade,**wiring}
            else:
                fresh={**fresh,**wiring}
        host=assemble_original_v10_both_modes_receipt_bound_host_by_host(
            **args,upgrade_host_parameters=upgrade,
            fresh_core_parameters=fresh,
            fresh_runner_parameters=runner,
            explicit_preproduction_only=True,
        )
        result=OriginalV10OwnerFileCoreActivation(
            host=host,material_parameters=dict(parameters),approval_file=approval,
            expected_claim=claim,expected_approval=signed,marker=marker,
            marker_bytes=body,owned_source_mount=owned_mount,
        )
        result._verify()
        return result
    except BaseException:
        if host is not None:
            try:
                if host._host.runner_pid is None and not host._host._served:
                    if host.mode=="fresh":
                        host._host.core.close()
                    else:
                        host._host.host.close_unstarted_by_host()
            except BaseException:
                pass
        if owned_mount is not None:
            try:
                owned_mount.close()
            except BaseException:
                pass
        _deny()
