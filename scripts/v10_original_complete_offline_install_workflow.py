"""ONE first-party original v10 candidate OFFLINE installation workflow.

Not a deployable installer. Full original staged v9 DATA+CODE, separate v9
rollback, private configuration/crypto, strict 9 real services + unknown
plugin SQLite/secret inventory, no-send HMAC original SMTP reconciliation
and the EXISTING Core pretransport FULL-WAL all run as ONE one-use operation.

Any phase denial/crash leaves a quarantined, never auto-retried v10 candidate.
The original operator's running v9 data is NEVER accessed and no activation,
provider, SMTP/IMAP, host ingress, Portainer or release change is possible.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from v10_offline_transactional_candidate_controller import (
    begin_offline_transaction,verify_offline_transaction,
    _verify_workspace,_validated_job_name,
)
from v10_offline_transactional_candidate_acceptance import (
    audit_original_offline_candidate_configuration,_private_env_digest,
)
from v10_external_config_audit import read_private_env_values
from v10_original_db_secret_inventory_gate import (
    audit_strict_original_db_secret_inventory_v10,
)
from v10_original_scheduled_mail_no_send_adapter import (
    create_original_scheduled_mail_holds,
    verify_original_scheduled_mail_holds,
)
from v10_original_scheduled_mail_core_wal_adoption import (
    adopt_original_v9_mail_holds_into_core_wal,
    verify_original_v9_mail_core_wal_adoption,
)
from v10_original_scheduled_mail_no_send_adapter import _host

_VERSION="postmaster.v10.preproduction.original-complete-offline-install.v1"
_ROOT="v10-offline-complete-admission"
_MARKER="complete.v1.json"
_SHA=re.compile(r"[0-9a-f]{64}\Z")


class V10OriginalCompleteOfflineInstallDenied(RuntimeError):
    """Fixed redacted deny: no original email, secret, original path or IDs."""


def _deny()->None:
    raise V10OriginalCompleteOfflineInstallDenied(
        "original v10 complete offline install admission denied"
    )


def _seal(key:bytes,payload:dict[str,Any])->str:
    data=(_VERSION+"\0"+json.dumps(
        payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,
    )).encode("ascii")
    return hmac.new(key,data,hashlib.sha256).hexdigest()


def _sync(path:Path)->None:
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _paths(workspace:Path,job_id:str)->tuple[Path,Path,Path]:
    root=_verify_workspace(workspace)
    job=root/_validated_job_name(job_id)
    stage=job/"candidate-v10"
    if (
        job.is_symlink() or stage.is_symlink()
        or not stage.is_dir()
    ):
        _deny()
    target=stage/_ROOT
    return stage,target,target/_MARKER


def _key_guard(
    mode:str,admission_key:bytes,
    no_send_key:bytes|None,adoption_key:bytes|None,
    generation:str|None,
)->None:
    _host(admission_key)
    if mode=="upgrade":
        _host(no_send_key)
        _host(adoption_key)
        if (
            admission_key in (no_send_key,adoption_key)
            or no_send_key==adoption_key
            or type(generation) is not str
            or not _SHA.fullmatch(generation)
        ):
            _deny()
    elif mode=="fresh":
        if (
            no_send_key is not None
            or adoption_key is not None
            or generation is not None
        ):
            _deny()
    else:
        _deny()


def _config_fingerprint(
    workspace:Path,
    candidate_environment:Path,
    old_environment:Path|None,
    receipt_key:bytes,
)->str:
    # Private inode/bytes are read only inside the trusted host. The
    # externally visible receipt contains only a KEYED HMAC, never raw
    # env SHA, path, original password, address or key.
    return _seal(receipt_key,{
        "config":"private-source-env-and-original-inodes",
        "candidate":_private_env_digest(candidate_environment,workspace),
        "original":(
            _private_env_digest(old_environment,workspace)
            if old_environment is not None else None
        ),
    })


def _verify_strict_original(
    *,backup:Path,stage:Path,manifest:str,
    old_env:Path,candidate_env:Path,
)->dict:
    # Unlike a loose full-byte backup, original typed 9 service verification
    # refuses unknown old v9 plugin SQLite files or secret containers until
    # there is a trusted versioned legacy adapter.
    record=audit_strict_original_db_secret_inventory_v10(
        backup=backup,stage=stage,
        expected_manifest_sha256=manifest,
        old_environment=read_private_env_values(old_env),
        candidate_environment=read_private_env_values(candidate_env),
    )
    if (
        record.get("strict_original_db_secret_inventory_source_pinned") is not True
        or record.get("strict_nine_service_source_pinned") is not True
        or record.get("strict_original_smtp_replay_fence_source_pinned") is not True
        or record.get("unclassified_original_sqlite_databases")!=0
        or record.get("unclassified_original_secret_containers")!=0
        or record.get("live_cutover_authorized") is not False
    ):
        _deny()
    return record


def _readback_evidence(
    *,workspace:Path,job_id:str,mode:str,
    candidate_environment:Path,runtime_uid:int,
    admission_key:bytes,
    original_backup:Path|None,
    pinned_manifest_sha256:str|None,
    old_environment:Path|None,
    no_send_key:bytes|None,
    adoption_key:bytes|None,
    runtime_generation_sha256:str|None,
    scheduler_relative:str,
    reliability_relative:str,
)->dict[str,Any]:
    _key_guard(mode,admission_key,no_send_key,adoption_key,
               runtime_generation_sha256)
    stage,root,completed=_paths(workspace,job_id)
    tx=verify_offline_transaction(
        workspace,job_id,mode=mode,
        original_backup=original_backup,
        pinned_manifest_sha256=pinned_manifest_sha256,
    )
    config=audit_original_offline_candidate_configuration(
        workspace,job_id,mode=mode,
        candidate_environment=candidate_environment,
        runtime_uid=runtime_uid,
        original_backup=original_backup,
        pinned_manifest_sha256=pinned_manifest_sha256,
        old_environment=old_environment,
    )
    if (
        tx["verified_stage"] is not True
        or config["source_backed_sqlite_and_crypto_preflight_verified"] is not True
        or tx["original_v9_data_and_code_restore_verified"]!=(mode=="upgrade")
        or config["original_external_passwords_and_settings_preserved"]!=(mode=="upgrade")
        or config["live_cutover_authorized"] is not False
    ):
        _deny()
    mail_count=0
    mailbox_historical=0
    original_nine=False
    if mode=="upgrade":
        if (
            original_backup is None or pinned_manifest_sha256 is None
            or old_environment is None or no_send_key is None
            or adoption_key is None or runtime_generation_sha256 is None
        ):
            _deny()
        strict=_verify_strict_original(
            backup=original_backup,stage=stage,
            manifest=pinned_manifest_sha256,
            old_env=old_environment,candidate_env=candidate_environment,
        )
        original_nine=True
        holds=verify_original_scheduled_mail_holds(
            backup=original_backup,stage=stage,
            expected_manifest_sha256=pinned_manifest_sha256,
            host_integrity_key=no_send_key,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        adopted=verify_original_v9_mail_core_wal_adoption(
            backup=original_backup,stage=stage,
            expected_manifest_sha256=pinned_manifest_sha256,
            no_send_host_key=no_send_key,
            adoption_host_key=adoption_key,
            runtime_generation_sha256=runtime_generation_sha256,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        mail_count=adopted["original_scheduled_jobs_imported_to_real_core_full_wal"]
        mailbox_historical=holds["historical_jobs_retained_not_requeued"]
        if (
            adopted["core_held"]!=mail_count
            or mail_count!=holds["future_scheduled_jobs_held_for_owner_review"]+
                           holds["past_due_jobs_quarantined"]
            or adopted["core_attempted"]!=0
            or adopted["explicit_owner_consent_granted"] is not False
            or strict["original_sqlite_databases_classified"]<8
        ):
            _deny()
    else:
        if original_backup is not None or old_environment is not None:
            _deny()
        if (
            (stage/"v10-mail-adapter").exists()
            or (stage/"v10-mail-core-wal-adoption").exists()
            or (workspace/job_id/"rollback-v9").exists()
        ):
            _deny()
    # Re-check all private original env bytes AFTER source/journal audits.
    env_fingerprint=_config_fingerprint(
        workspace,candidate_environment,old_environment,admission_key,
    )
    return {
        "kind":_VERSION,
        "mode":mode,
        "original_manifest_sha256":pinned_manifest_sha256,
        "runtime_generation_sha256":runtime_generation_sha256,
        "private_application_config_hmac_sha256":env_fingerprint,
        "all_original_v9_data_code_restore_verified":mode=="upgrade",
        "full_original_nine_service_and_unknown_db_secret_gate":original_nine,
        "full_original_private_env_and_crypto_verified":True,
        "scheduled_legacy_jobs_held_in_real_core_wal":mail_count,
        "historical_mail_only_in_lossless_source":mailbox_historical,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def _write_once(path:Path,payload:dict,secret:bytes)->None:
    content={**payload,"hmac_sha256":_seal(secret,payload)}
    raw=(json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
    if len(raw)>4096:
        _deny()
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as stream:
            fd=None
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _sync(path.parent)
    finally:
        if fd is not None:
            os.close(fd)


def _read_once(path:Path,secret:bytes)->dict:
    fd=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        meta=os.fstat(fd)
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid!=os.geteuid()
            or stat.S_IMODE(meta.st_mode)!=0o600
            or meta.st_nlink!=1
            or not 1<=meta.st_size<=4096
        ):
            _deny()
        with os.fdopen(fd,"rb") as stream:
            fd=None
            raw=stream.read(4097)
        def unique(pairs):
            obj={}
            for key,value in pairs:
                if key in obj:
                    _deny()
                obj[key]=value
            return obj
        full=json.loads(raw,object_pairs_hook=unique)
        if (
            type(full) is not dict
            or type(full.get("hmac_sha256")) is not str
        ):
            _deny()
        signature=full.pop("hmac_sha256")
        if not hmac.compare_digest(signature,_seal(secret,full)):
            _deny()
        return full
    except Exception:
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def _receipt(record:dict)->dict:
    return {
        "kind":record["kind"],
        "install_mode":record["mode"],
        "original_full_v9_data_code_restore_verified":
            record["all_original_v9_data_code_restore_verified"],
        "original_9_service_and_unknown_secrets_verified":
            record["full_original_nine_service_and_unknown_db_secret_gate"],
        "original_external_config_and_crypto_verified":
            record["full_original_private_env_and_crypto_verified"],
        "original_pending_mail_in_core_full_wal_held":
            record["scheduled_legacy_jobs_held_in_real_core_wal"],
        "original_historical_mail_not_requeued":
            record["historical_mail_only_in_lossless_source"],
        "fresh_has_zero_phantom_v9_mail":
            record["mode"]=="fresh",
        "owner_explicitly_authorized_active_mail":False,
        "all_original_data_immutable_and_v9_operational":True,
        "automatic_delivery_allowed":False,
        "smtp_provider_or_scheduler_worker_launched":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def complete_original_v10_offline_install(
    workspace:Path,job_id:str,*,mode:str,
    candidate_environment:Path,runtime_uid:int,
    admission_host_key:bytes,
    original_backup:Path|None=None,
    pinned_manifest_sha256:str|None=None,
    old_environment:Path|None=None,
    no_send_host_key:bytes|None=None,
    adoption_host_key:bytes|None=None,
    runtime_generation_sha256:str|None=None,
    scheduler_relative:str="scheduler.db",
    reliability_relative:str="analytics.db",
)->dict:
    """One-use real COMPLETE offline workflow, always nondeployed."""
    try:
        _key_guard(mode,admission_host_key,no_send_host_key,
                   adoption_host_key,runtime_generation_sha256)
        _verify_workspace(workspace)
        _validated_job_name(job_id)
        begin_offline_transaction(
            workspace,job_id,mode=mode,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
        stage,root,completed=_paths(workspace,job_id)
        audit_original_offline_candidate_configuration(
            workspace,job_id,mode=mode,
            candidate_environment=candidate_environment,runtime_uid=runtime_uid,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_environment,
        )
        if mode=="upgrade":
            if (
                old_environment is None or original_backup is None
                or pinned_manifest_sha256 is None
                or no_send_host_key is None or adoption_host_key is None
                or runtime_generation_sha256 is None
            ):
                _deny()
            _verify_strict_original(
                backup=original_backup,stage=stage,
                manifest=pinned_manifest_sha256,
                old_env=old_environment,candidate_env=candidate_environment,
            )
            create_original_scheduled_mail_holds(
                backup=original_backup,stage=stage,
                expected_manifest_sha256=pinned_manifest_sha256,
                host_integrity_key=no_send_host_key,
                scheduler_relative=scheduler_relative,
                reliability_relative=reliability_relative,
            )
            adopt_original_v9_mail_holds_into_core_wal(
                backup=original_backup,stage=stage,
                expected_manifest_sha256=pinned_manifest_sha256,
                no_send_host_key=no_send_host_key,
                adoption_host_key=adoption_host_key,
                runtime_generation_sha256=runtime_generation_sha256,
                scheduler_relative=scheduler_relative,
                reliability_relative=reliability_relative,
            )
        # All full-source, private env, original restore, strict 9 service,
        # HMAC no-send and Core WAL readbacks have passed *before* admission.
        payload=_readback_evidence(
            workspace=workspace,job_id=job_id,mode=mode,
            candidate_environment=candidate_environment,
            runtime_uid=runtime_uid,admission_key=admission_host_key,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_environment,
            no_send_key=no_send_host_key,
            adoption_key=adoption_host_key,
            runtime_generation_sha256=runtime_generation_sha256,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        root.mkdir(mode=0o700)
        _sync(stage)
        _write_once(completed,payload,admission_host_key)
        return verify_original_v10_complete_offline_install(
            workspace,job_id,mode=mode,
            candidate_environment=candidate_environment,
            runtime_uid=runtime_uid,admission_host_key=admission_host_key,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_environment,
            no_send_host_key=no_send_host_key,
            adoption_host_key=adoption_host_key,
            runtime_generation_sha256=runtime_generation_sha256,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
    except Exception:
        _deny()


def verify_original_v10_complete_offline_install(
    workspace:Path,job_id:str,*,mode:str,
    candidate_environment:Path,runtime_uid:int,
    admission_host_key:bytes,
    original_backup:Path|None=None,
    pinned_manifest_sha256:str|None=None,
    old_environment:Path|None=None,
    no_send_host_key:bytes|None=None,
    adoption_host_key:bytes|None=None,
    runtime_generation_sha256:str|None=None,
    scheduler_relative:str="scheduler.db",
    reliability_relative:str="analytics.db",
)->dict:
    """Read back EVERY actual original source, not a JSON status shortcut."""
    try:
        _key_guard(mode,admission_host_key,no_send_host_key,
                   adoption_host_key,runtime_generation_sha256)
        stage,root,completed=_paths(workspace,job_id)
        expected=_readback_evidence(
            workspace=workspace,job_id=job_id,mode=mode,
            candidate_environment=candidate_environment,
            runtime_uid=runtime_uid,admission_key=admission_host_key,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_environment,
            no_send_key=no_send_host_key,
            adoption_key=adoption_host_key,
            runtime_generation_sha256=runtime_generation_sha256,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        if (
            root.is_symlink() or not root.is_dir()
            or root.lstat().st_uid!=os.geteuid()
            or stat.S_IMODE(root.lstat().st_mode)!=0o700
            or {p.name for p in root.iterdir()}!={_MARKER}
        ):
            _deny()
        saved=_read_once(completed,admission_host_key)
        if saved!=expected:
            _deny()
        return _receipt(expected)
    except Exception:
        _deny()


__all__=[
    "V10OriginalCompleteOfflineInstallDenied",
    "complete_original_v10_offline_install",
    "verify_original_v10_complete_offline_install",
]
