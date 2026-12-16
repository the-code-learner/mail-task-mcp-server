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
    old_env:Path,candidate_env:Path,native_ninth_staging_only:bool=False,
)->dict:
    # Unlike a loose full-byte backup, original typed 9 service verification
    # refuses unknown old v9 plugin SQLite files or secret containers until
    # there is a trusted versioned legacy adapter.
    params=dict(backup=backup,stage=stage,expected_manifest_sha256=manifest,
                old_environment=read_private_env_values(old_env),
                candidate_environment=read_private_env_values(candidate_env))
    if type(native_ninth_staging_only) is not bool:_deny()
    if native_ninth_staging_only:
        from v10_original_db_secret_inventory_gate import preview_original_native_inventory_with_structured_data
        record=preview_original_native_inventory_with_structured_data(
            **params,explicit_development_opt_in=True)
        if (record.get("strict_original_native_inventory_preview_verified") is not True
            or record.get("strict_original_db_secret_inventory_source_pinned") is not False
            or record.get("native_ninth_runtime_admission_verified") is not False
            or record.get("original_sqlite_databases_classified")!=9
            or record.get("structured_data_backup_receipt",{}).get("state")
                !="verified_native_snapshot_and_stage"):_deny()
    else:
        record=audit_strict_original_db_secret_inventory_v10(**params)
    if (
        record.get("strict_original_db_secret_inventory_source_pinned") is not (not native_ninth_staging_only)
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
    native_ninth_staging_only:bool=False,
)->dict[str,Any]:
    if type(native_ninth_staging_only) is not bool or (native_ninth_staging_only and mode!="upgrade"):_deny()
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
    ninth_receipt=None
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
            native_ninth_staging_only=native_ninth_staging_only,
        )
        # Never issue the established eight-store runtime admission flag
        # on a ninth-store staging-only transaction.
        original_nine=not native_ninth_staging_only
        if native_ninth_staging_only:
            ninth_receipt=strict["structured_data_backup_receipt"]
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
    result={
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
    if native_ninth_staging_only:
        # Keep legacy receipts byte-compatible. The optional new field is
        # HMAC-bound to the same one-use original installer transaction.
        result["native_ninth_staging_only"]=ninth_receipt
    return result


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
    result={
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
    if "native_ninth_staging_only" in record:
        result.update({
            "original_native_ninth_stage_verified":True,
            "structured_data_backup_receipt":record["native_ninth_staging_only"],
            "native_ninth_runtime_admission_verified":False,
        })
    return result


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
    native_ninth_staging_only:bool=False,
)->dict:
    """One-use real COMPLETE offline workflow, always nondeployed."""
    try:
        if type(native_ninth_staging_only) is not bool or (native_ninth_staging_only and mode!="upgrade"):_deny()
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
                native_ninth_staging_only=native_ninth_staging_only,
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
            native_ninth_staging_only=native_ninth_staging_only,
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
            native_ninth_staging_only=native_ninth_staging_only,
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
    native_ninth_staging_only:bool=False,
)->dict:
    """Read back EVERY actual original source, not a JSON status shortcut."""
    try:
        if type(native_ninth_staging_only) is not bool or (native_ninth_staging_only and mode!="upgrade"):_deny()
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
            native_ninth_staging_only=native_ninth_staging_only,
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


def verify_original_v10_complete_offline_install_after_mail_claim(
    workspace:Path,job_id:str,*,
    candidate_environment:Path,runtime_uid:int,
    admission_host_key:bytes,original_backup:Path,
    pinned_manifest_sha256:str,old_environment:Path,
    no_send_host_key:bytes,adoption_host_key:bytes,
    runtime_generation_sha256:str,
    scheduler_relative:str="scheduler.db",
    reliability_relative:str="analytics.db",
)->dict:
    """Verify immutable original install AFTER legitimate SMTP WAL transitions.

    Normal verify_original_v10_complete_offline_install is strictly
    installation-time only: it requires every Core SMTP WAL row to be
    unarmed ('held'). That verifier must NEVER be weakened for promotion.
    On an existing, once-assembled private runtime, this separate
    *read-only* host verifier validates the independently signed ORIGINAL
    complete-install receipt, V3 source+rollback, 9 services, original
    secrets and no-send adoption witness, while allowing only a verified
    append-only suffix after the signed all-held journal prefix.
    It cannot approve, create or send mail; it authorizes NO restart.
    """
    try:
        from postmaster.core_v10_smtp_handoff_journal import (
            DurableSMTPHandoffJournalV10,
        )
        from v10_original_scheduled_mail_core_wal_adoption import (
            _admitted as _source_grants,
            _journal as _adoption_paths,
            _private as _private_adoption,
            _read_receipt as _read_adoption_receipt,
            _expected as _adoption_expected,
        )
        _key_guard(
            "upgrade",admission_host_key,no_send_host_key,
            adoption_host_key,runtime_generation_sha256,
        )
        if runtime_uid!=os.geteuid():
            _deny()
        stage,root,completed=_paths(workspace,job_id)
        tx=verify_offline_transaction(
            workspace,job_id,mode="upgrade",
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
        config=audit_original_offline_candidate_configuration(
            workspace,job_id,mode="upgrade",
            candidate_environment=candidate_environment,
            runtime_uid=runtime_uid,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=old_environment,
        )
        if (
            tx["verified_stage"] is not True
            or tx["original_v9_data_and_code_restore_verified"] is not True
            or config["source_backed_sqlite_and_crypto_preflight_verified"] is not True
            or config["original_external_passwords_and_settings_preserved"] is not True
            or config["live_cutover_authorized"] is not False
        ):
            _deny()
        strict=_verify_strict_original(
            backup=original_backup,stage=stage,
            manifest=pinned_manifest_sha256,
            old_env=old_environment,candidate_env=candidate_environment,
        )
        if strict["original_sqlite_databases_classified"]<8:
            _deny()
        grants,holds,replay=_source_grants(
            backup=original_backup,stage=stage,
            expected_manifest_sha256=pinned_manifest_sha256,
            no_send_host_key=no_send_host_key,
            adoption_host_key=adoption_host_key,
            runtime_generation_sha256=runtime_generation_sha256,
            scheduler_relative=scheduler_relative,
            reliability_relative=reliability_relative,
        )
        orig_root,store,adoption_marker=_adoption_paths(stage)
        _private_adoption(orig_root)
        _private_adoption(store)
        if {p.name for p in orig_root.iterdir()}!={"original-core-smtp","complete.v1.json"}:
            _deny()
        initial=_read_adoption_receipt(adoption_marker,adoption_host_key)
        journal=DurableSMTPHandoffJournalV10(store)
        current=journal.audit_all(
            expected_source_manifest_sha256=pinned_manifest_sha256,
        )
        n=len(grants)
        if current["operation_count"]!=n or current["event_count"]<n:
            _deny()
        # The signed adoption receipt binds the EXACT initial 'prepared'
        # event-chain prefix. A post-claim event suffix may be appended, but
        # can never alter, replace, reorder or remove any source grant.
        with journal._connect() as db:
            meta=db.execute("SELECT salt FROM journal_meta WHERE id=1").fetchone()
            if meta is None:
                _deny()
            ops={
                journal._hash(meta["salt"],"original-v9-scheduled-job",g.original_job_id)
                for g in grants
            }
            prefix=db.execute(
                "SELECT op_hash,kind,event_hash FROM smtp_handoff_events "
                "ORDER BY seq LIMIT ?",(n,),
            ).fetchall()
            if (
                len(prefix)!=n
                or any(row["kind"]!="prepared" for row in prefix)
                or {row["op_hash"] for row in prefix}!=ops
                or db.execute(
                    "SELECT COUNT(*) FROM smtp_handoff_events "
                    "WHERE kind='prepared'"
                ).fetchone()[0]!=n
            ):
                _deny()
            prefix_hash=prefix[-1]["event_hash"] if n else "0"*64
            for grant in grants:
                op=journal._hash(
                    meta["salt"],"original-v9-scheduled-job",grant.original_job_id,
                )
                composer=journal._hash(
                    meta["salt"],"composer-idempotency",
                    grant.original_composer_idempotency_key,
                )
                row=db.execute(
                    "SELECT * FROM smtp_handoffs WHERE op_hash=?",(op,),
                ).fetchone()
                if row is None or any(
                    not hmac.compare_digest(row[name],value)
                    for name,value in (
                        ("composer_hash",composer),
                        ("source_manifest",grant.original_manifest_sha256),
                        ("original_replay_sha",grant.original_replay_sha256),
                        ("approved_payload_sha",grant.original_approved_payload_sha256),
                        ("active_generation",grant.original_generation_sha256),
                    )
                ):
                    _deny()
        signed_initial=_adoption_expected(
            manifest=pinned_manifest_sha256,
            generation=runtime_generation_sha256,replay=replay,
            no_send=holds,
            journal={
                "held":n,"event_count":n,
                "journal_event_chain_sha256":prefix_hash,
            },
        )
        if initial!={**signed_initial,
                    "hmac_sha256":initial.get("hmac_sha256")}:
            _deny()
        # Preserve EXACT original install HMAC receipt semantics. Its mail
        # count is a signed genesis fact, not a mutable post-SMTP held count.
        if (
            root.is_symlink() or not root.is_dir()
            or root.lstat().st_uid!=os.geteuid()
            or stat.S_IMODE(root.lstat().st_mode)!=0o700
            or {p.name for p in root.iterdir()}!={_MARKER}
        ):
            _deny()
        expected={
            "kind":_VERSION,
            "mode":"upgrade",
            "original_manifest_sha256":pinned_manifest_sha256,
            "runtime_generation_sha256":runtime_generation_sha256,
            "private_application_config_hmac_sha256":_config_fingerprint(
                workspace,candidate_environment,old_environment,admission_host_key,
            ),
            "all_original_v9_data_code_restore_verified":True,
            "full_original_nine_service_and_unknown_db_secret_gate":True,
            "full_original_private_env_and_crypto_verified":True,
            "scheduled_legacy_jobs_held_in_real_core_wal":n,
            "historical_mail_only_in_lossless_source":
                holds["historical_jobs_retained_not_requeued"],
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
        if _read_once(completed,admission_host_key)!=expected:
            _deny()
        output=_receipt(expected)
        output["postclaim_native_smtp_wal_event_suffix_verified"]=True
        output["mail_replay_or_restart_authorized"]=False
        return output
    except Exception:
        _deny()


__all__=[
    "V10OriginalCompleteOfflineInstallDenied",
    "complete_original_v10_offline_install",
    "verify_original_v10_complete_offline_install",
    "verify_original_v10_complete_offline_install_after_mail_claim",
]
