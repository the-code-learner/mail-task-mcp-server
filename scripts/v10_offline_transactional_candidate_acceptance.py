"""Read-only original v9/v10 private configuration gate AFTER offline transaction.

The complete original staged DATA+CODE+rollback is reverified FIRST, then
the exact source-backed original runtime preflight checks encrypted account
decryptability, configuration parity, SQL stores, owner UID, SMTP handoff,
state paths and separate complete v9 restore. Never starts Docker, mail
providers, a browser or a production service.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
from typing import Any

from v10_offline_transactional_candidate_controller import (
    verify_offline_transaction,
)
from v10_install_preflight import preflight_upgrade,preflight_fresh


class V10OfflineCandidateConfigDenied(RuntimeError):
    """Fixed response: never reveal env names, keys, values or path."""


def _deny() -> None:
    raise V10OfflineCandidateConfigDenied(
        "original offline v10 transaction configuration acceptance denied"
    )


def _private_env_digest(path:Path,workspace:Path)->str:
    if (
        not isinstance(path,Path)
        or not path.is_absolute()
        or path.parent.parent!=Path("/tmp")
        or path==workspace
        or workspace in path.parents
        or path.is_symlink()
        or path.parent.is_symlink()
    ):
        _deny()
    fd=None
    try:
        meta=path.parent.stat()
        if (
            meta.st_uid!=os.geteuid()
            or not stat.S_ISDIR(meta.st_mode)
            or stat.S_IMODE(meta.st_mode)!=0o700
        ):
            _deny()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        st=os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid!=os.geteuid()
            or stat.S_IMODE(st.st_mode)!=0o600
            or st.st_nlink!=1
            or not 1<=st.st_size<=131072
        ):
            _deny()
        h=hashlib.sha256()
        with os.fdopen(fd,"rb") as f:
            fd=None
            while block:=f.read(16384):
                h.update(block)
        # Bind the reviewed secret file to the very same inode on
        # post-audit recheck. A changed file with the same bytes or a
        # hardlink alias is never silently accepted.
        return f"{st.st_dev}:{st.st_ino}:{h.hexdigest()}"
    except OSError:
        _deny()
    finally:
        if fd is not None:
            os.close(fd)


def audit_original_offline_candidate_configuration(
    workspace:Path,job_id:str,*,mode:str,
    candidate_environment:Path,
    runtime_uid:int,
    original_backup:Path|None=None,
    pinned_manifest_sha256:str|None=None,
    old_environment:Path|None=None,
) -> dict[str,Any]:
    """Only trusted host can combine original stage and private source data.

    The output deliberately never reproduces environment values, filenames
    or hashes. It is an informational OFFLINE preflight, NOT an activation
    receipt. Missing original adapters/SMTP reconciliation remains blocked.
    """
    try:
        if (
            type(runtime_uid) is not int
            or runtime_uid!=os.geteuid()
            or type(mode) is not str
            or mode not in ("fresh","upgrade")
        ):
            _deny()
        before=verify_offline_transaction(
            workspace,job_id,mode=mode,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
        new_hash=_private_env_digest(candidate_environment,workspace)
        old_hash=None
        if mode=="fresh":
            if old_environment is not None or original_backup is not None:
                _deny()
            preflight=preflight_fresh(
                staged=workspace/job_id/"candidate-v10",
                candidate_environment=candidate_environment,
                runtime_uid=runtime_uid,
            )
        else:
            if (
                old_environment is None
                or original_backup is None
                or pinned_manifest_sha256 is None
                or old_environment==candidate_environment
            ):
                _deny()
            old_hash=_private_env_digest(old_environment,workspace)
            preflight=preflight_upgrade(
                staged=workspace/job_id/"candidate-v10",
                original_backup=original_backup,
                pinned_manifest_sha256=pinned_manifest_sha256,
                old_environment=old_environment,
                candidate_environment=candidate_environment,
                runtime_uid=runtime_uid,
                rollback_rehearsal=workspace/job_id/"rollback-v9",
            )
        if (
            preflight.get("ok") is not True
            or preflight.get("live_cutover_authorized") is not False
            or (mode=="upgrade" and
                (preflight.get("installation_origin")!="prior-version-upgrade"
                 or preflight.get("staged_data_and_legacy_code_verified") is not True
                 or preflight.get("external_application_environment_values_preserved") is not True
                 or preflight.get("sqlite_original_content_verified") is not True))
            or (mode=="fresh" and
                (preflight.get("installation_origin")!="fresh"
                 or preflight.get("stage_integrity") is not True))
            or not before["verified_stage"]
        ):
            _deny()
        # Real stage and entire original v9 backup are verified a SECOND
        # time after private config analysis; race/tamper voids admission.
        after=verify_offline_transaction(
            workspace,job_id,mode=mode,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
        if (
            after!=before
            or _private_env_digest(candidate_environment,workspace)!=new_hash
            or (old_environment is not None and
                _private_env_digest(old_environment,workspace)!=old_hash)
        ):
            _deny()
        return {
            "kind":"postmaster.v10.preproduction.original-offline-config-audit.v1",
            "install_mode":mode,
            "original_staged_data_and_code_or_pristine_fresh_verified":True,
            "original_v9_full_restore_verified":before["original_v9_data_and_code_restore_verified"],
            "original_external_private_environment_checked":True,
            "original_external_passwords_and_settings_preserved":mode=="upgrade",
            "source_backed_sqlite_and_crypto_preflight_verified":True,
            "source_backed_scheduled_mail_handoff_audited":mode=="upgrade",
            "requires_final_versioned_mail_adapter_or_strict_original_inventory":mode=="upgrade",
            "full_v10_daemon_operational":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except Exception:
        # Even original preflight exceptions may contain a private path.
        _deny()
