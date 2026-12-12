#!/usr/bin/env python3
"""Real original v9 synthetic state: five separate nonroot OCI processes.

State lives ONLY on a GitHub Actions-run-created disposable Docker *named
volume* at /mnt/postmaster-v10-fixture-state. The original source v9
MailAccountStore, FileStore, EmailAnalyticsStore and SchedulerEngine create
actual SQLite databases, encrypted keys, files, tracking and scheduled mail.
The entire complete data+code backup is pinned by a SHA256 returned to the
trusted CI shell independently from the guest writable volume.

Five strictly ordered separate OCI invocations:
  seed -> v10 verified stage & rollback clone -> reopen restored v9 data
  -> deliberate stage-only corruption/rejection -> fresh install preflight.
No Docker/Portainer action, live mail, deployment, actual v9 source or
real host mount is ever reachable from this file.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import sys
import tempfile

from v10_migration_safety import MigrationSafetyError,verify_backup
from v10_cutover_audit import V10DataAuditDenied
from v10_state_transition import (
    V10StageDenied,prepare_fresh,stage_verified_upgrade,verify_upgrade_stage,
)
from v10_v9_restore_rehearsal import (
    rehearse_v9_restore,verify_v9_restore_rehearsal,
)
from v10_install_preflight import preflight_upgrade,preflight_fresh

_STATE=Path("/mnt/postmaster-v10-fixture-state")
_PREFIX="--ci-persistent-"
_PHASES=("v9-seed","v10-stage","v9-reopen","stage-tamper","fresh")
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_RECEIPT=8192


class V10CrossContainerRehearsalDenied(RuntimeError):
    """False release readiness whenever the persistent synthetic proof fails."""


def _deny(message:str):
    raise V10CrossContainerRehearsalDenied(message)


def _guard(phase:str)->None:
    if (
        phase not in _PHASES
        or sys.argv[1:]!=[_PREFIX+phase]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or not _STATE.is_dir() or _STATE.is_symlink()
        or _STATE.resolve(strict=True)!=_STATE
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or "postmaster.runtime" in sys.modules
        or "postmaster.server" in sys.modules
    ):
        _deny("independent networkless original v9 synthetic volume required")
    # No production v9 directory, no user mounts, no real provider tokens.
    if any(os.getenv(v) for v in (
        "MAIL_EMAIL","MAIL_PASSWORD","IMAP_HOST","SMTP_HOST",
        "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
    )):
        _deny("existing mail, Access or deployment secrets forbidden")
    st=_STATE.stat()
    if (
        st.st_uid!=65532 or not stat.S_ISDIR(st.st_mode)
        or stat.S_IMODE(st.st_mode)&0o022
        or not os.access(_STATE,os.W_OK)
    ):
        _deny("temporary Docker named volume must be private and nonroot owned")
    # The container must actually have a mounted persistent Docker volume.
    # This cannot replace the independent host-side Docker inspect check.
    mount_info=Path("/proc/self/mountinfo").read_text()
    if not any(
        line.split(" - ",1)[0].split()[4]==str(_STATE)
        for line in mount_info.splitlines() if " - " in line
    ):
        _deny("missing actual separate persistent OCI mount")
    if phase=="v9-seed":
        if any(_STATE.iterdir()):
            _deny("synthetic original volume was not freshly empty")
        _STATE.chmod(0o700)
    elif stat.S_IMODE(_STATE.stat().st_mode)!=0o700:
        _deny("previous synthetic volume phase did not seal private owner mode")


def _hash_file(path:Path)->str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree_digest(root:Path)->str:
    """Full original file *bytes*, relative paths, modes and empty folders."""
    if not root.is_dir() or root.is_symlink():
        _deny("original tree missing or link redirected")
    records=[]
    for parent,dirs,files in os.walk(root,followlinks=False):
        for name in sorted(dirs+files):
            candidate=Path(parent)/name
            relative=candidate.relative_to(root).as_posix()
            st=candidate.lstat()
            if stat.S_ISLNK(st.st_mode):
                _deny("unknown synthetic external symlink in preserved roots")
            if stat.S_ISDIR(st.st_mode):
                kind="dir"
                digest=""
            elif stat.S_ISREG(st.st_mode):
                kind="file"
                digest=_hash_file(candidate)
            else:
                _deny("unexpected synthetic source file type")
            records.append([relative,kind,stat.S_IMODE(st.st_mode),digest])
    return hashlib.sha256(json.dumps(
        sorted(records,key=lambda item:item[0]),sort_keys=True,
        separators=(",",":"),
    ).encode()).hexdigest()


def _write_private_receipt(path:Path,document:dict)->None:
    if path.exists() or path.is_symlink() or path.parent!=_STATE:
        _deny("persistent synthetic receipt must be newly created")
    encoded=(json.dumps(document,sort_keys=True,separators=(",",":"))
             +"\n").encode()
    if len(encoded)>_MAX_RECEIPT:
        _deny("unbounded persistent test receipt")
    fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as out:
            out.write(encoded)
            out.flush()
            os.fsync(fd)
    finally:
        os.close(fd)


def _receipt(path:Path,kind:str)->dict:
    if (
        path.is_symlink() or not path.is_file()
        or path.stat().st_size>_MAX_RECEIPT or path.stat().st_size<10
        or stat.S_IMODE(path.stat().st_mode)!=0o600
        or path.stat().st_uid!=65532
    ):
        _deny("missing or unsafe original private persistent receipt")
    try:
        row=json.loads(path.read_bytes())
    except (UnicodeError,ValueError) as exc:
        raise V10CrossContainerRehearsalDenied(
            "original persistent receipt is noncanonical"
        ) from exc
    if type(row) is not dict or row.get("kind")!=kind:
        _deny("original persistent receipt phase changed")
    return row


def _seed_receipt()->dict:
    row=_receipt(_STATE/"seed.json","v10.ci.original-v9-volume-seed.v1")
    pin=os.getenv("POSTMASTER_V10_CI_BACKUP_PIN","")
    if (
        not _SHA.fullmatch(pin)
        or not hmac.compare_digest(row.get("backup_manifest_sha256",""),pin)
        or not _SHA.fullmatch(row.get("source_data_sha256",""))
        or not _SHA.fullmatch(row.get("source_code_sha256",""))
        or not _SHA.fullmatch(row.get("original_account_key_sha256",""))
        or not _SHA.fullmatch(row.get("stored_file_sha256",""))
    ):
        _deny("host-owned original offline backup SHA256 not independently pinned")
    if (
        _tree_digest(_STATE/"source-data")!=row["source_data_sha256"]
        or _tree_digest(_STATE/"source-code")!=row["source_code_sha256"]
        or _hash_file(_STATE/"source-data/mail_accounts.key")
           !=row["original_account_key_sha256"]
        or _hash_file(_STATE/"backup/postmaster-v9-backup-manifest.json")
           !=row["backup_manifest_sha256"]
        or not verify_backup(_STATE/"backup")["ok"]
    ):
        _deny("original v9 data+code or backup was modified after seed container exited")
    return row


def _copy_tree(source:Path,destination:Path)->None:
    if destination.exists() or destination.is_symlink() or source.is_symlink():
        _deny("original CI source/destination overlap or reused")
    shutil.copytree(source,destination,symlinks=True,
                    copy_function=shutil.copy2)


def _seed()->dict:
    from test_v10_full_real_app_upgrade_pipeline import (
        CompleteOriginalStateToCandidateUpgrade,
    )
    fixture=CompleteOriginalStateToCandidateUpgrade(
        "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
    )
    fixture.setUp()
    try:
        original=fixture.original
        _copy_tree(original.data,_STATE/"source-data")
        _copy_tree(original.code,_STATE/"source-code")
        _copy_tree(original.backup,_STATE/"backup")
        for a,b in (
            (fixture.old_env,_STATE/"old-env.private"),
            (fixture.new_env,_STATE/"candidate-env.private"),
        ):
            shutil.copy2(a,b)
            b.chmod(0o600)
        pin=original.pin
        if (
            not _SHA.fullmatch(pin)
            or not verify_backup(_STATE/"backup")["ok"]
            or _hash_file(_STATE/"backup/postmaster-v9-backup-manifest.json")!=pin
        ):
            _deny("copied complete original v9 synthetic snapshot lost identity")
        row={
            "kind":"v10.ci.original-v9-volume-seed.v1",
            "backup_manifest_sha256":pin,
            "source_data_sha256":_tree_digest(_STATE/"source-data"),
            "source_code_sha256":_tree_digest(_STATE/"source-code"),
            "original_account_key_sha256":original.account_key_hash,
            "stored_file_sha256":original.digest,
            "original_tracking_delivery_id":original.delivery_id,
            "original_tracking_token":original.delivery_token,
            "original_smtp_job_id":"job_original_mail_send",
            "original_sqlite_databases":4,
            "synthetic_state_only":True,
            "live_cutover_authorized":False,
        }
        _write_private_receipt(_STATE/"seed.json",row)
        return {
            "original_backup_manifest_sha256":pin,
            "original_sqlite_databases":4,
            "original_data_code_and_crypto_keys_frozen":True,
            "original_backup_verified_after_volume_copy":True,
        }
    finally:
        fixture.doCleanups()


def _expect_full_preflight(seed:dict,*,stage:str="stage")->dict:
    result=preflight_upgrade(
        staged=_STATE/stage,original_backup=_STATE/"backup",
        pinned_manifest_sha256=seed["backup_manifest_sha256"],
        old_environment=_STATE/"old-env.private",
        candidate_environment=_STATE/"candidate-env.private",
        runtime_uid=os.geteuid(),rollback_rehearsal=_STATE/"rollback",
    )
    if (
        result.get("ok") is not True
        or result.get("installation_origin")!="prior-version-upgrade"
        or result.get("sqlite_databases")!=4
        or result.get("decrypted_account_tokens")!=2
        or result.get("referenced_stored_files_verified")!=1
        or result.get("configured_account_password_tokens_verified")!=2
        or result.get("preserved_pending_scheduled_mail_count")!=1
        or result.get("offline_v9_rollback_rehearsal_verified") is not True
        or result.get("external_application_environment_values_preserved") is not True
        or result.get("runtime_owner_access") is not True
        or result.get("live_cutover_authorized") is not False
    ):
        _deny("real original v9 complete application preflight not lossless")
    return result


def _stage(seed:dict)->dict:
    pin=seed["backup_manifest_sha256"]
    staged=stage_verified_upgrade(
        _STATE/"backup",_STATE/"stage",
        expected_manifest_sha256=pin,
        protected=(_STATE/"source-data",_STATE/"source-code"),
    )
    if staged["verified_sqlite_databases"]!=4:
        _deny("offline v10 stage did not include all four original SQLite databases")
    rollback=rehearse_v9_restore(
        _STATE/"backup",_STATE/"rollback",
        expected_manifest_sha256=pin,
        protected=(_STATE/"source-data",_STATE/"source-code"),
    )
    if not rollback["original_v9_data_and_code_roots_restored"]:
        _deny("original code/data rollback clone incomplete")
    _expect_full_preflight(seed)
    _seed_receipt()
    _write_private_receipt(_STATE/"stage.json",{
        "kind":"v10.ci.original-v9-durable-stage.v1",
        "backup_manifest_sha256":pin,
        "v10_original_migration_staged":True,
        "independent_v9_rollback_staged":True,
        "original_sources_unchanged":True,
        "live_cutover_authorized":False,
    })
    return {
        "original_stage_verified_sqlite_databases":4,
        "decrypted_original_mail_account_tokens":2,
        "pending_smtp_send_jobs_preserved":1,
        "stored_file_references_preserved":1,
        "original_data_code_and_crypto_keys_unchanged":True,
        "independent_v9_rollback_verified":True,
    }


def _stage_receipt(seed:dict)->dict:
    row=_receipt(_STATE/"stage.json","v10.ci.original-v9-durable-stage.v1")
    if (
        row.get("backup_manifest_sha256")!=seed["backup_manifest_sha256"]
        or row.get("v10_original_migration_staged") is not True
        or row.get("independent_v9_rollback_staged") is not True
    ):
        _deny("untrusted cross-container stage receipt or backup change")
    return row


def _reopen(seed:dict)->dict:
    _stage_receipt(seed)
    pin=seed["backup_manifest_sha256"]
    verify_upgrade_stage(_STATE/"backup",_STATE/"stage",
                         expected_manifest_sha256=pin)
    verified=verify_v9_restore_rehearsal(
        _STATE/"backup",_STATE/"rollback",
        expected_manifest_sha256=pin,
    )
    if not verified["ok"]:
        _deny("actual post-restart v9 rollback receipt rejected")
    _expect_full_preflight(seed)
    # Copy previously restored ORIGINAL byte-identical persistent files to a
    # fresh temporary data root before opening original v9 constructors.
    # Their schema-upgrade behavior must never mutate protected snapshot.
    from test_v10_real_v9_services_roundtrip import _no_network,_build_stores
    with tempfile.TemporaryDirectory(prefix="v10-reopen-original-") as name:
        target=Path(name)/"data"
        _copy_tree(_STATE/"rollback/data",target)
        with _no_network():
            accounts,files,analytics,scheduler=_build_stores(target)
            account=accounts.get_account(
                "migration-mail-account",include_secrets=True,
            )
            if (
                account["imap_password"]!="private-fixture-imap-SECRET"
                or account["smtp_password"]!="private-fixture-smtp-SECRET"
                or not account["is_default"]
                or len(accounts.list_accounts())!=1
            ):
                _deny("original encrypted IMAP/SMTP account lost during container restart")
            info=files.get_info("original-file-id-preserved")
            stored=files.read_base64("original-file-id-preserved")
            if (
                info["sha256"]!=seed["stored_file_sha256"]
                or info["owner_id"]!="original-owner"
                or base64.b64decode(stored["content_base64"])
                   !=b"customer original file\x00\xff"
            ):
                _deny("original stored file content or owner changed after Docker restart")
            delivery=analytics.get_delivery(seed["original_tracking_delivery_id"])
            if (
                delivery["tracking_token"]!=seed["original_tracking_token"]
                or analytics.get_campaign("original-tracking-campaign")
                   ["account_id"]!="migration-mail-account"
            ):
                _deny("original tracking delivery/token lost after container restart")
            job=scheduler.get_job(seed["original_smtp_job_id"])
            if (
                job["status"]!="scheduled"
                or job["action_type"]!="scheduled_email_send"
                or scheduler.status()["autonomous_execution"]
            ):
                _deny("original queued SMTP activity changed or autonomous worker started")
    _seed_receipt()
    verify_v9_restore_rehearsal(
        _STATE/"backup",_STATE/"rollback",
        expected_manifest_sha256=pin,
    )
    _write_private_receipt(_STATE/"reopen.json",{
        "kind":"v10.ci.original-v9-independent-container-reopened.v1",
        "backup_manifest_sha256":pin,
        "original_encrypted_mail_accounts_restored":2,
        "original_scheduled_mail_jobs_restored":1,
        "original_files_tracking_restored":True,
        "live_cutover_authorized":False,
    })
    return {
        "original_v9_stores_reopened_in_independent_container":True,
        "original_legacy_account_secrets_decrypted":True,
        "original_stored_file_bytes_and_owner_verified":True,
        "original_tracking_token_and_delivery_verified":True,
        "original_smtp_scheduled_job_not_sent":True,
        "original_backup_and_rollback_still_unchanged":True,
    }


def _tamper(seed:dict)->dict:
    _stage_receipt(seed)
    _receipt(_STATE/"reopen.json",
             "v10.ci.original-v9-independent-container-reopened.v1")
    pin=seed["backup_manifest_sha256"]
    digest=seed["stored_file_sha256"]
    blob=_STATE/"stage/data/files/blobs"/digest[:2]/digest[2:]
    if not blob.is_file() or blob.is_symlink():
        _deny("actual original staged blob expected before adversarial corruption")
    blob.write_bytes(b"test-only-corruption-not-a-real-file")
    rejected=False
    try:
        _expect_full_preflight(seed)
    except (V10StageDenied,V10DataAuditDenied,MigrationSafetyError):
        # Original v10 admission rejection, not a bypassing test stub.
        rejected=True
    if not rejected:
        _deny("tampered staged stored file DID NOT block complete v10 admission")
    _seed_receipt()
    verify_v9_restore_rehearsal(
        _STATE/"backup",_STATE/"rollback",
        expected_manifest_sha256=pin,
    )
    return {
        "original_staged_file_tamper_rejected_by_complete_preflight":True,
        "original_source_data_and_backup_unchanged_after_tamper":True,
        "independent_v9_restore_available_after_upgrade_failure":True,
    }


def _fresh(seed:dict)->dict:
    _stage_receipt(seed)
    if not (_STATE/"stage/data/files").is_dir():
        _deny("earlier source-preserved staged upgrade missing")
    fresh=_STATE/"fresh-v10"
    prepared=prepare_fresh(
        fresh,protected=(_STATE/"source-data",_STATE/"source-code"),
    )
    config={
        "TZ":"Europe/Rome",
        "ENABLE_SEND":"false",
        "FILE_STORE_ROOT":"/data/files",
        "MAIL_ACCOUNTS_DB_PATH":"/data/mail_accounts.db",
        "EMAIL_ANALYTICS_DB_PATH":"/data/email_analytics.db",
        "SCHEDULER_DB_PATH":"/data/scheduler.db",
    }
    env_file=_STATE/"fresh-env.private"
    # Environment preflight accepts original reviewed key=value file, not JSON.
    fd=os.open(str(env_file),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        payload="".join(k+"="+v+"\n" for k,v in sorted(config.items()))
        os.write(fd,payload.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    checked=preflight_fresh(
        staged=fresh,candidate_environment=env_file,
        runtime_uid=os.geteuid(),
    )
    if (
        checked.get("ok") is not True
        or checked.get("installation_origin")!="fresh"
        or checked.get("live_cutover_authorized") is not False
        or (fresh/"data/mail_accounts.key").exists()
        or prepared.get("install_mode")!="fresh"
    ):
        _deny("new v10 original fresh installation preflight not empty and fenced")
    _seed_receipt()
    return {
        "genuine_empty_v10_first_install_preflight_in_independent_container":True,
        "original_v9_persistent_data_unchanged":True,
        "no_phantom_legacy_crypto_keys_or_mail_accounts":True,
    }


def run_original_cross_container_rehearsal(phase:str)->dict:
    _guard(phase)
    fn={
        "v9-seed":_seed,
        "v10-stage":_stage,
        "v9-reopen":_reopen,
        "stage-tamper":_tamper,
        "fresh":_fresh,
    }[phase]
    evidence=fn() if phase=="v9-seed" else fn(_seed_receipt())
    return {
        "kind":"postmaster.v10.preproduction.ci-only-cross-container-v9-volume.v1",
        "phase":phase,
        **evidence,
        "distinct_container_process_stage":True,
        "network":"none",
        "nonroot":True,
        "read_only_original_v9_installation_untouched":True,
        "actual_customer_v9_data_loaded":False,
        "external_portainer_secrets_verified":False,
        "full_v10_daemon_operational":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10CrossContainerRehearsalDenied","_PHASES",
    "run_original_cross_container_rehearsal",
]
