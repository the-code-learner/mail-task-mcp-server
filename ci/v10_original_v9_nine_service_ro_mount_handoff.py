"""Two PROCESS/OCI stages: original nine-service v9 DATA+CODE on true RO mounts.

Builder runs first-party unmodified original nine-service V3 DATA+CODE
test fixture inside nonroot networkless CI, exports ONLY synthetic roots
to a private disposable host path and exits (real OS closes handles).
Independent verifier runs in a NEW kernel process/container with both
roots mounted VFS read-only and no writable aliases in its namespace.

It creates a NEW V3 backup and staged upgrade OUTSIDE original mounts,
uses the REAL existing offline V3 backup/verify and v10 upgrade staging
functions, checks raw original SQL source HMAC and all code/file hashes
before/after, and authorizes zero real installation or SMTP delivery.
"""
from __future__ import annotations

import errno
import gc
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import sys
import tempfile

_SOURCE_DATA=Path("/original-v9-data")
_SOURCE_CODE=Path("/original-v9-code")
_EXPORT=Path("/export")
_MAX_FILES=7500
_MAX_BYTES=1024*1024*1024


def _deny()->None:
    raise RuntimeError(
        "v10 original V3 nine-service separate OCI readonly admission denied"
    )


def _entry_digest(root:Path)->tuple[str,int]:
    if not root.is_dir() or root.is_symlink():
        _deny()
    sha=hashlib.sha256()
    count=0
    size=0
    entries=[root]+sorted(root.rglob("*"),key=lambda p:p.as_posix())
    for item in entries:
        count+=1
        if count>_MAX_FILES:
            _deny()
        info=item.lstat()
        name="." if item==root else item.relative_to(root).as_posix()
        if len(name)>1024:
            _deny()
        sha.update(name.encode("utf-8")+b"\0")
        # Pin physical identity as well as bytes: equal-content inode swaps,
        # metadata-only replacements and hardlink changes must fail admission.
        for value in (
            info.st_mode,info.st_dev,info.st_ino,info.st_uid,info.st_gid,
            info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns,
        ):
            sha.update(str(value).encode("ascii")+b"\0")
        if stat.S_ISLNK(info.st_mode):
            sha.update(b"symlink\0"+os.readlink(item).encode("utf-8")+b"\0")
        elif stat.S_ISDIR(info.st_mode):
            sha.update(b"directory\0")
        elif stat.S_ISREG(info.st_mode) and info.st_nlink==1:
            sha.update(b"file\0")
            if info.st_size>512*1024*1024 or info.st_size<0:
                _deny()
            size+=info.st_size
            if size>_MAX_BYTES:
                _deny()
            # O_NOFOLLOW prevents a last-component symlink swap from
            # escaping the frozen source during the content read.
            fd=os.open(item,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as reader:
                opened=os.fstat(reader.fileno())
                if (opened.st_dev,opened.st_ino,opened.st_mode,
                    opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns)!=(
                    info.st_dev,info.st_ino,info.st_mode,
                    info.st_size,info.st_mtime_ns,info.st_ctime_ns):
                    _deny()
                read_count=0
                while data:=reader.read(1024*1024):
                    read_count+=len(data)
                    if read_count>info.st_size:
                        _deny()
                    sha.update(data)
                closed=os.fstat(reader.fileno())
                if read_count!=info.st_size or (
                    opened.st_dev,opened.st_ino,opened.st_size,
                    opened.st_mtime_ns,opened.st_ctime_ns
                )!=(
                    closed.st_dev,closed.st_ino,closed.st_size,
                    closed.st_mtime_ns,closed.st_ctime_ns
                ):
                    _deny()
        else:
            _deny()
    return sha.hexdigest(),count


def _environment()->None:
    if (
        os.name!="posix" or os.geteuid()!=65532 or os.getegid()!=65532
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists()
        or Path("/var/run/docker.sock").exists()
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
    ):
        _deny()


def _builder()->None:
    _environment()
    home=_EXPORT.lstat()
    if (
        not stat.S_ISDIR(home.st_mode) or home.st_uid!=65532
        or stat.S_IMODE(home.st_mode)!=0o700
        or any(_EXPORT.iterdir())
    ):
        _deny()
    from test_v10_manifest_pinned_nine_service_preflight import (
        FullyPinnedOriginalNineServiceMailPreflightTests,
    )
    fixture=FullyPinnedOriginalNineServiceMailPreflightTests(
        "test_exact_pinned_ninth_service_original_suppression_history_and_all_eight_stores"
    )
    try:
        fixture.setUp()
        # The synthetic v9 writer process is STOPPED before the source is
        # exported. Remove unreachable sqlite3 with-context connections;
        # the builder OS process then exits before any readonly verifier.
        gc.collect()
        for root,entry in ((fixture.data,"data"),(fixture.code,"code")):
            shutil.copytree(
                root,_EXPORT/entry,symlinks=True,
                copy_function=shutil.copy2,
            )
            (_EXPORT/entry).chmod(0o700)
        # The exact private v9 and candidate configuration files are
        # synthetic fixture values, never real Portainer or user secrets.
        # Export them independently, not as a writable alias to DATA.
        (_EXPORT/"env").mkdir(mode=0o700)
        for source,name in (
            (fixture.original_env,"old.env"),
            (fixture.candidate_env,"candidate.env"),
        ):
            shutil.copy2(source,_EXPORT/"env"/name)
            (_EXPORT/"env"/name).chmod(0o600)
        generated=tuple(sorted(
            p.name for p in (_EXPORT/"data").rglob("*")
            if p.is_file() and p.suffix.lower() in (
                ".db",".sqlite",".sqlite3",
            )
        ))
        if len(generated)!=8:
            _deny()
        _entry_digest(_EXPORT/"data")
        _entry_digest(_EXPORT/"code")
        print(json.dumps({
            "synthetic_original_nine_service_export_created":True,
            "original_sqlite_databases":len(generated),
            "builder_does_not_authorize_cutover":True,
            "real_provider_network_used":False,
        },sort_keys=True))
    finally:
        fixture.doCleanups()


def _must_reject_write(path:Path,*,create:bool=False)->None:
    flags=os.O_WRONLY|os.O_NOFOLLOW
    if create:
        flags|=os.O_CREAT|os.O_EXCL
    try:
        fd=os.open(str(path),flags,0o600)
    except OSError as exc:
        if exc.errno not in (errno.EROFS,errno.EACCES):
            _deny()
        return
    else:
        os.close(fd)
        _deny()


def _verifier()->None:
    _environment()
    for root in (_SOURCE_DATA,_SOURCE_CODE):
        info=root.lstat()
        if (
            root.is_symlink() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=65532
            or stat.S_IMODE(info.st_mode)!=0o700
            or os.statvfs(root).f_flag & os.ST_RDONLY != os.ST_RDONLY
        ):
            _deny()
    from v10_original_v9_mount_alias_admission import (
        audit_original_source_mounts,
    )
    original_mount_paths=(
        str(_SOURCE_DATA),str(_SOURCE_CODE),"/original-v9-env",
    )
    pinned_mount_inventory=audit_original_source_mounts(original_mount_paths)
    # These are genuine post-builder read-only Linux mounts, not
    # filesystem file mode toggles on the original v9 source.
    from v10_original_v9_sqlite_physical_freeze_gate import (
        OriginalV9SQLitePhysicalFreezeGateV10,
    )
    from v10_migration_safety import create_offline_backup,verify_backup
    from v10_external_config_audit import read_private_env_values
    from v10_strict_nine_service_preflight import (
        audit_strict_nine_service_v10_backup,
    )
    from v10_state_transition import (
        stage_verified_upgrade,verify_upgrade_stage,
    )
    private_env=(Path("/original-v9-env/old.env"),Path("/original-v9-env/candidate.env"))
    for source in private_env:
        metadata=source.lstat()
        if (
            source.is_symlink() or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid!=65532 or metadata.st_nlink!=1
            or stat.S_IMODE(metadata.st_mode)!=0o600
            or os.statvfs(source).f_flag & os.ST_RDONLY != os.ST_RDONLY
        ):
            _deny()
    original_environment=read_private_env_values(private_env[0])
    candidate_environment=read_private_env_values(private_env[1])
    env_before=tuple(hashlib.sha256(x.read_bytes()).digest() for x in private_env)
    guard=OriginalV9SQLitePhysicalFreezeGateV10(
        original_v9_data_root=_SOURCE_DATA,
        independent_host_hmac_key=os.urandom(32),
        explicit_original_writers_stopped=True,
        explicit_core_development_review_only=True,
        require_kernel_readonly_mount=True,
    )
    before_data=_entry_digest(_SOURCE_DATA)
    before_code=_entry_digest(_SOURCE_CODE)
    pinned=guard.audit_exact_original_source_without_sqlite_by_host()
    if (
        pinned.original_database_count!=8
        or pinned.kernel_readonly_source_mount_verified is not True
        or pinned.smtp_or_worker_authorized is not False
    ):
        _deny()
    _must_reject_write(_SOURCE_DATA/"analytics.db")
    _must_reject_write(_SOURCE_DATA/"no-new-wal.sqlite3",create=True)
    _must_reject_write(_SOURCE_CODE/"new-host-source",create=True)
    # First-party original DATA + CODE V3 snapshot reads both real RO
    # bind mounts using WAL-aware SQLite source backup APIs. The new
    # backup and stage live ONLY on isolated writable tmpfs.
    with tempfile.TemporaryDirectory(
        prefix="v10-original-nine-service-rw-stage-",dir="/tmp",
    ) as temp:
        root=Path(temp)
        backup=root/"backup-v9"
        staged=root/"candidate-v10"
        backup_receipt=create_offline_backup(
            {"data":_SOURCE_DATA,"code":_SOURCE_CODE},
            backup,stopped_confirmed=True,
        )
        if backup_receipt.get("ok") is not True:
            _deny()
        verification=verify_backup(backup)
        if verification.get("ok") is not True:
            _deny()
        manifest=backup/"postmaster-v9-backup-manifest.json"
        digest=hashlib.sha256(manifest.read_bytes()).hexdigest()
        candidate=stage_verified_upgrade(
            backup,staged,expected_manifest_sha256=digest,
            protected=(_SOURCE_DATA,_SOURCE_CODE),
        )
        checked=verify_upgrade_stage(
            backup,staged,expected_manifest_sha256=digest,
        )
        for result in (candidate,checked):
            if (
                result.get("ok") is not True
                or result.get("install_mode")!="upgrade"
                or result.get("entire_original_code_archived") is not True
                or result.get("verified_sqlite_databases")!=8
                or result.get("activation_allowed") is not False
                or result.get("external_stack_secrets_reconciled") is not False
                or result.get("application_restore_test_passed") is not False
            ):
                _deny()
        # This is not just eight SQLite copies: inspect the ORIGINAL
        # nine first-party applications, raw secret/key identity, SMTP
        # replay attempt history, recipient suppression and original
        # unsubscribe state with the same independently pinned manifest.
        nine=audit_strict_nine_service_v10_backup(
            backup=backup,stage=staged,
            expected_manifest_sha256=digest,
            old_environment=original_environment,
            candidate_environment=candidate_environment,
        )
        if (
            nine.get("strict_four_store_source_pinned") is not True
            or nine.get("strict_five_store_source_pinned") is not True
            or nine.get("strict_eight_store_source_pinned") is not True
            or nine.get("strict_nine_service_source_pinned") is not True
            or nine.get("strict_original_smtp_replay_fence_source_pinned")
                is not True
            or nine.get("original_active_suppressed_recipients")!=1
            or nine.get("original_smtp_attempt_history_rows")!=1
            or nine.get("original_pending_smtp_replay_safe_jobs")!=1
            or nine.get("live_cutover_authorized") is not False
            or nine.get("requires_real_v10_runtime_test") is not True
        ):
            _deny()
    # Re-admit the exact Linux namespace after all SQLite V3 backup and
    # restore activity. Any new/changed bind, overlay or mount remap fails.
    if audit_original_source_mounts(original_mount_paths)!=pinned_mount_inventory:
        _deny()
    after_data=_entry_digest(_SOURCE_DATA)
    after_code=_entry_digest(_SOURCE_CODE)
    last=guard.audit_exact_original_source_without_sqlite_by_host()
    if audit_original_source_mounts(original_mount_paths)!=pinned_mount_inventory:
        _deny()
    if (
        before_data!=after_data or before_code!=after_code
        or env_before!=tuple(hashlib.sha256(x.read_bytes()).digest()
                              for x in private_env)
        or pinned.source_physical_hmac_sha256
            !=last.source_physical_hmac_sha256
    ):
        _deny()
    print(json.dumps({
        "kind":"postmaster.v10.preproduction.original-nine-service-physical-ro-cross-oci.v1",
        "original_v9_data_and_code_from_separate_oci":True,
        "real_linux_vfs_ro_mount_on_both_original_roots":True,
        "original_nine_service_eight_sqlite_database_count":8,
        "source_raw_bytes_code_files_modes_and_inodes_unchanged":True,
        "verified_original_v3_data_code_backup_and_stage":True,
        "strict_original_nine_service_crypto_suppression_smtp_no_replay_verified":True,
        "v9_original_source_and_v10_target_are_disjoint":True,
        "original_smtp_worker_started":False,
        "real_provider_network_used":False,
        "live_cutover_authorized":False,
        "production_ready":False,
    },sort_keys=True))


def main(argv:list[str])->None:
    if argv==["build"]:
        _builder()
    elif argv==["verify"]:
        _verifier()
    else:
        _deny()


if __name__=="__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        # Never echo original paths, SQL values, keys or provider tokens.
        raise SystemExit(
            "original nine-service kernel readonly source test denied"
        ) from None
