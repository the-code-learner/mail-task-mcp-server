#!/usr/bin/env python3
"""One actual image entrypoint for v10 Core, offline install and legacy OCI CI.

This is the first runtime-shaped dispatch replacing the CI probe as OCI PID1.
Bare production Core role stays blocked. Explicit preproduction --core
fresh|upgrade routes only to the baked owner-file signed activation CLI,
requiring the exact signed image bytes and separate owner approval.

The offline role DOES execute the ORIGINAL one-use no-send complete first
install / v9 DATA+CODE staging+rollback transaction, never touches live v9.
CI role execs the exact original checked source probe (no test wrapper).
No Docker socket, updater, Portainer, SMTP, IMAP or guest/plugin authority.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
from typing import Any

_CI_PROBE=Path("/opt/postmaster/ci/v10_container_boot_probe.py")
_SELF=Path("/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py")
_SOURCE=Path("/opt/postmaster/ci/SOURCE_COMMIT")
_RUNNER=Path("/opt/postmaster/bin/postmaster-plugin-runner")
_ROOT=Path("/tmp")
_DIGEST=re.compile(r"[0-9a-f]{64}\Z")
_JOB=re.compile(r"[a-z][a-z0-9-]{0,39}\Z")
_SHA1=re.compile(r"[0-9a-f]{40}\Z")
_PUBLIC_DENY="v10 isolated runtime entrypoint denied"


class V10CandidateRuntimeEntrypointDenied(PermissionError):
    """Fixed refusal, never echo a host volume, mail ID, key or path."""


def _deny()->None:
    raise V10CandidateRuntimeEntrypointDenied(_PUBLIC_DENY)


def _require_context()->None:
    if (
        os.name!="posix" or os.geteuid()!=65532
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or sys.version_info[:2]!=(3,12)
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
        or not _SOURCE.is_file() or _SOURCE.is_symlink()
        or not _RUNNER.is_file() or _RUNNER.is_symlink()
        or not _SELF.is_file() or _SELF.is_symlink()
        or not _CI_PROBE.is_file() or _CI_PROBE.is_symlink()
        or _SHA1.fullmatch(_SOURCE.read_text(encoding="ascii").strip()) is None
        or not _ROOT.is_dir() or _ROOT.is_symlink()
    ):
        _deny()


def _owned_private_file(path:Path,*,max_bytes:int)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or not 1<=max_bytes<=8192
        or path.is_symlink() or path.parent.is_symlink()
        or path.parent.resolve(strict=True)!=path.parent
    ):
        _deny()
    fd=-1
    try:
        p=path.parent.lstat()
        if (
            not stat.S_ISDIR(p.st_mode)
            or p.st_uid!=os.geteuid()
            or stat.S_IMODE(p.st_mode)!=0o700
        ):
            _deny()
        before=path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid!=os.geteuid()
            or stat.S_IMODE(before.st_mode)!=0o600
            or before.st_nlink!=1
            or not 1<=before.st_size<=max_bytes
        ):
            _deny()
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        opened=os.fstat(fd)
        marker=lambda s:(
            s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,
            s.st_nlink,s.st_size,s.st_ctime_ns,s.st_mtime_ns,
        )
        if marker(before)!=marker(opened):
            _deny()
        data=os.read(fd,max_bytes+1)
        if (
            len(data)!=before.st_size
            or marker(os.fstat(fd))!=marker(before)
            or marker(path.lstat())!=marker(before)
        ):
            _deny()
        return data
    except BaseException:
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _pinned_private_root(path:Path)->Path:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or not path.is_dir()
        or path.parent!=_ROOT
        or not path.name.startswith("postmaster-v10-offline-ci-")
    ):
        _deny()
    # The EXISTING original verified transaction enforces precisely
    # /tmp/postmaster-v10-offline-ci-* source staging. Do NOT invent a
    # different workspace topology that its audited _verify_workspace
    # refuses, and do NOT accept /data or Portainer volume roots.
    info=path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid!=65532
        or stat.S_IMODE(info.st_mode)!=0o700
        or path.resolve(strict=True)!=path
    ):
        _deny()
    return path


def _original_separate_private_host_input(
    path:Path,workspace:Path,*,directory:bool,
)->None:
    """Match original signed source's out-of-workspace host inputs.

    Original first-party configuration requires a private file directly
    inside a separate owner-only /tmp subtree, NEVER in the writable
    candidate workspace. Original DATA+CODE backup likewise must be
    physically distinct to make both recovery and no-loss audit real.
    """
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.parent.parent!=Path("/tmp")
        or workspace==path or workspace in path.parents
        or path in workspace.parents
        or path.is_symlink() or path.parent.is_symlink()
        or not path.parent.is_dir()
    ):
        _deny()
    folder=path.parent.lstat()
    node=path.lstat()
    if (
        folder.st_uid!=65532
        or not stat.S_ISDIR(folder.st_mode)
        or stat.S_IMODE(folder.st_mode)!=0o700
        or node.st_uid!=65532
        or stat.S_IMODE(node.st_mode)!=(
            0o700 if directory else 0o600
        )
    ):
        _deny()
    if directory:
        if not stat.S_ISDIR(node.st_mode):
            _deny()
    elif (
        not stat.S_ISREG(node.st_mode) or node.st_nlink!=1
        or not 1<=node.st_size<=131072
    ):
        _deny()


def _private_stage_parameters(args:argparse.Namespace)->dict[str,Any]:
    ninth=getattr(args,"native_ninth_staging_only",False)
    if type(ninth) is not bool or (ninth and args.mode!="upgrade"):_deny()
    root=_pinned_private_root(args.workspace)
    if type(args.job_id) is not str or _JOB.fullmatch(args.job_id) is None:
        _deny()
    if not isinstance(args.candidate_env,Path):
        _deny()
    candidate=args.candidate_env
    _original_separate_private_host_input(
        candidate,root,directory=False,
    )
    # No externally submitted secret file may be inside the read-only v9
    # input, inside the candidate job or under a guest's package storage.
    keys={"admission":args.admission_key_file}
    if args.mode=="upgrade":
        keys["no_send"]=args.no_send_key_file
        keys["adoption"]=args.adoption_key_file
    for name,p in keys.items():
        if (
            not isinstance(p,Path)
            or not p.is_relative_to(root)
            or p.is_relative_to(root/args.job_id)
            or p==candidate
        ):
            _deny()
    if len(set(keys.values()))!=len(keys):
        _deny()
    key_bytes={}
    for name,path in keys.items():
        value=_owned_private_file(path,max_bytes=32)
        if len(value)!=32:
            _deny()
        key_bytes[name]=value
    if len(set(key_bytes.values()))!=len(key_bytes):
        _deny()
    params={
        "workspace":root,"job_id":args.job_id,
        "mode":args.mode,"candidate_environment":candidate,
        "runtime_uid":65532,
        "admission_host_key":key_bytes["admission"],
    }
    if args.mode=="upgrade":
        if (
            not isinstance(args.original_backup,Path)
            or not isinstance(args.old_environment,Path)
            or args.original_backup==args.old_environment
            or type(args.pinned_manifest_sha256) is not str
            or _DIGEST.fullmatch(args.pinned_manifest_sha256) is None
            or type(args.runtime_generation_sha256) is not str
            or _DIGEST.fullmatch(args.runtime_generation_sha256) is None
        ):
            _deny()
        _original_separate_private_host_input(
            args.original_backup,root,directory=True,
        )
        _original_separate_private_host_input(
            args.old_environment,root,directory=False,
        )
        params.update({
            "original_backup":args.original_backup,
            "pinned_manifest_sha256":args.pinned_manifest_sha256,
            "old_environment":args.old_environment,
            "no_send_host_key":key_bytes["no_send"],
            "adoption_host_key":key_bytes["adoption"],
            "runtime_generation_sha256":args.runtime_generation_sha256,
        })
    elif any(x is not None for x in (
        args.original_backup,args.old_environment,
        args.pinned_manifest_sha256,args.runtime_generation_sha256,
        args.no_send_key_file,args.adoption_key_file,
    )):
        _deny()
    if ninth:
        params["native_ninth_staging_only"]=True
    return params


def run_offline_role(argv:list[str])->dict[str,Any]:
    """One-use signed-source DATA+CODE staging ONLY in synthetic OCI volume."""
    _require_context()
    parser=argparse.ArgumentParser(
        prog="v10 isolated offline candidate",
        add_help=False,
        exit_on_error=False,
    )
    parser.add_argument("--operator-offline-role",choices=("stage","verify"),required=True)
    parser.add_argument("--mode",choices=("fresh","upgrade"),required=True)
    parser.add_argument("--workspace",type=Path,required=True)
    parser.add_argument("--job-id",required=True)
    parser.add_argument("--candidate-env",type=Path,required=True)
    parser.add_argument("--admission-key-file",type=Path,required=True)
    parser.add_argument("--original-backup",type=Path)
    parser.add_argument("--old-environment",type=Path)
    parser.add_argument("--pinned-manifest-sha256")
    parser.add_argument("--no-send-key-file",type=Path)
    parser.add_argument("--adoption-key-file",type=Path)
    parser.add_argument("--runtime-generation-sha256")
    parser.add_argument("--explicit-development-only",action="store_true")
    parser.add_argument("--native-ninth-staging-only",action="store_true")
    try:
        args=parser.parse_args(argv)
        if args.explicit_development_only is not True:
            _deny()
        params=_private_stage_parameters(args)
        from v10_original_complete_offline_install_workflow import (
            complete_original_v10_offline_install,
            verify_original_v10_complete_offline_install,
        )
        action=(
            complete_original_v10_offline_install
            if args.operator_offline_role=="stage"
            else verify_original_v10_complete_offline_install
        )
        report=action(**params)
        if (
            type(report) is not dict
            or report.get("install_mode")!=args.mode
            or report.get("production_ready") is not False
            or report.get("live_cutover_authorized") is not False
            or report.get("all_original_data_immutable_and_v9_operational")
                is not True
            or report.get("automatic_delivery_allowed") is not False
            or (
                args.mode=="upgrade" and
                report.get("original_full_v9_data_code_restore_verified")
                    is not True
            )
            or (
                args.mode=="fresh" and
                report.get("fresh_has_zero_phantom_v9_mail") is not True
            )
            or (args.native_ninth_staging_only and (
                report.get("original_native_ninth_stage_verified") is not True
                or report.get("original_9_service_and_unknown_secrets_verified") is not False
                or report.get("native_ninth_runtime_admission_verified") is not False
            ))
            or (not args.native_ninth_staging_only and (
                report.get("original_native_ninth_stage_verified",False) is not False
                or (args.mode=="upgrade" and
                    report.get("original_9_service_and_unknown_secrets_verified") is not True)
            ))
        ):
            _deny()
        # Do not expose SQL paths/credential handles and do not claim a
        # Core startup or customer cutover from a staged receipt.
        return {
            "kind":"postmaster.v10.preproduction.role-routed-offline-stage.v1",
            "role":"offline-"+args.operator_offline_role,
            "install_mode":args.mode,
            "real_original_one_use_offline_transaction_verified":True,
            "v9_original_source_mounted_or_mutated":False,
            "v9_rollback_verified":args.mode=="upgrade",
            "original_smtp_effects_replayed":False,
            "runtime_Core_Rust_started":False,
            **({"original_native_ninth_stage_verified":True,
                "native_ninth_runtime_admission_verified":False}
               if args.native_ninth_staging_only else {}),
            "live_cutover_authorized":False,
            "production_ready":False,
        }
    except BaseException:
        _deny()


def main(argv:list[str]|None=None)->int:
    value=sys.argv[1:] if argv is None else argv
    try:
        if (
            not isinstance(value,list)
            or not value or any(type(x) is not str for x in value)
        ):
            _deny()
        if len(value)==1 and value[0].startswith("--ci-"):
            # OCI CI entrypoint remains **exactly** the proven original
            # module. Source build, test routes and receipts unchanged.
            if value[0] not in _CI_ALLOWED:
                _deny()
            # Exec into the already proven original CI lifecycle; PID and
            # Docker image identity remain the same for every existing
            # source-built Core/Rust/SMTP/rollback gate.
            os.execv(
                "/opt/venv/bin/python",
                ["/opt/venv/bin/python",str(_CI_PROBE),value[0]],
            )
            _deny()
        if value[0]=="--operator-offline-fresh-lab":
            _require_context()
            from v10_offline_handoff_cli import operator_fresh_lab_main
            return operator_fresh_lab_main(value[1:])
        if value[0]=="--operator-offline-upgrade-lab":
            _require_context()
            from v10_offline_handoff_cli import operator_upgrade_lab_main
            return operator_upgrade_lab_main(value[1:])
        if value[0]=="--operator-core-lab":
            if os.getpid()<=1 or len(value)<3 or value[1] not in ("fresh","upgrade"):
                _deny()
            _require_context()
            if value[1]=="fresh":
                from v10_owner_file_fresh_service_cli import main as owner_main
            else:
                from v10_owner_file_upgrade_service_cli import main as owner_main
            return owner_main(value[2:],require_packaged_image_binding=True,
                              isolated_operator_lab=True)
        if value==["--core"] or value==["--offline-migration"]:
            # The signed operator controller must provision the exact
            # immutable image and acquire the live v9 writer/restart
            # fence FIRST. No guest/local flag may bypass its absence.
            _deny()
        if value[0]=="--core":
            # The signed Compose requires init:true. Rust deliberately
            # refuses parent PID 1 (ambiguous orphan); fail before approval
            # consumption rather than burn a valid grant on a broken launch.
            if os.getpid()<=1:
                _deny()
            _require_context()
            if len(value)<3 or value[1] not in ("fresh","upgrade"):
                _deny()
            # Never exec a path supplied by the caller or mount a source
            # checkout. The signed role uses the same process and PID.
            from v10_owner_packaged_runtime_image import require_packaged_execution_context
            require_packaged_execution_context()
            if value[1]=="fresh":
                from v10_owner_file_fresh_service_cli import main as owner_main
            else:
                from v10_owner_file_upgrade_service_cli import main as owner_main
            return owner_main(value[2:],require_packaged_image_binding=True)
        report=run_offline_role(value)
        print(json.dumps(report,sort_keys=True,separators=(",",":")),flush=True)
        return 0
    except BaseException:
        print(_PUBLIC_DENY,file=sys.stderr,flush=True)
        return 71


# Shadow this list with the exact existing probe's admitted one-arg
# dispatch. Import is intentionally NOT performed on normal startup:
# runtime OCI Core must not execute CI unittest side effects.
_CI_ALLOWED=frozenset((
    "--ci-synthetic-smoke","--ci-synthetic-migration",
    "--ci-supervised-services","--ci-supervised-kernel",
    "--ci-signed-plugin-full-chain","--ci-persistent-v9-seed",
    "--ci-persistent-v10-stage","--ci-persistent-v9-reopen",
    "--ci-persistent-stage-tamper","--ci-persistent-fresh",
    "--ci-real-loopback-https","--ci-signed-catalog-mcp-sdk",
    "--ci-actual-mcp-signed-wasmtime","--ci-real-tls-mcp-signed-wasmtime",
    "--ci-watchdog-real-https","--ci-original-smtp-replay",
    "--ci-durable-smtp-tests","--ci-smtp-journal-seed",
    "--ci-smtp-journal-kill","--ci-smtp-journal-reopen",
    "--ci-smtp-journal-review","--ci-smtp-journal-final",
    "--ci-original-scheduled-smtp-worker",
    "--ci-authenticated-original-smtp-owner",
    "--ci-original-owner-mail-browser","--ci-original-owner-mail-preview",
    "--ci-original-rollback-kernel-no-mail",
    "--ci-original-mail-broker-real-ipc",
    "--ci-signed-v10-distribution-feed",
    "--ci-signed-oci-archive-pair","--ci-migration-os-kill-fence",
    "--ci-signed-oci-monotonic-floor","--ci-original-core-https-host",
    "--ci-original-parent-runner-host","--ci-original-core-runner-supervisor",
    "--ci-original-core-parent-sigkill","--ci-original-offline-transaction",
    "--ci-original-transactional-private-config",
    "--ci-original-scheduled-mail-no-send-adapter",
    "--ci-original-mail-core-wal-adoption",
    "--ci-original-complete-offline-install",
    "--ci-original-migrated-mail-owner-runtime",
))

if __name__=="__main__":
    raise SystemExit(main())
