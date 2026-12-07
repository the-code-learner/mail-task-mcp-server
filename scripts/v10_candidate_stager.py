#!/usr/bin/env python3
"""Developer-only v10 OSS fresh/upgrade staged-state coordinator.

Never deploys, publishes, merges, edits Portainer/YAML, accesses Docker,
starts MCP or SMTP, activates plugins, or opens original v9 databases.
The v9 complete snapshot MUST already have been made with all old writers
stopped; this is a copy-based new-v10 staging + original-v9 rollback rehearsal.
A successful outcome is candidate-only and live_cutover_authorized=false.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from v10_state_transition import (
    V10StageDenied,prepare_fresh,stage_verified_upgrade,
)
from v10_v9_restore_rehearsal import rehearse_v9_restore
from v10_install_preflight import preflight_fresh,preflight_upgrade
from v10_original_v9_source_freshness import (
    assert_v9_source_matches_snapshot,
)


class CandidateStagingDenied(PermissionError):
    pass


def prepare_candidate_by_host(
    *,mode:str,staged:Path,candidate_environment:Path,runtime_uid:int,
    original_backup:Path|None=None,pinned_manifest_sha256:str|None=None,
    original_environment:Path|None=None,
    original_data_root:Path|None=None,original_code_root:Path|None=None,
    rollback_rehearsal:Path|None=None,all_v9_writers_stopped:bool=False,
)->dict:
    if type(runtime_uid) is not int or runtime_uid<=0:
        raise CandidateStagingDenied("nonroot candidate UID required")
    if mode=="fresh":
        if any(x is not None for x in (
            original_backup,pinned_manifest_sha256,original_environment,
            original_data_root,original_code_root,rollback_rehearsal
        )) or all_v9_writers_stopped:
            raise CandidateStagingDenied("fresh install cannot inherit old v9 state")
        prepare_fresh(staged)
        result=preflight_fresh(
            staged=staged,candidate_environment=candidate_environment,
            runtime_uid=runtime_uid,
        )
    elif mode=="upgrade":
        if (
            all_v9_writers_stopped is not True
            or not all(isinstance(x,Path) for x in (
                original_backup,original_environment,original_data_root,
                original_code_root,rollback_rehearsal,
            ))
            or type(pinned_manifest_sha256) is not str
        ):
            raise CandidateStagingDenied(
                "offline v9 snapshot, pinned digest, all original roots and rollback mandatory"
            )
        old_roots=(original_data_root,original_code_root)
        if any(not x.is_absolute() or x.is_symlink() or not x.is_dir()
               for x in old_roots):
            raise CandidateStagingDenied("original v9 data/code mount identity invalid")
        # Never pass actual old directories to any copy source: the snapshot
        # is exclusively the externally pinned complete v3 backup.
        protected=(*old_roots,original_backup)
        # A pinned snapshot can be perfectly valid but already obsolete:
        # new IMAP data, a changed scheduled job or an uploaded File
        # written AFTER the backup would otherwise be silently excluded.
        # Fail BEFORE creating the new stage on any such difference.
        assert_v9_source_matches_snapshot(
            original_data_root=original_data_root,
            original_code_root=original_code_root,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
        stage_verified_upgrade(
            original_backup,staged,
            expected_manifest_sha256=pinned_manifest_sha256,
            protected=protected,
        )
        rehearse_v9_restore(
            original_backup,rollback_rehearsal,
            expected_manifest_sha256=pinned_manifest_sha256,
            protected=(*protected,staged),
        )
        # Re-read original sources AFTER all stage+rollback writes too.
        # If any stray v9 writer raced us, no green readiness report.
        assert_v9_source_matches_snapshot(
            original_data_root=original_data_root,
            original_code_root=original_code_root,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
        result=preflight_upgrade(
            staged=staged,original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
            old_environment=original_environment,
            candidate_environment=candidate_environment,
            rollback_rehearsal=rollback_rehearsal,runtime_uid=runtime_uid,
        )
        if result.get("offline_v9_rollback_rehearsal_verified") is not True:
            raise CandidateStagingDenied("complete original v9 rollback not verified")
        # A malicious/errant v9 writer could also race the last preflight.
        # Double-check original source after expensive audit, fail closed.
        assert_v9_source_matches_snapshot(
            original_data_root=original_data_root,
            original_code_root=original_code_root,
            original_backup=original_backup,
            pinned_manifest_sha256=pinned_manifest_sha256,
        )
    else:
        raise CandidateStagingDenied("only fresh and upgrade are supported")
    if (
        result.get("ok") is not True
        or result.get("candidate_test_only") is not True
        or result.get("live_cutover_authorized") is not False
    ):
        raise CandidateStagingDenied("v10 staged source admission denied")
    return {
        "ok":True,"mode":mode,
        "offline_stage_complete":True,
        "original_v9_rollback_verified":(
            mode=="upgrade" and
            result.get("offline_v9_rollback_rehearsal_verified") is True
        ),
        "original_v9_source_never_written":True,
        "candidate_test_only":True,
        "arbitrary_plugin_execution_authorized":False,
        "live_cutover_authorized":False,
    }


def main(argv: list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fresh",action="store_true")
    mode.add_argument("--upgrade",action="store_true")
    parser.add_argument("--stage",type=Path,required=True)
    parser.add_argument("--candidate-env",type=Path,required=True)
    parser.add_argument("--runtime-uid",type=int,required=True)
    parser.add_argument("--backup",type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--old-private-env",type=Path)
    parser.add_argument("--original-v9-data-root",type=Path)
    parser.add_argument("--original-v9-code-root",type=Path)
    parser.add_argument("--rollback-rehearsal",type=Path)
    parser.add_argument("--v9-all-writers-stopped",action="store_true")
    args=parser.parse_args(argv)
    try:
        report=prepare_candidate_by_host(
            mode="fresh" if args.fresh else "upgrade",
            staged=args.stage,candidate_environment=args.candidate_env,
            runtime_uid=args.runtime_uid,original_backup=args.backup,
            pinned_manifest_sha256=args.manifest_sha256,
            original_environment=args.old_private_env,
            original_data_root=args.original_v9_data_root,
            original_code_root=args.original_v9_code_root,
            rollback_rehearsal=args.rollback_rehearsal,
            all_v9_writers_stopped=args.v9_all_writers_stopped,
        )
        print(json.dumps(report,sort_keys=True))
        return 0
    except Exception as exc:
        # The operator's file paths and private configuration values are
        # deliberately NEVER disclosed. Partial dirs remain for diagnosis
        # but are NEVER marked accepted or overwritten in a retry.
        print(json.dumps({
            "ok":False,
            "candidate_test_only":True,
            "live_cutover_authorized":False,
            "error_type":type(exc).__name__,
            "detail":"offline candidate state preparation denied",
        },sort_keys=True))
        return 2


if __name__=="__main__":
    sys.exit(main())
