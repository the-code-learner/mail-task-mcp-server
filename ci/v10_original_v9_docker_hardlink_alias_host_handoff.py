"""REAL Docker bind of an outside hardlink to a disposable original inode.

Host-only proof on GitHub Actions' synthetic OCI image. No original nine-
service bytes are touched; an independent throwaway DATA/CODE fixture is
created UNDER RUNNER_TEMP, then disposed of. This demonstrates that path-
only Docker mount inventory misses a same-inode hardlink, while full source
nlink admission correctly refuses it before migration. No production use.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from v10_original_v9_host_writer_pidfd_handoff import _source_host_root, _run
from v10_original_v9_multiwriter_host_handoff import _clean
from v10_original_v9_nine_service_ro_mount_handoff import _entry_digest
from v10_original_v9_docker_writer_inventory import (
    OriginalWriterInventoryDenied, audit_container_records,
    inspect_running_writer_mounts,
)

_CID = re.compile(r"[0-9a-f]{64}\Z")
_DENIED = "v10 synthetic Docker hardlink inode alias proof denied"
_PHASE = "preflight"
_NAME = "postmaster-v10-hardlink-alias-"
_TARGET = "/tmp/postmaster-original-alias.db"


class V10DockerHardlinkAliasDenied(RuntimeError):
    pass


def _deny() -> None:
    raise V10DockerHardlinkAliasDenied(_DENIED)


def inspect_known_hardlink_alias(
    raw: str, *, owned_id: str, run_id: str, alias: Path, workspace: str,
) -> dict:
    """Parse only exact owned CID/name, known source/checkout and mounts."""
    if (
        not isinstance(raw, str) or len(raw)>16384
        or not isinstance(owned_id, str) or not _CID.fullmatch(owned_id)
        or not isinstance(run_id, str) or not run_id.isdecimal()
        or not 1<=len(run_id)<=18 or run_id.startswith("0")
        or not isinstance(alias, Path) or not alias.is_absolute()
        or not isinstance(workspace, str) or not workspace.startswith("/")
    ):
        _deny()
    parts=raw.strip().split("|",4)
    if len(parts)!=5:
        _deny()
    cid,name,running,policy,mount_json=parts
    if (
        cid!=owned_id or name!="/"+_NAME+run_id
        or running!="true" or policy!="no"
    ):
        _deny()
    try:
        mounts=json.loads(mount_json)
    except (ValueError,TypeError):
        _deny()
    if not isinstance(mounts, list) or len(mounts)!=2:
        _deny()
    got={}
    for m in mounts:
        if (
            not isinstance(m,dict) or m.get("Type")!="bind"
            or type(m.get("RW")) is not bool
            or not isinstance(m.get("Source"),str)
            or not isinstance(m.get("Destination"),str)
            or m["Destination"] in got
        ):
            _deny()
        got[m["Destination"]]=(m["Source"],m["RW"])
    if got!={"/repo":(workspace,False),_TARGET:(str(alias),True)}:
        _deny()
    return {
        "id":cid,"running":True,"restart":"no",
        "mounts":mounts,
    }


def _refused(protected: tuple[Path, Path]) -> None:
    try:
        inspect_running_writer_mounts(protected)
    except OriginalWriterInventoryDenied:
        return
    _deny()


def _host() -> None:
    global _PHASE
    original_root,workspace,image=_source_host_root()
    protected=(original_root/"data",original_root/"code")
    if inspect_running_writer_mounts(protected)!=0:
        _deny()
    original_frozen=(_entry_digest(protected[0]),_entry_digest(protected[1]))
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    cid=""
    _PHASE="construct_independent_no_credential_fixture"
    try:
        with tempfile.TemporaryDirectory(
            prefix="postmaster-v10-unrelated-inode-alias-",dir=temp,
        ) as directory:
            root=Path(directory).resolve(strict=True)
            data,code,external=(root/"data",root/"code",root/"unrelated-volume")
            for folder in (data,code,external):
                folder.mkdir(mode=0o700)
            original=data/"analytics.db"
            content=b"v10 disposable original source (not a real SQLite database)\n"
            original.write_bytes(content)
            original.chmod(0o600)
            os.chown(original,65532,65532)
            (code/"original.py").write_text("# synthetic code; no mail\n")
            alias=external/"unrelated-db"
            expected=original.lstat()
            if (
                expected.st_nlink!=1
                or inspect_running_writer_mounts((data,code))!=0
            ):
                _deny()
            _PHASE="external_hardlink_created"
            os.link(original,alias,follow_symlinks=False)
            witness=alias.lstat()
            if (
                not stat.S_ISREG(witness.st_mode)
                or witness.st_dev!=expected.st_dev
                or witness.st_ino!=expected.st_ino
                or original.lstat().st_nlink!=2
            ):
                _deny()
            # Even before Docker starts, a hardlink is an untrusted
            # external write authority. The new host admission must
            # reject the source while the outside link remains alive.
            _refused((data,code))
            _PHASE="real_docker_external_hardlink_bind"
            name=_NAME+os.environ["GITHUB_RUN_ID"]
            cid=_run(
                "docker","run","--detach","--pull=never","--restart=no",
                "--name",name,"--network=none","--read-only",
                "--user","65532:65532","--cap-drop=ALL",
                "--security-opt","no-new-privileges",
                "--pids-limit=32","--memory=256m","--cpus=1",
                "--mount",f"type=bind,source={workspace},target=/repo,readonly",
                "--mount",f"type=bind,source={alias},target={_TARGET}",
                image,"-c","import time; time.sleep(90)",
            )
            if not _CID.fullmatch(cid):
                _deny()
            raw=_run(
                "docker","inspect","--type","container","--format",
                "{{.Id}}|{{.Name}}|{{.State.Running}}|"
                "{{.HostConfig.RestartPolicy.Name}}|{{json .Mounts}}",
                cid,timeout=15,
            )
            seen=inspect_known_hardlink_alias(
                raw,owned_id=cid,run_id=os.environ["GITHUB_RUN_ID"],
                alias=alias,workspace=workspace,
            )
            # Explicitly prove why a pathname-only mount inventory is
            # insufficient: mount Source is OUTSIDE DATA/CODE roots even
            # while its backing inode is the protected original file.
            pathname_only=audit_container_records(
                (str(data),str(code)),
                [{
                    "id":seen["id"],"running":seen["running"],
                    "restarting":False,"restart":seen["restart"],
                    "mounts":seen["mounts"],
                }],
            )
            if pathname_only!=0:
                _deny()
            _refused((data,code))
            _PHASE="remove_exact_owned_container"
            if _run("docker","kill","--signal=KILL",cid)!=cid:
                _deny()
            if _run("docker","wait",cid)!="137":
                _deny()
            if _run("docker","rm",cid)!=cid:
                _deny()
            cid=""
            # A STOPPED Docker container with mount still present is
            # independently denied until explicitly removed. Test-owned
            # temp alias is unlinked ONLY after our container is gone.
            _refused((data,code))
            alias.unlink()
            now=original.lstat()
            if (
                now.st_dev!=expected.st_dev or now.st_ino!=expected.st_ino
                or now.st_nlink!=1 or original.read_bytes()!=content
                or inspect_running_writer_mounts((data,code))!=0
            ):
                _deny()
            if original_frozen!=(
                _entry_digest(protected[0]),_entry_digest(protected[1]),
            ):
                _deny()
            print(json.dumps({
                "kind":"postmaster.v10.preproduction.original-inode-hardlink-docker.v1",
                "actual_docker_rw_bind_of_external_hardlink":True,
                "same_original_inode_under_unrelated_host_path":True,
                "docker_path_only_inventory_missed_hardlink":True,
                "new_inode_link_gate_refused_running_and_stopped_alias":True,
                "original_nine_service_data_and_code_untouched":True,
                "synthetic_source_bytes_and_inode_preserved":True,
                "all_test_owned_container_and_alias_cleaned":True,
                "automatic_mail_or_plugin_execution":False,
                "hostwide_writer_lease":False,
                "production_ready":False,
            },sort_keys=True))
    finally:
        _clean(cid)
        # No cleanup operations against installed v9/Portainer/unknown CID.


if __name__=="__main__":
    try:
        if sys.argv[1:]!=["host"]:
            _deny()
        _host()
    except Exception:
        raise SystemExit(_DENIED+" at "+_PHASE) from None
