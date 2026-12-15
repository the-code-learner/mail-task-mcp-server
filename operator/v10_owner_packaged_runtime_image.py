"""Packaged owner-file role, exact signed OCI byte identity before admission.

Only the source-built nonroot networkless CI candidate is admitted.
The owner signature additionally binds this role's OCI leaf; the verified
signed receipt must continue to match that pin at every lifecycle edge.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import sys

from v10_offline_handoff_cli import (
    _require_ci,_require_owner_context,_load_owner_runtime_intent_by_host,
)
from postmaster.core_v10_signed_release_feed import verify_original_v10_independent_signed_release
from v10_original_oci_rootfs_runtime_binding import (
    PACKAGED_OWNER_MODULES,prove_actual_signed_image_matches_running_core_and_rust,
)

_ROOT=Path("/opt/postmaster")
_PYTHONPATH="/opt/postmaster/operator:/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci"
_ARCHIVE=Path("/mnt/v10-real-source-oci/image.oci.tar")
_PROOF_MARKER=object()


def _deny():
    raise PermissionError("v10 packaged owner runtime image refused")


def require_packaged_execution_context():
    _require_ci()
    _require_baked_owner_runtime()


def _require_baked_owner_runtime():
    # Physical check only. Callers establish their own execution context.
    if (
        os.environ.get("PYTHONPATH")!=_PYTHONPATH
        or any(os.environ.get(name) for name in ("PYTHONHOME","PYTHONINSPECT","PYTHONSTARTUP"))
        or sys.executable!="/opt/venv/bin/python"
        or not os.statvfs(_ROOT).f_flag & os.ST_RDONLY
        or _ROOT.resolve(strict=True)!=_ROOT
        or Path(__file__).resolve(strict=True)!=_ROOT/"operator"/Path(__file__).name
        or {p.name for p in (_ROOT/"operator").iterdir()}!=set(PACKAGED_OWNER_MODULES)
    ):
        _deny()
    # Read-only bind mounts are also forbidden over baked runtime paths;
    # the whole purpose is to verify the actually executing image, not a
    # matching checkout substituted by the operator.
    raw=Path("/proc/self/mountinfo").read_bytes()
    if len(raw)>2*1024*1024:
        _deny()
    for line in raw.decode("ascii").splitlines():
        p=line.partition(" - ")[0].split()
        if len(p)<6:
            _deny()
        target=p[4]
        if target!="/" and (target==str(_ROOT) or target.startswith(str(_ROOT)+"/")
                            or str(_ROOT).startswith(target.rstrip("/")+"/")):
            _deny()


@dataclass(frozen=True,repr=False)
class PackagedRuntimeImagePin:
    _source:str
    _archive_sha256:str
    _leaf:str
    _pid:int
    _marker:object

    def __post_init__(self):
        if self._marker is not _PROOF_MARKER or self._pid!=os.getpid():
            _deny()

    def assert_matches_by_host(self,record):
        _require_owner_context()
        _require_baked_owner_runtime()
        if (self._marker is not _PROOF_MARKER or self._pid!=os.getpid()
            or (self._source,self._archive_sha256,self._leaf)!=(
                record["source_commit"],record["archive_sha256"],
                record["immutable_signed_OCI_image_ref"].rsplit("@sha256:",1)[1])):
            _deny()
        return self._leaf


def bind_packaged_owner_runtime_image_by_host(*,mode,intent_file,trusted_release_root_file):
    try:
        _require_owner_context()
        _require_baked_owner_runtime()
        _,preview,_,_,_,_=_load_owner_runtime_intent_by_host(
            intent_file=intent_file,trusted_release_root_file=trusted_release_root_file,
            explicit_preproduction_only=True,
        )
        source=(_ROOT/"ci"/"SOURCE_COMMIT").read_text(encoding="ascii").strip()
        if (preview["mode"]!=mode or preview["expected_source_commit"]!=source
            or preview["archive_path"]!=_ARCHIVE):
            _deny()
        signed=verify_original_v10_independent_signed_release(
            manifest_bytes=preview["signed_release_manifest"],
            detached_signature=preview["detached_release_signature"],
            owner_policy=preview["owner_release_policy"],
            explicit_offline_verification=True,
        )
        if (signed["source_commit"]!=source or
            signed["archive_sha256"]!=preview["expected_archive_sha256"]):
            _deny()
        leaf=signed["image_ref"].rsplit("@sha256:",1)[1]
        proof=prove_actual_signed_image_matches_running_core_and_rust(
            archive=_ARCHIVE,expected_archive_sha256=signed["archive_sha256"],
            expected_source_sha=source,expected_runnable_oci_manifest_sha256=leaf,
            explicit_preproduction_only=True,require_packaged_owner_runtime=True,
        )
        if (proof.get("packaged_owner_runtime_modules_match_signed_image") is not True
            or proof.get("production_ready") is not False
            or proof.get("live_cutover_authorized") is not False):
            _deny()
        return PackagedRuntimeImagePin(source,signed["archive_sha256"],leaf,os.getpid(),_PROOF_MARKER)
    except BaseException:
        _deny()
