"""Durable *CI-only* monotonic admission after real signed original OCI audit.

No operator update or installation. An independently supplied 256-bit host
integrity key seals each accepted digest/sequence row in private SQLite FULL
WAL. The signed *actual archive bytes and runnable OCI manifest* must pass
the original verifier BEFORE any ledger mutation. Sequential or concurrent
replay cannot be newly accepted in this local host state.

WARNING: restoring both the database AND a previously valid signed record
from an older backup can evade a local HMAC counter. Production requires a
separate durable external monotonic witness or TPM/KMS policy anchor.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    _ordered_version,
)
from v10_signed_image_archive_binding import (
    V10OriginalSignedArchivePairDenied,
    verify_original_v10_signed_archive_pair,
)

_ALLOWED_PREFIX="postmaster-v10-monotonic-ci-"
_DATABASE="signed-original-oci-floor.sqlite3"
_COLUMNS=("scope","sequence","release_version","image_ref",
          "archive_sha256","source_sha","trust_root_sha256","seal")
_SCHEMA="""CREATE TABLE IF NOT EXISTS original_signed_release_floor(
scope TEXT PRIMARY KEY NOT NULL,
sequence INTEGER NOT NULL,
release_version TEXT NOT NULL,
image_ref TEXT NOT NULL,
archive_sha256 TEXT NOT NULL,
source_sha TEXT NOT NULL,
trust_root_sha256 TEXT NOT NULL,
seal TEXT NOT NULL
) WITHOUT ROWID"""


class V10OfflineMonotonicAdmissionDenied(RuntimeError):
    """Fixed refusal, never reveal caller keys, archive bytes or DB state."""


def _deny()->None:
    raise V10OfflineMonotonicAdmissionDenied(
        "original CI signed OCI durable monotonic admission refused"
    )


def _seal(fields:tuple[Any,...],secret:bytes)->str:
    return hmac.new(
        secret,
        b"postmaster.v10.local-ci-only-monotonic-floor.v1\0"
        +json.dumps(fields,separators=(",",":"),ensure_ascii=True).encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def _checked_root(root:Path)->Path:
    if (
        not isinstance(root,Path)
        or not root.is_absolute()
        or root.parent!=Path("/tmp")
        or not root.name.startswith(_ALLOWED_PREFIX)
        or root.is_symlink() or not root.is_dir()
        or os.name!="posix" or os.geteuid()==0
    ):
        _deny()
    mode=root.stat()
    if (
        not stat.S_ISDIR(mode.st_mode)
        or mode.st_uid!=os.geteuid()
        or stat.S_IMODE(mode.st_mode)!=0o700
    ):
        _deny()
    return root


def commit_original_v10_offline_signed_monotonic_floor(
    *, archive:Path,manifest_bytes:bytes,detached_signature:bytes,
    owner_policy:OriginalV10SignedFeedOwnerPolicy,
    expected_original_source_sha:str,host_seal_key:bytes,
    private_ci_root:Path,explicit_ci_only:bool=False,
    allow_initialize_new_ledger:bool=False,
)->dict[str,Any]:
    if (
        explicit_ci_only is not True
        or type(allow_initialize_new_ledger) is not bool
        or type(host_seal_key) is not bytes
        or len(host_seal_key)!=32
        or not any(host_seal_key)
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
    ):
        _deny()
    root=_checked_root(private_ci_root)
    # Verify signature, original source, whole TAR and the ACTUAL OCI
    # runnable manifest leaf, never trust an unvalidated JSON receipt.
    try:
        attest=verify_original_v10_signed_archive_pair(
            archive=archive,manifest_bytes=manifest_bytes,
            detached_signature=detached_signature,
            owner_policy=owner_policy,
            expected_original_source_sha=expected_original_source_sha,
            explicit_ci_only=True,
        )
    except V10OriginalSignedArchivePairDenied:
        _deny()
    if attest.get("production_ready") is not False:
        _deny()
    payload=json.loads(manifest_bytes)
    scope="postmaster-v10-oss-independent:"+owner_policy.channel
    row=(
        scope,payload["sequence"],payload["version"],payload["image_ref"],
        payload["image_archive_sha256"],payload["source_commit"],
        hashlib.sha256(owner_policy.public_ed25519_key).hexdigest(),
    )
    dbpath=root/_DATABASE
    if dbpath.is_symlink():
        _deny()
    was_present=dbpath.exists()
    if not was_present and allow_initialize_new_ledger is not True:
        _deny()
    fd=None
    conn=None
    try:
        # Private root and O_NOFOLLOW prevent a symlink substitution while
        # creating the DB; SQLite owns the actual FULL-sync WAL commit.
        fd=os.open(str(dbpath),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        info=os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)!=0o600
        ):
            _deny()
        os.close(fd)
        fd=None
        conn=sqlite3.connect(str(dbpath),timeout=5,isolation_level=None)
        conn.execute("PRAGMA busy_timeout=5000")
        mode=conn.execute("PRAGMA journal_mode=WAL").fetchone()
        conn.execute("PRAGMA synchronous=FULL")
        synced=conn.execute("PRAGMA synchronous").fetchone()
        if (
            mode!=("wal",) or synced!=(2,)
            or conn.execute("PRAGMA integrity_check").fetchone()!=("ok",)
        ):
            _deny()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(_SCHEMA)
        cols=tuple(c[1] for c in conn.execute(
            "PRAGMA table_info(original_signed_release_floor)"
        ))
        if cols!=_COLUMNS:
            _deny()
        previous=conn.execute(
            "SELECT scope,sequence,release_version,image_ref,"
            "archive_sha256,source_sha,trust_root_sha256,seal "
            "FROM original_signed_release_floor WHERE scope=?",
            (scope,),
        ).fetchone()
        if previous is not None:
            historical=tuple(previous[:-1])
            mac=previous[-1]
            if (
                len(historical)!=7
                or type(historical[1]) is not int
                or type(mac) is not str
                or not hmac.compare_digest(_seal(historical,host_seal_key),mac)
                or historical[6]!=row[6]
                or row[1]<=historical[1]
                or _ordered_version(row[2])<=_ordered_version(historical[2])
            ):
                _deny()
        else:
            if was_present and allow_initialize_new_ledger is not True:
                # A DB with no matching scope is treated as an explicit
                # initialization decision, never implicit auto-repair.
                _deny()
        conn.execute(
            "INSERT OR REPLACE INTO original_signed_release_floor "
            "(scope,sequence,release_version,image_ref,archive_sha256,"
            "source_sha,trust_root_sha256,seal) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (*row,_seal(row,host_seal_key)),
        )
        conn.commit()
        persisted=conn.execute(
            "SELECT sequence,seal FROM original_signed_release_floor "
            "WHERE scope=?",(scope,),
        ).fetchone()
        if persisted!=(row[1],_seal(row,host_seal_key)):
            _deny()
    except (
        OSError,sqlite3.Error,ValueError,TypeError,
        V10OfflineMonotonicAdmissionDenied,
    ):
        if conn is not None and conn.in_transaction:
            conn.rollback()
        _deny()
    finally:
        if conn is not None:
            conn.close()
        if fd is not None:
            os.close(fd)
    return {
        "kind":"postmaster.v10.preproduction.ci-only-signed-oci-durable-floor.v1",
        "original_source_and_actual_oci_archive_reverified":True,
        "real_detached_ed25519_and_oci_leaf_verified":True,
        "private_sqlite_full_wal_monotonic_commit":True,
        "signed_release_sequence":row[1],
        "independent_host_hmac_secret_required":True,
        "previous_local_floor_existed":previous is not None,
        "network_or_docker_used":False,
        "external_monotonic_witness_verified":False,
        "publisher_registry_provenance_verified":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }
