"""First source-pinned, HMAC-sealed private writable v10 generation restart.

This is an ACTUAL host-owned, offline *clean-shutdown* continuation of the
original nine-service migrated DATA candidate. It is not crash recovery for
unsealed in-flight writes, an SMTP permission, a live v9 cutover or a
production roll-forward controller. There is NO silent repair/rollback.

The original V3 DATA+CODE, independent v9 rollback and SMTP hold never
change. The first-party FileStore/Knowledge/Scheduler candidate may change;
after ALL HTTP/SDK writers are drained but BEFORE private kernel leases are
released, the trusted host may seal exactly one deterministic physical
generation. New host boot requires independent SHA256 receipt pin and HMAC
key; any unsealed changes are quarantined. No guest/HTTP/MCP entrypoint.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import sqlite3
import stat
from typing import Any
from urllib.parse import quote

from v10_original_eight_db_private_derivative import (
    _file_sha256,_regular_private,_runtime_source_rows,_sync_dir,_write_once,
)
from v10_original_file_blobs_private_derivative import _blob_sha_from_fd
from v10_original_migrated_file_store_core_binding import (
    OriginalV10MigratedCoreReadOnlyFileStore,
)

_SCHEMA="postmaster.v10.preproduction.mutable-generation-clean-shutdown.v1"
_DOMAIN=b"postmaster.v10.offline.mutable-generation.v1\x00"
_MAX=48*1024*1024
_MAX_BLOBS=100000
_MAX_TOTAL=8*1024*1024*1024
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_PREFIX=re.compile(r"[a-f0-9]{2}\Z")
_SUFFIX=re.compile(r"[a-f0-9]{62}\Z")
_CANDIDATE=re.compile(r"candidate-[a-z][a-z0-9-]{0,40}\Z")
_ENTRY="generation-00000001.json"
_MAX_GENERATIONS=256


def _entry(index:int)->str:
    if type(index) is not int or not 1<=index<=_MAX_GENERATIONS:
        _deny()
    return f"generation-{index:08d}.json"


def _journal_chain(*,journal:Path,host_key:bytes,candidate:str,
                   generation:int,expected_sha256:str)->dict:
    """Verify every immutable predecessor HMAC + SHA in the append-only chain.

    The expected current SHA *must* originate from the trusted host/external
    monotonic witness, NEVER from a self-described latest file in DATA.
    Older receipts' private SQL identities must NOT be compared to later
    generations' legitimately modified databases.
    """
    if (
        type(expected_sha256) is not str
        or _SHA.fullmatch(expected_sha256) is None
        or type(host_key) is not bytes or len(host_key)<32
    ):
        _deny()
    expected=[_entry(i) for i in range(1,generation+1)]
    _regular_private(journal,directory=True)
    if sorted(x.name for x in journal.iterdir())!=expected:
        _deny()
    previous_sha=None
    baseline=None
    origin=None
    last=None
    for i in range(1,generation+1):
        raw=_pinned_private_file(journal/_entry(i),minimum=100)
        sha=hashlib.sha256(raw).hexdigest()
        parsed=json.loads(raw,object_pairs_hook=_unique_pairs,
                          parse_constant=lambda x:_deny())
        if type(parsed) is not dict or set(parsed)!={"payload","mac"}:
            _deny()
        payload=parsed["payload"]
        mac=parsed["mac"]
        if (
            type(payload) is not dict
            or type(mac) is not str or _SHA.fullmatch(mac) is None
            or not hmac.compare_digest(
                mac,hmac.new(host_key,_DOMAIN+_canonical(payload),
                             hashlib.sha256).hexdigest()
            )
            or payload.get("schema")!=_SCHEMA
            or payload.get("candidate")!=candidate
            or payload.get("generation")!=i
            or payload.get("previous_generation")!=previous_sha
            or payload.get("original_v9_data_and_rollback_untouched") is not True
            or any(payload.get(k) is not False for k in (
                "smtp_replay_or_worker_authorized","production_ready",
                "live_cutover_authorized",
            ))
        ):
            _deny()
        if i==1:
            baseline=payload.get("first_copy_hmac_manifest_sha256")
            origin=payload.get("original_source_fingerprint")
            if (
                type(baseline) is not dict or set(baseline)!={"db","blobs"}
                or any(type(v) is not str or _SHA.fullmatch(v) is None
                       for v in baseline.values())
                or type(origin) is not str or _SHA.fullmatch(origin) is None
            ):
                _deny()
        if (
            payload.get("first_copy_hmac_manifest_sha256")!=baseline
            or payload.get("original_source_fingerprint")!=origin
        ):
            _deny()
        previous_sha=sha
        last=payload
    if previous_sha!=expected_sha256:
        _deny()
    return last



class OriginalV10GenerationRecoveryDenied(PermissionError):
    """Fixed diagnostic: no source paths, JWT, keys or file contents."""


def _deny()->None:
    raise OriginalV10GenerationRecoveryDenied(
        "original source-migrated writable v10 generation recovery denied"
    )


def _canonical(obj:dict)->bytes:
    return json.dumps(obj,sort_keys=True,separators=(",",":"),
                      ensure_ascii=True,allow_nan=False).encode("ascii")


def _stat_identity(st:os.stat_result)->tuple[int,...]:
    """Ignore atime only: O_RDONLY may legitimately update Linux relatime."""
    return (st.st_dev,st.st_ino,st.st_uid,st.st_gid,st.st_mode,
            st.st_nlink,st.st_size,st.st_ctime_ns,st.st_mtime_ns)


def _pinned_private_file(path:Path,*,minimum:int=1,maximum:int=_MAX)->bytes:
    # Parent journal authority is pinned every time, not just at initial
    # load: a post-load rename of 0700 private directory is an attack.
    _regular_private(path.parent,directory=True)
    _regular_private(path,directory=False)
    before=path.lstat()
    if not minimum<=before.st_size<=maximum:
        _deny()
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        if _stat_identity(os.fstat(fd))!=_stat_identity(before):
            _deny()
        raw=os.pread(fd,before.st_size+1,0)
        if (
            len(raw)!=before.st_size
            or _stat_identity(os.fstat(fd))!=_stat_identity(before)
            or _stat_identity(path.lstat())!=_stat_identity(before)
        ):
            _deny()
        return raw
    finally:
        os.close(fd)


def _unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            _deny()
        out[k]=v
    return out


def _source_fingerprint(source:OriginalV10MigratedCoreReadOnlyFileStore)->str:
    if (
        not isinstance(source,OriginalV10MigratedCoreReadOnlyFileStore)
        or source._owner_pid!=os.getpid() or not source._mount.open
        or source._mount._owner_pid!=os.getpid()
    ):
        _deny()
    records=_runtime_source_rows(source._mount)
    source.prove_migrated_original_source()
    return hashlib.sha256(_canonical({
        "stage":str(source._mount._stage),
        "stores":[{
            "name":name,
            "relative":records[name]["relative"],
            "sha":records[name]["source_sha256"],
            "identity":records[name]["source_identity"],
        } for name in sorted(records)],
    })).hexdigest()


def _paths(source,root_db:Path,root_blobs:Path,candidate:str,journal:Path)->tuple[Path,Path]:
    workspace=source._mount._stage.parents[1]
    if (
        not isinstance(root_db,Path) or not isinstance(root_blobs,Path)
        or not isinstance(journal,Path) or not isinstance(candidate,str)
        or _CANDIDATE.fullmatch(candidate) is None
        or not all(p.is_absolute() for p in (root_db,root_blobs,journal))
        or root_db!=workspace/"candidate-derived-v10-sqlite"
        or root_blobs!=workspace/"candidate-derived-v10-blobs"
        or journal!=workspace/"candidate-mutable-generation-journal"
        or any(p.is_symlink() for p in (root_db,root_blobs,journal))
        or root_db==root_blobs or journal==root_db or journal==root_blobs
        or source._mount._backup.is_relative_to(root_db)
        or source._mount._stage.is_relative_to(root_db)
        or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
    ):
        _deny()
    for root in (root_db,root_blobs):
        _regular_private(root,directory=True)
        _regular_private(root/candidate,directory=True)
    data=root_db/candidate/"data"
    blobs=root_blobs/candidate/"blobs"
    _regular_private(data,directory=True)
    _regular_private(blobs,directory=True)
    return data,blobs


def _admit(source,root_db,root_blobs,candidate,journal,host_key,explicit)->tuple[Path,Path,str]:
    if (
        explicit is not True or os.name!="posix" or os.geteuid()==0
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or any(os.environ.get(k) for k in (
            "SMTP_HOST","IMAP_HOST","MAIL_EMAIL","MAIL_PASSWORD",
            "CLOUDFLARE_API_TOKEN","CF_ACCESS_CLIENT_SECRET",
        ))
        or type(host_key) is not bytes or len(host_key)<32
    ):
        _deny()
    fingerprint=_source_fingerprint(source)
    data,blobs=_paths(source,root_db,root_blobs,candidate,journal)
    return data,blobs,fingerprint


def _db_inventory(source,data:Path)->tuple[dict,dict]:
    return _db_inventory_for_stores(source._mount._stores,data,
                                    native_ninth=source._native_ninth_by_host)


def _db_inventory_for_stores(stores,data:Path,*,native_ninth=False)->tuple[dict,dict]:
    # Exact shared private SQLite namespace. Legacy callers still require
    # exactly eight, and may not silently recover a ninth.
    from v10_original_stage_sqlite_core_mount import _NAMES
    if type(native_ninth) is not bool:_deny()
    names=set(_NAMES)|({"structured_data"} if native_ninth else set())
    expected={PurePosixPath(item.relative).as_posix() for item in stores.values()}
    if set(stores)!=names or len(expected)!=len(names):_deny()
    observed=set()
    for dirpath,dirs,files in os.walk(data,followlinks=False):
        for d in dirs:
            _regular_private(Path(dirpath)/d,directory=True)
        for f in files:
            path=Path(dirpath)/f
            _regular_private(path,directory=False)
            observed.add(path.relative_to(data).as_posix())
    if observed!=expected:
        _deny()
    manifest={}
    rows={}
    for name,item in sorted(stores.items()):
        path=data.joinpath(*PurePosixPath(item.relative).parts)
        _regular_private(path,directory=False)
        actual_sha=_file_sha256(path)
        # Real SQLite integrity check on the writable copy in immutable
        # RO mode, never on a WAL-checkpoint-capable original v9 handle.
        uri="file:"+quote(str(path),safe="/")+"?mode=ro&immutable=1"
        db=sqlite3.connect(uri,uri=True,timeout=.25)
        try:
            db.execute("PRAGMA query_only=ON")
            if name=="structured_data":db.execute("PRAGMA trusted_schema=OFF")
            if (
                db.execute("PRAGMA query_only").fetchone()[0]!=1
                or db.execute("PRAGMA quick_check").fetchone()[0]!="ok"
                or (name!="structured_data" and db.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                ).fetchone()[0]!=item.table_count)
            ):
                _deny()
            if name=="files":
                file_rows=db.execute(
                    "SELECT sha256,size_bytes FROM stored_files ORDER BY sha256"
                ).fetchall()
                rows["files"]=len(file_rows)
            elif name=="knowledge":
                rows["knowledge"]=db.execute(
                    "SELECT COUNT(*) FROM knowledge_items"
                ).fetchone()[0]
            elif name=="mailbox_cache":
                rows["mailbox_cache"]=db.execute(
                    "SELECT COUNT(*) FROM mailbox_cache_messages"
                ).fetchone()[0]
            elif name=="scheduler":
                original_ids={x[0] for x in
                              stores["scheduler"].connection.execute(
                                  "SELECT id FROM jobs")}
                cloned_ids={x[0] for x in db.execute("SELECT id FROM jobs")}
                if not original_ids.issubset(cloned_ids):
                    _deny()
                rows["scheduler"]=len(cloned_ids)
            elif name=="structured_data":
                # Native tables can legitimately be created after initial
                # handoff. Validate the real metadata/physical schema, not
                # the source's frozen table count.
                from v10_original_structured_data_backup import _schema
                native=_schema(db)
                rows["structured_data"]=native["native_rows"]
                rows["structured_data_tables"]=native["native_tables"]
        finally:
            db.close()
        state=path.lstat()
        manifest[name]={"relative":item.relative,"sha256":actual_sha,
                        "bytes":state.st_size,
                        "inode_identity":list(_stat_identity(state))}
    if set(rows)!=({"files","knowledge","scheduler","mailbox_cache"}|
                  ({"structured_data","structured_data_tables"} if native_ninth else set())):
        _deny()
    return manifest,{"rows":rows,"references":file_rows}


def _blob_inventory(blobs:Path,references:list)->dict[str,dict]:
    result={}
    total=0
    for prefix in sorted(blobs.iterdir()):
        if prefix.name==".incoming":
            _regular_private(prefix,directory=True)
            if any(prefix.iterdir()):
                _deny()
            continue
        if _PREFIX.fullmatch(prefix.name) is None:
            _deny()
        _regular_private(prefix,directory=True)
        for path in sorted(prefix.iterdir()):
            digest=prefix.name+path.name
            if _SUFFIX.fullmatch(path.name) is None or digest in result:
                _deny()
            _regular_private(path,directory=False)
            st=path.lstat()
            if not 0<=st.st_size<=512*1024*1024:
                _deny()
            fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                if _stat_identity(os.fstat(fd))!=_stat_identity(st):
                    _deny()
                sha=_blob_sha_from_fd(fd,st.st_size)
                if (
                    sha!=digest
                    or _stat_identity(os.fstat(fd))!=_stat_identity(st)
                    or _stat_identity(path.lstat())!=_stat_identity(st)
                ):
                    _deny()
                # Persist payload before declaring the HMAC physical seal.
                os.fsync(fd)
            finally:
                os.close(fd)
            # Source hash has been pinned; fsync directory entry created
            # by canonical FileStore.link() before signing its existence.
            _sync_dir(prefix)
            result[digest]={
                "size":st.st_size,
                "inode_identity":list(_stat_identity(st)),
            }
            total+=st.st_size
            if len(result)>_MAX_BLOBS or total>_MAX_TOTAL:
                _deny()
    _sync_dir(blobs)
    for sha,size in references:
        if (
            type(sha) is not str or _SHA.fullmatch(sha) is None
            or type(size) is not int
            or sha not in result or result[sha]["size"]!=size
        ):
            _deny()
    return result


def _inventory(source,root_db,root_blobs,candidate,journal,host_key,explicit,
               *,generation:int=1,previous_sha256:str|None=None)->dict:
    if (
        type(generation) is not int or not 1<=generation<=_MAX_GENERATIONS
        or (generation==1 and previous_sha256 is not None)
        or (generation>1 and (
            type(previous_sha256) is not str or
            _SHA.fullmatch(previous_sha256) is None
        ))
    ):
        _deny()
    data,blobs,original_fingerprint=_admit(
        source,root_db,root_blobs,candidate,journal,host_key,explicit
    )
    dbs,sql=_db_inventory(source,data)
    contents=_blob_inventory(blobs,sql["references"])
    if (
        sorted(x.name for x in root_db.joinpath(candidate).iterdir())!=["data","manifest.json"]
        or sorted(x.name for x in root_blobs.joinpath(candidate).iterdir())!=["blobs","manifest.json"]
    ):
        _deny()
    # The INITIAL source-pinned clone receipts are immutable, even though
    # their original DB/blob SHA parity no longer matches AFTER real writes.
    # A new signed working generation cannot erase/replace the v9 lineage.
    original_clone_manifests={
        "db":hashlib.sha256(_pinned_private_file(
            root_db/candidate/"manifest.json",minimum=50,maximum=64*1024
        )).hexdigest(),
        "blobs":hashlib.sha256(_pinned_private_file(
            root_blobs/candidate/"manifest.json",minimum=50
        )).hexdigest(),
    }
    # Reattest original immutable v9 source after all private I/O, not only
    # before it; a mid-snapshot source writer would be refused.
    if _source_fingerprint(source)!=original_fingerprint:
        _deny()
    return {
        "schema":_SCHEMA,"candidate":candidate,
        "original_source_fingerprint":original_fingerprint,
        "db":dbs,"blobs":contents,
        "first_copy_hmac_manifest_sha256":original_clone_manifests,
        "rows":sql["rows"],"generation":generation,
        "previous_generation":previous_sha256,
        "original_v9_data_and_rollback_untouched":True,
        "smtp_replay_or_worker_authorized":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


@dataclass
class OriginalV10CleanGeneration:
    """A signed clean, *one-use* restart proof tied to an external SHA pin."""
    source:OriginalV10MigratedCoreReadOnlyFileStore
    db_root:Path
    blob_root:Path
    journal:Path
    candidate:str
    host_key:bytes
    expected_sha256:str
    payload:dict
    owner_pid:int
    generation_index:int=1
    spent:bool=False
    host_head_guard:Any|None=None

    def _prove_unmodified_for_boot(self)->None:
        if self.spent or self.owner_pid!=os.getpid():
            _deny()
        candidate=_journal_chain(
            journal=self.journal,host_key=self.host_key,
            candidate=self.candidate,generation=self.generation_index,
            expected_sha256=self.expected_sha256,
        )
        if candidate!=self.payload:
            _deny()
        actual=_inventory(
            self.source,self.db_root,self.blob_root,self.candidate,
            self.journal,self.host_key,True,
            generation=self.generation_index,
            previous_sha256=self.payload["previous_generation"],
        )
        if actual!=self.payload:
            _deny()

    def prove_unmodified_for_boot(self)->None:
        try:
            self._prove_unmodified_for_boot()
        except BaseException:
            _deny()

    def prove_chain_unchanged_while_mutating(self)->None:
        """Live Core may mutate DBs, but predecessor receipts are immutable."""
        try:
            if not self.spent or self.owner_pid!=os.getpid():
                _deny()
            current=_journal_chain(
                journal=self.journal,host_key=self.host_key,
                candidate=self.candidate,generation=self.generation_index,
                expected_sha256=self.expected_sha256,
            )
            if current!=self.payload:
                _deny()
            if self.host_head_guard is not None:
                # The host-provisioned separately HMAC-signed generation
                # HEAD is required to remain immutable for the ENTIRE
                # resumed live Core/SDK lifespan, not just at admission.
                self.host_head_guard.assert_active()
        except BaseException:
            _deny()

    def spend_by_host_before_mutation(self)->dict:
        self.prove_unmodified_for_boot()
        if self.host_head_guard is not None:
            # Close admission→first canonical first-party SQL constructor
            # race. No host witness may be detached or modified while the
            # signed Core is about to spend this single-use generation.
            self.host_head_guard.assert_active()
        self.spent=True
        return self.payload


def _seal_original_clean_mutable_generation_by_host(
    *,core,root_db:Path,root_blobs:Path,journal:Path,candidate:str,
    host_key:bytes,explicit_development_opt_in:bool=False,
)->dict[str,Any]:
    """Create one-use HMAC generation ONLY after actual app requests drain.

    Caller must own the live first-party Core private kernel leases and
    *independently* ensure no in-flight SQLite worker or upload stream.
    This routine does not terminate HTTPS or claim crash-safe recovery.
    """
    from v10_original_three_domain_signed_core_runtime import OriginalV10ThreeDomainCore
    if (
        explicit_development_opt_in is not True
        or not isinstance(core,OriginalV10ThreeDomainCore)
        or core._closed or core.owner_pid!=os.getpid()
        or core.files.lease.owner_pid!=os.getpid()
        or not core.files.lease.active
        or str(core.files.store.db_path)!=str(
            root_db/candidate/"data"/core.source._mount._stores["files"].relative)
        or Path(core.files.store.root)!=root_blobs/candidate
    ):
        _deny()
    core.recheck_by_host()
    # Admit exact signed physical source, separate worktrees, host-only
    # nonroot/networkless policy BEFORE the first private SQLite checkpoint.
    _admit(core.source,root_db,root_blobs,candidate,journal,host_key,True)
    parent=core.files.recovered_clean_generation
    if parent is None:
        generation=1
        previous_sha=None
        if journal.exists() or journal.is_symlink():
            _deny()
    else:
        # A new generation is legal ONLY after a genuinely verified and
        # SPENT earlier receipt was used to start THIS signed Core. It may
        # not append to an unrelated copied directory or an abandoned boot.
        if (
            not isinstance(parent,OriginalV10CleanGeneration)
            or not parent.spent or parent.owner_pid!=os.getpid()
            or parent.source is not core.source
            or parent.candidate!=candidate
            or parent.db_root!=root_db or parent.blob_root!=root_blobs
            or parent.journal!=journal
            or not hmac.compare_digest(parent.host_key,host_key)
        ):
            _deny()
        _journal_chain(
            journal=journal,host_key=host_key,candidate=candidate,
            generation=parent.generation_index,
            expected_sha256=parent.expected_sha256,
        )
        generation=parent.generation_index+1
        _entry(generation)  # bound append-only journal length
        previous_sha=parent.expected_sha256
    # Quiescent: all three first-party writer handles must have closed and
    # all SQLite WALs must be fully retired, with zero temp upload bytes.
    data=root_db/candidate/"data"
    for item in core.source._mount._stores.values():
        path=data.joinpath(*PurePosixPath(item.relative).parts)
        _regular_private(path,directory=False)
        db=sqlite3.connect(str(path),timeout=1.0,isolation_level=None)
        try:
            status=db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if status is None or int(status[0])!=0:
                _deny()
        finally:
            db.close()
        if any(Path(str(path)+suffix).exists() for suffix in
               ("-wal","-shm","-journal")):
            _deny()
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        # WAL unlink and SQLite checkpoint metadata must survive a host
        # power loss before the signed generation becomes recoverable.
        _sync_dir(path.parent)
    _sync_dir(data)
    _sync_dir(root_db/candidate)
    payload=_inventory(
        core.source,root_db,root_blobs,candidate,journal,host_key,True,
        generation=generation,previous_sha256=previous_sha,
    )
    if core.source._native_ninth_by_host:
        # The same two initial receipts must remain pinned from boot
        # through all requests, checkpoint and the final seal.
        core.files._active()
        expected=dict(zip(("db","blobs"),(pin for _,pin in core.files.native_initial_manifests)))
        if payload["first_copy_hmac_manifest_sha256"]!=expected:_deny()
    raw_payload=_canonical(payload)
    signed=_canonical({
        "payload":payload,
        "mac":hmac.new(host_key,_DOMAIN+raw_payload,hashlib.sha256).hexdigest(),
    })
    if not 100<=len(signed)<=_MAX:
        _deny()
    # No overwrite or in-place edits: first generation makes a NEW private
    # journal, later ones require the exact verified history and append ONE
    # new O_EXCL fsynced receipt with continuous HMAC/SHA predecessor link.
    if generation==1:
        journal.mkdir(mode=0o700)
    _regular_private(journal,directory=True)
    if sorted(x.name for x in journal.iterdir())!=[
        _entry(i) for i in range(1,generation)
    ]:
        _deny()
    _write_once(journal/_entry(generation),signed)
    _sync_dir(journal)
    _sync_dir(journal.parent)
    return {
        "kind":"postmaster.v10.preproduction.chained-clean-mutable-generation-receipt.v1",
        "generation":generation,
        "previous_generation_sha256":previous_sha,
        "sha256":hashlib.sha256(signed).hexdigest(),
        "original_source_fingerprint":payload["original_source_fingerprint"],
        "source_sqlite_stores_unchanged":len(core.source._mount._stores),
        "working_first_party_domains_restorable":4 if core.source._native_ninth_by_host else 3,
        "sql_private_tables_verified":len(payload["db"]),
        "all_content_addressed_file_blobs_verified":len(payload["blobs"]),
        "original_v9_data_and_rollback_untouched":True,
        "unsealed_crash_writes_auto_recoverable":False,
        "external_anti_rollback_witness_required":True,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def _load_original_clean_mutable_generation_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root_db:Path,root_blobs:Path,journal:Path,candidate:str,
    host_key:bytes,expected_sha256:str,expected_generation:int=1,
    explicit_development_opt_in:bool=False,
)->OriginalV10CleanGeneration:
    """Only HOST-external current generation and SHA permit next Core boot."""
    _admit(source,root_db,root_blobs,candidate,journal,host_key,
           explicit_development_opt_in)
    payload=_journal_chain(
        journal=journal,host_key=host_key,candidate=candidate,
        generation=expected_generation,expected_sha256=expected_sha256,
    )
    proof=OriginalV10CleanGeneration(
        source=source,db_root=root_db,blob_root=root_blobs,journal=journal,
        candidate=candidate,host_key=host_key,
        expected_sha256=expected_sha256,payload=payload,
        owner_pid=os.getpid(),generation_index=expected_generation,
    )
    proof.prove_unmodified_for_boot()
    return proof


def seal_original_clean_mutable_generation_by_host(
    *,core,root_db:Path,root_blobs:Path,journal:Path,candidate:str,
    host_key:bytes,explicit_development_opt_in:bool=False,
)->dict[str,Any]:
    """Trusted one-use clean generation seal with uniform redacted refusal."""
    try:
        return _seal_original_clean_mutable_generation_by_host(
            core=core,root_db=root_db,root_blobs=root_blobs,
            journal=journal,candidate=candidate,host_key=host_key,
            explicit_development_opt_in=explicit_development_opt_in,
        )
    except BaseException:
        _deny()


def load_original_clean_mutable_generation_by_host(
    *,source:OriginalV10MigratedCoreReadOnlyFileStore,
    root_db:Path,root_blobs:Path,journal:Path,candidate:str,
    host_key:bytes,expected_sha256:str,expected_generation:int=1,
    explicit_development_opt_in:bool=False,
)->OriginalV10CleanGeneration:
    """Trusted externally SHA-pinned restore; never reveal private metadata."""
    try:
        return _load_original_clean_mutable_generation_by_host(
            source=source,root_db=root_db,root_blobs=root_blobs,
            journal=journal,candidate=candidate,host_key=host_key,
            expected_sha256=expected_sha256,
            expected_generation=expected_generation,
            explicit_development_opt_in=explicit_development_opt_in,
        )
    except BaseException:
        _deny()
