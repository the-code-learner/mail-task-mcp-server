"""Read-only admission witness for separately persisted first-party identity state.

Only a genuinely clean original Core generation and a durably consumed
owner-signed activation or recovery may publish an outside-profile receipt.
No SQLite connection, database repair, automatic restart or production authority.
"""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from v10_offline_handoff_cli import _private_bytes, _require_owner_context, _json_unique
from v10_owner_file_first_party_runtime_profile import _identity
from v10_fresh_external_head_anchor import FreshOutsideHostHead
from v10_original_external_head_anchor import OriginalOutsideHostHead
from v10_fresh_generation_witness import verify_fresh_clean_host_head_before_any_sql_by_host

_SCHEMA="postmaster.v10.preproduction.first-party-profile-clean.v1"
_DOMAIN=b"postmaster.v10.first-party-profile-clean.v1\0"
_NAMES=("authority.db","first-party-bootstrap.consumed","reviewed-wit.db","settings.db")
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_DB=256*1024*1024
_MAX_GENERATION=10000
_RECOVERY_DOMAIN=b"postmaster.v10.first-party-profile-recovery-consumed.v1\0"


class V10ProfileCleanStateDenied(PermissionError):
    """Fixed diagnostic. Never disclose a database, key or path."""


def _deny():
    raise V10ProfileCleanStateDenied("v10 private first-party clean state refused")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _stat(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,
            s.st_size,s.st_ctime_ns,s.st_mtime_ns)


@contextmanager
def _locked(root,expected):
    fd=-1
    try:
        if _identity(root)!=expected:
            _deny()
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        st=os.fstat(fd)
        if (st.st_dev,st.st_ino)!=expected or _identity(root)!=expected:
            _deny()
        yield fd
        if _identity(root)!=expected or _identity(root)!=(os.fstat(fd).st_dev,os.fstat(fd).st_ino):
            _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _inventory(root,dirfd,*,sync):
    """Exact raw bytes; reject live WAL/SHM, alias, FIFO or unexpected entry.

    Atime is deliberately not a byte-sensitive identity field. No SQLite
    checkpoint or connection is opened to turn an uncertain state clean.
    """
    before=_stat(os.fstat(dirfd))
    if sorted(os.listdir(dirfd))!=list(_NAMES):
        _deny()
    result={}
    for name in _NAMES:
        fd=-1
        try:
            path=root/name
            st=os.stat(name,dir_fd=dirfd,follow_symlinks=False)
            limit=64 if name=="first-party-bootstrap.consumed" else _MAX_DB
            if (
                not stat.S_ISREG(st.st_mode) or st.st_uid!=65532
                or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1
                or not 1<=st.st_size<=limit
                or (name=="first-party-bootstrap.consumed" and st.st_size!=64)
                or (name.endswith(".db") and st.st_size<512)
            ):
                _deny()
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                       dir_fd=dirfd)
            if _stat(os.fstat(fd))!=_stat(st) or _stat(path.lstat())!=_stat(st):
                _deny()
            if sync:
                os.fsync(fd)
            digest=hashlib.sha256()
            count=0
            while chunk:=os.read(fd,min(1024*1024,limit+1-count)):
                count+=len(chunk)
                if count>limit:
                    _deny()
                digest.update(chunk)
            if (
                count!=st.st_size or _stat(os.fstat(fd))!=_stat(st)
                or _stat(os.stat(name,dir_fd=dirfd,follow_symlinks=False))!=_stat(st)
                or _stat(path.lstat())!=_stat(st)
            ):
                _deny()
            result[name]={"identity":list(_stat(st)),"sha256":digest.hexdigest()}
        finally:
            if fd>=0:
                os.close(fd)
    if (
        sorted(os.listdir(dirfd))!=list(_NAMES)
        or _stat(os.fstat(dirfd))!=before or _stat(root.lstat())!=before
        or len({tuple(row["identity"][:2]) for row in result.values()})!=len(_NAMES)
    ):
        _deny()
    if sync:
        os.fsync(dirfd)
    return result


@contextmanager
def _outside(native,args,claim):
    stage=args["offline_install_parameters"]
    mode=args["mode"]
    if mode=="fresh":
        anchor_type=FreshOutsideHostHead
        core_root=stage["workspace"]/("fresh-first-party-native-core-"+stage["job_id"])
    elif mode=="upgrade":
        anchor_type=OriginalOutsideHostHead
        core_root=stage["workspace"]
    else:
        _deny()
    runner=native.runner_args()
    anchor=anchor_type(
        anchor_root=runner["external_anchor_root"],private_core_root=core_root,
        expected_source_commit=args["expected_source_commit"],
        expected_archive_sha256=claim["original_signed_archive_sha256"],
        host_key=runner["external_anchor_host_key"],
        remote_monotonic_client_by_host=runner.get("remote_monotonic_head_client_by_host"),
    )
    try:
        yield anchor
    finally:
        anchor.close()


def _clean_name(install,generation):
    return install+".profile-clean.json" if generation==1 else (
        install+f".profile-clean-{generation:08d}.json"
    )


def _spent_name(install,generation):
    return install+f".profile-recovery-{generation:08d}.consumed.json"


def _generation_ok(generation):
    return type(generation) is int and 1<=generation<=_MAX_GENERATION


def _write_once(dirfd,name,raw):
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
               0o600,dir_fd=dirfd)
    try:
        with os.fdopen(fd,"wb",closefd=False) as out:
            out.write(raw)
            out.flush()
            os.fsync(fd)
        os.fsync(dirfd)
    finally:
        os.close(fd)


def _recovery_raw(profile,claim,recovery_claim,recovery_approval):
    body={
        "schema":"postmaster.v10.preproduction.profile-recovery-consumed.v1",
        "original_claim_sha256":_sha(_canonical(claim)),
        "recovery_claim":recovery_claim,
        "recovery_approval_sha256":_sha(recovery_approval),
        "production_ready":False,"live_cutover_authorized":False,
    }
    mac=hmac.new(profile._keys["profile-state"],_RECOVERY_DOMAIN+_canonical(body),
                 hashlib.sha256).hexdigest()
    return _canonical({"body":body,"mac":mac})


def _prior_spent(*,profile,claim,ledger_root,generation):
    if generation==1:
        return None
    install=claim["original_handoff_receipt_hmac_sha256"]
    raw=_private_bytes(str(ledger_root/_spent_name(install,generation-1)),limit=8192)
    envelope=_json_unique(raw)
    if type(envelope) is not dict or set(envelope)!={"body","mac"} or _canonical(envelope)!=raw:
        _deny()
    body=envelope["body"]
    if (
        type(body) is not dict or set(body)!={"schema","original_claim_sha256","recovery_claim",
                  "recovery_approval_sha256","production_ready","live_cutover_authorized"}
        or body["schema"]!="postmaster.v10.preproduction.profile-recovery-consumed.v1"
        or body["original_claim_sha256"]!=_sha(_canonical(claim))
        or body["production_ready"] is not False or body["live_cutover_authorized"] is not False
        or type(body["recovery_approval_sha256"]) is not str
        or _SHA.fullmatch(body["recovery_approval_sha256"]) is None
        or type(envelope["mac"]) is not str
        or not hmac.compare_digest(envelope["mac"],hmac.new(
            profile._keys["profile-state"],_RECOVERY_DOMAIN+_canonical(body),
            hashlib.sha256).hexdigest())
    ):
        _deny()
    recovery=body["recovery_claim"]
    if (
        type(recovery) is not dict
        or recovery.get("schema")!=("postmaster.v10.preproduction."+claim["mode"]+"-file-recovery.v1")
        or recovery.get("decision")!="RECOVER_EXACT_CLEAN_GENERATION_ONCE"
        or recovery.get("original_claim_sha256")!=body["original_claim_sha256"]
        or recovery.get("original_handoff_receipt_hmac_sha256")!=install
        or recovery.get("prior_generation")!=generation-1
        or recovery.get("next_generation")!=generation
        or recovery.get("mode")!=claim["mode"]
        or recovery.get("production_ready") is not False
        or recovery.get("live_cutover_authorized") is not False
        or recovery.get("prior_profile_receipt_sha256")!=_sha(_private_bytes(
            str(ledger_root/_clean_name(install,generation-1)),limit=8192))
    ):
        _deny()
    return _sha(raw)


def _verify_fresh_core(native,args,claim,generation,head):
    stage=args["offline_install_parameters"]
    root=stage["workspace"]/("fresh-first-party-native-core-"+stage["job_id"])
    witness=stage["workspace"]/("candidate-fresh-independent-head-"+stage["job_id"])
    with _locked(root,_identity(root)) as fd:
        checked=verify_fresh_clean_host_head_before_any_sql_by_host(
            root=root,witness_root=witness,host_key=native.keys["fresh-witness"],
            externally_pinned_head_sha256=head,
            expected_source_commit=args["expected_source_commit"],
            expected_archive_sha256=claim["original_signed_archive_sha256"],
            expected_generation=generation,verified_exclusive_root_fd=fd,
        )
        if checked.generation!=generation or checked.head_sha256!=head:
            _deny()


def _receipt_bytes(*,profile,claim,signed,marker,generation,head,files,prior_spent):
    if (
        not _generation_ok(generation)
        or type(head) is not str or _SHA.fullmatch(head) is None
        or files["first-party-bootstrap.consumed"]["sha256"]!=
            _sha(_sha(_canonical(claim)).encode("ascii"))
    ):
        _deny()
    body={
        "schema":_SCHEMA,"mode":claim["mode"],"source_commit":claim["source_commit"],
        "installation_hmac_sha256":claim["original_handoff_receipt_hmac_sha256"],
        "owner_claim_sha256":_sha(_canonical(claim)),
        "owner_approval_sha256":_sha(signed),"consumption_sha256":_sha(marker),
        "generation":generation,"core_head_sha256":head,"profile_files":files,
        "production_ready":False,"live_cutover_authorized":False,
    }
    if generation>1:
        body["prior_profile_recovery_consumption_sha256"]=prior_spent
    key=profile._keys["profile-state"]
    if type(key) is not bytes or len(key)!=32:
        _deny()
    mac=hmac.new(key,_DOMAIN+_canonical(body),hashlib.sha256).hexdigest()
    raw=_canonical({"body":body,"mac":mac})
    if len(raw)>8192:
        _deny()
    return raw


def _witness(*,profile,native,args,claim,signed,marker,ledger_root,ledger_identity,
             generation,head,expected_receipt_sha256=None,seal=False,lease=None,spend=None):
    """Hold the actual outside-HEAD lease and both pinned private dir FDs."""
    try:
        _require_owner_context()
        install=claim["original_handoff_receipt_hmac_sha256"]
        if (
            _SHA.fullmatch(install) is None or type(head) is not str
            or _SHA.fullmatch(head) is None or type(generation) is not int
            or not _generation_ok(generation)
            or (not seal and (type(expected_receipt_sha256) is not str
                             or _SHA.fullmatch(expected_receipt_sha256) is None))
            or (seal and (expected_receipt_sha256 is not None or spend is not None))
            or args["mode"] not in ("fresh","upgrade")
            or (spend is not None and lease is None)
            or (seal and generation>1 and (lease is None or lease.generation+1!=generation))
        ):
            _deny()
        name=_clean_name(install,generation)
        spent_path=ledger_root/_spent_name(install,generation)
        path=ledger_root/name
        with _outside(native,args,claim) as anchor:
            if anchor.prior()!=(generation,head):
                _deny()
            with _locked(ledger_root,ledger_identity[:2]) as ledger_fd:
                with (_locked(profile._state,profile._identity) if lease is None
                      else nullcontext(lease.checked_fd(profile))) as state_fd:
                    if spent_path.exists() or spent_path.is_symlink():
                        _deny()
                    prior_spent=_prior_spent(profile=profile,claim=claim,ledger_root=ledger_root,
                                             generation=generation)
                    if not seal:
                        if args["mode"]=="fresh":
                            _verify_fresh_core(native,args,claim,generation,head)
                        else:
                            native.verify_recovery_by_host(stage=args["offline_install_parameters"],
                                                          generation=generation,head=head)
                    if not hmac.compare_digest(
                        _private_bytes(str(ledger_root/(install+".consumed.json")),limit=4096),
                        marker,
                    ):
                        _deny()
                    files=_inventory(profile._state,state_fd,sync=seal)
                    raw=_receipt_bytes(profile=profile,claim=claim,signed=signed,
                                       marker=marker,generation=generation,head=head,files=files,
                                       prior_spent=prior_spent)
                    if files!=_inventory(profile._state,state_fd,sync=False):
                        _deny()
                    if seal:
                        _write_once(ledger_fd,name,raw)
                        # Never remove a partial or published witness.
                    stored=_private_bytes(str(path),limit=8192)
                    if (
                        not hmac.compare_digest(stored,raw)
                        or (not seal and not hmac.compare_digest(_sha(stored),expected_receipt_sha256))
                        or anchor.prior()!=(generation,head)
                        or files!=_inventory(profile._state,state_fd,sync=False)
                        or not hmac.compare_digest(
                            _private_bytes(str(ledger_root/(install+".consumed.json")),limit=4096),
                            marker,
                        )
                    ):
                        _deny()
                    if anchor._remote is not None:
                        # Re-attest the exact signed remote HEAD at the final
                        # admission boundary, before any recovery spend.
                        anchor._remote.assert_prior((generation,head))
                    if spend is not None:
                        _write_once(ledger_fd,spent_path.name,spend)
                        if not hmac.compare_digest(_private_bytes(str(spent_path),limit=8192),spend):
                            _deny()
                    return {
                        "first_party_profile_clean_state_verified":True,
                        "first_party_profile_clean_receipt_sha256":_sha(stored),
                        "trusted_independent_host_generation_head_sha256":head,
                        "clean_signed_generation":generation,
                        "profile_database_count":3,
                        "independent_signed_remote_monotonic_HEAD_verified":anchor._remote is not None,
                        "fresh_full_Core_generation_read_only_verified":not seal and args["mode"]=="fresh",
                        "upgrade_full_Core_generation_read_only_verified":not seal and args["mode"]=="upgrade",
                        "automatic_recovery_authorized":False,
                        "production_ready":False,"live_cutover_authorized":False,
                    }
    except BaseException:
        _deny()


def seal_first_party_clean_profile_by_host(**parameters):
    return _witness(**parameters,seal=True)


def verify_first_party_clean_profile_by_host(**parameters):
    return _witness(**parameters,seal=False)

class FreshProfileRecoveryLease:
    """Both native modes; owner-private profile lease through final seal.

    Historical name retained for the first fresh recovery contract.
    """

    def __init__(self,*,profile,claim,ledger_root,generation,spend):
        self._profile=profile
        self._identity=profile._identity
        self._owner=os.getpid()
        self._claim_sha=_sha(_canonical(claim))
        self._generation=generation
        self._spent=ledger_root/_spent_name(claim["original_handoff_receipt_hmac_sha256"],generation)
        self._raw=spend
        self._lock=_locked(profile._state,profile._identity)
        self._fd=self._lock.__enter__()
        self._constructed=False
        self._admitted=False
        self._closed=False

    @property
    def generation(self):
        return self._generation

    def checked_fd(self,profile):
        if (
            self._closed or self._owner!=os.getpid()
            or profile._state!=self._profile._state or profile._identity!=self._identity
            or profile.claim!=self._profile.claim
            or _identity(profile._state)!=self._identity
            or (os.fstat(self._fd).st_dev,os.fstat(self._fd).st_ino)!=self._identity
        ):
            _deny()
        return self._fd

    def assert_spent(self,profile,claim_sha):
        self.checked_fd(profile)
        if not self._admitted or claim_sha!=self._claim_sha or not hmac.compare_digest(
            _private_bytes(str(self._spent),limit=8192),self._raw
        ):
            _deny()

    def spend_profile_constructor(self,profile,claim_sha):
        self.assert_spent(profile,claim_sha)
        if self._constructed or profile is not self._profile:
            _deny()
        self._constructed=True

    def new_runner_directory_by_host(self,profile,claim_sha):
        """One short, exclusive /tmp sibling per consumed generation.

        Never reuse or unlink a previous Runner socket; SIGTERM may leave
        it behind just as SIGKILL does. Original runner requires /tmp parent.
        """
        self.assert_spent(profile,claim_sha)
        if not self._constructed:
            _deny()
        path=Path("/tmp")/("v10-recovery-ipc-"+self._claim_sha[:32]+
                          f"-{self._generation+1:08d}")
        path.mkdir(mode=0o700)
        ident=_identity(path)
        with _locked(path,ident) as fd:
            if os.listdir(fd):
                _deny()
            os.fsync(fd)
        parent=os.open("/tmp",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        self.assert_spent(profile,claim_sha)
        return path

    def close(self):
        if not self._closed and os.getpid()==self._owner:
            self._closed=True
            self._lock.__exit__(None,None,None)


def consume_fresh_profile_recovery_by_host(*,profile,claim,ledger_root,generation,
                                           recovery_claim,recovery_approval,**parameters):
    """Both modes: exact prior profile/Core proof and durable spend share the lease."""
    lease=None
    try:
        if not _generation_ok(generation) or generation>=_MAX_GENERATION:
            _deny()
        spend=_recovery_raw(profile,claim,recovery_claim,recovery_approval)
        lease=FreshProfileRecoveryLease(profile=profile,claim=claim,ledger_root=ledger_root,
                                        generation=generation,spend=spend)
        _witness(profile=profile,claim=claim,ledger_root=ledger_root,generation=generation,
                 lease=lease,spend=spend,**parameters)
        lease._admitted=True
        lease.assert_spent(profile,_sha(_canonical(claim)))
        return lease
    except BaseException:
        if lease is not None:
            lease.close()
        _deny()
