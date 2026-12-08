#!/usr/bin/env python3
"""Independent externally SHA-pinned publisher-root and package audit floor.

Owner-initiated offline host-only development utility. The original Core and
all SQLite writers MUST be stopped before export. Neither this module nor
--stopped-confirmed can stop/lock another process; an actual host operator
must freeze the original Core/Runner/witness writers.

An independently retained SHA-256 pin over a one-time external 0600 file
protects the original public publisher trust+revocation and signed package
audit prefixes from *complete older valid database rollback*. A SHA computed
by an attacker from their own substitute witness is NOT such a pin. No
network, private signing keys, plugin imports, SMTP or guest execution.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from urllib.parse import quote

_DOMAIN=b"postmaster-v10-oss-publisher-external-head-v1\x00"
_SEMANTICS="original-core-publisher-and-signed-package-event-prefix-v1"
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_MAX_EVENTS=65536
_MAX_DOC=4096
_MAX_ROW=16384


class OriginalPublisherHeadDenied(PermissionError):
    """External owner-retained rollback floor is missing or inconsistent."""


def _canonical(obj:object)->bytes:
    try:
        return json.dumps(
            obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError,ValueError,RecursionError) as exc:
        raise OriginalPublisherHeadDenied("invalid canonical publisher head") from exc


def _unique_pairs(pairs:list[tuple[str,object]])->dict:
    result={}
    for key,value in pairs:
        if key in result:
            raise OriginalPublisherHeadDenied("duplicate external witness key")
        result[key]=value
    return result


def _private_core(root:Path)->None:
    if not isinstance(root,Path) or not root.is_absolute():
        raise OriginalPublisherHeadDenied("absolute original Core private root required")
    if os.name!="posix" or os.geteuid()==0:
        raise OriginalPublisherHeadDenied("original nonroot owner required")
    if root.is_symlink() or not root.is_dir():
        raise OriginalPublisherHeadDenied("original Core root missing or symlinked")
    st=root.lstat()
    if (
        not stat.S_ISDIR(st.st_mode)
        or st.st_uid!=os.geteuid()
        or stat.S_IMODE(st.st_mode)!=0o700
    ):
        raise OriginalPublisherHeadDenied("original Core must be owner-private 0700")
    for filename in ("authority.sqlite","publisher-trust.sqlite"):
        file=root/filename
        if file.is_symlink() or not file.is_file():
            raise OriginalPublisherHeadDenied("original private Core publisher source missing")
        node=file.lstat()
        if (
            not stat.S_ISREG(node.st_mode)
            or node.st_uid!=os.geteuid() or node.st_nlink!=1
            or stat.S_IMODE(node.st_mode)&0o077
        ):
            raise OriginalPublisherHeadDenied(
                "original private Core publisher source permissions unsafe"
            )


def _external_location(root:Path, file:Path, *,forbid:tuple[Path,...]=())->None:
    _private_core(root)
    if not isinstance(file,Path) or not file.is_absolute():
        raise OriginalPublisherHeadDenied("absolute independent witness file required")
    for node in (file,*file.parents):
        if node.is_symlink():
            raise OriginalPublisherHeadDenied("independent witness path contains symlink")
    resolved=file.resolve()
    for protected in (root,*forbid):
        if (
            not isinstance(protected,Path) or not protected.is_absolute()
            or resolved==protected.resolve()
            or resolved.is_relative_to(protected.resolve())
        ):
            raise OriginalPublisherHeadDenied(
                "independent witness cannot reside inside Core or backup tree"
            )
    directory=file.parent.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid!=os.geteuid()
        or stat.S_IMODE(directory.st_mode)!=0o700
    ):
        raise OriginalPublisherHeadDenied(
            "witness requires independent owner-private 0700 directory"
        )


def _readonly_database(file:Path)->sqlite3.Connection:
    uri="file:"+quote(str(file),safe="/")+"?mode=ro"
    try:
        db=sqlite3.connect(uri,uri=True,timeout=5)
        db.execute("PRAGMA query_only=ON")
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
            raise OriginalPublisherHeadDenied(
                "original publisher/head SQLite integrity failed"
            )
        return db
    except Exception:
        if "db" in locals():
            db.close()
        raise


def _digest_table(
    db:sqlite3.Connection,*,sql:str,bound:int|None,domain:str,
)->dict[str,int|str]:
    """Domain separated SHA256 of exact ordered original audit prefix.

    The original witness captures max id N. Future append-only audit
    records with id>N are permissible; rewriting/deleting ANY earlier
    event or original historical public key changes the witnessed digest.
    """
    digest=hashlib.sha256(_DOMAIN+domain.encode("ascii")+b"\x00")
    count=0
    last_id=0
    try:
        cursor=db.execute(sql,() if bound is None else (bound,))
        for row in cursor:
            if len(row)<2 or type(row[0]) is not int or row[0]<=last_id:
                raise OriginalPublisherHeadDenied("original trust audit out of order")
            canonical=[]
            for field in row:
                if type(field) in (str,int):
                    canonical.append(field)
                elif type(field) is bytes:
                    canonical.append({"hex":field.hex()})
                else:
                    raise OriginalPublisherHeadDenied(
                        "original publisher witness unsupported SQL evidence"
                    )
            wire=_canonical(canonical)
            if len(wire)>_MAX_ROW:
                raise OriginalPublisherHeadDenied("unbounded original public root event")
            digest.update(len(wire).to_bytes(4,"big"))
            digest.update(wire)
            count+=1
            last_id=row[0]
            if count>_MAX_EVENTS:
                raise OriginalPublisherHeadDenied(
                    "unbounded original publisher evidence timeline"
                )
    except sqlite3.Error as exc:
        raise OriginalPublisherHeadDenied(
            "original publisher audit source unreadable"
        ) from exc
    return {"count":count,"last_id":last_id,"sha256":digest.hexdigest()}


_TRUST_AUDIT=(
    "SELECT id,publisher_id,key_id,event,actor,allowed_plugins,created_at "
    "FROM v10_publisher_trust_audit ORDER BY id"
)
_PACKAGE_AUDIT=(
    "SELECT id,tenant_id,installation_id,plugin_id,artifact_sha256,"
    "package_sha256,generation,event,actor,at "
    "FROM v10_signed_package_audit ORDER BY id"
)
_HISTORICAL=(
    "SELECT revision,publisher_id,key_id,public_key,allowed_plugins "
    "FROM v10_publisher_historical_keys ORDER BY revision,publisher_id,key_id"
)
_QUERIES={"trust_audit":_TRUST_AUDIT,"package_audit":_PACKAGE_AUDIT,"historical_public":_HISTORICAL}


def _current_root_consistency(db:sqlite3.Connection)->None:
    tables={row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    required={"v10_publisher_trust","v10_publisher_trust_audit",
              "v10_publisher_historical_keys"}
    if not required.issubset(tables):
        raise OriginalPublisherHeadDenied(
            "original public publisher archive not yet provisioned"
        )
    pairs={}
    for row in db.execute(
        "SELECT id,publisher_id,key_id,event,allowed_plugins "
        "FROM v10_publisher_trust_audit ORDER BY id"
    ):
        if row[3] not in ("trust","revoke"):
            raise OriginalPublisherHeadDenied("unknown original publisher event")
        pairs[(row[1],row[2])]=row
    for publisher,key_id in pairs:
        entry=pairs[(publisher,key_id)]
        active=db.execute(
            "SELECT revision,public_key,allowed_plugins "
            "FROM v10_publisher_trust WHERE publisher_id=? AND key_id=?",
            (publisher,key_id),
        ).fetchone()
        if entry[3]=="revoke":
            if active is not None:
                raise OriginalPublisherHeadDenied(
                    "original revoked public root silently reauthorized"
                )
        elif (
            active is None or active[0]!=entry[0]
            or active[2]!=entry[4]
            or type(active[1]) is not bytes
            or hashlib.sha256(active[1]).hexdigest()!=key_id
        ):
            raise OriginalPublisherHeadDenied(
                "current publisher trust not original approved revision"
            )
    for publisher,key_id in db.execute(
        "SELECT publisher_id,key_id FROM v10_publisher_trust"
    ):
        if (publisher,key_id) not in pairs:
            raise OriginalPublisherHeadDenied(
                "publisher currently trusted without original approval"
            )
    seen=set()
    for revision,publisher,key_id,public_key,allowed in db.execute(
        "SELECT revision,publisher_id,key_id,public_key,allowed_plugins "
        "FROM v10_publisher_historical_keys"
    ):
        original=db.execute(
            "SELECT publisher_id,key_id,event,allowed_plugins "
            "FROM v10_publisher_trust_audit WHERE id=?",(revision,),
        ).fetchone()
        if (
            type(public_key) is not bytes
            or len(public_key)!=32
            or hashlib.sha256(public_key).hexdigest()!=key_id
            or original!=(publisher,key_id,"trust",allowed)
            or (publisher,key_id,revision) in seen
        ):
            raise OriginalPublisherHeadDenied(
                "historical publisher approval/revision corrupted"
            )
        seen.add((publisher,key_id,revision))
    # A formerly approved public key remains essential provenance even
    # after revocation removed it from the live authorization table.
    # Do NOT accept a "complete" external witness that simply omits the
    # historical public bytes of an original trust event.
    for event_id,publisher,key_id in db.execute(
        "SELECT id,publisher_id,key_id FROM v10_publisher_trust_audit "
        "WHERE event='trust'"
    ):
        if (publisher,key_id,event_id) not in seen:
            raise OriginalPublisherHeadDenied(
                "original historical public signing key disappeared"
            )
    for row in db.execute(
        "SELECT publisher_id,key_id,revision FROM v10_publisher_trust"
    ):
        if tuple(row) not in seen:
            raise OriginalPublisherHeadDenied(
                "active signer missing archived original public approval"
            )


def _prefix_sql(query:str, anchor:int)->str:
    if anchor<0:
        raise OriginalPublisherHeadDenied("negative original witness event anchor")
    prefix,sep,order=query.partition(" ORDER BY ")
    if not sep or " WHERE " in prefix:
        raise OriginalPublisherHeadDenied("unrecognized original audit query")
    key="revision" if query==_HISTORICAL else "id"
    return prefix+" WHERE "+key+"<=? ORDER BY "+order


def _attest(root:Path, witness:dict|None=None)->dict:
    _private_core(root)
    data={}
    with closing(_readonly_database(root/"publisher-trust.sqlite")) as db:
        _current_root_consistency(db)
        for key in ("trust_audit","historical_public"):
            if witness is None:
                data[key]=_digest_table(db,sql=_QUERIES[key],bound=None,domain=key)
            else:
                anchor=witness[key]["last_id"]
                data[key]=_digest_table(
                    db,sql=_prefix_sql(_QUERIES[key],anchor),bound=anchor,
                    domain=key,
                )
    with closing(_readonly_database(root/"authority.sqlite")) as db:
        tables={x[0] for x in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        if "v10_signed_package_audit" not in tables:
            raise OriginalPublisherHeadDenied("original Core signed package audit missing")
        key="package_audit"
        data[key]=_digest_table(
            db,sql=(_QUERIES[key] if witness is None
                   else _prefix_sql(_QUERIES[key],witness[key]["last_id"])),
            bound=None if witness is None else witness[key]["last_id"],
            domain=key,
        )
    return data


def _validate_doc(doc:object)->dict:
    if (
        type(doc) is not dict
        or set(doc)!={"format","semantics","trusted_source_kind","heads"}
        or type(doc["format"]) is not int or doc["format"]!=1
        or doc["semantics"]!=_SEMANTICS
        or doc["trusted_source_kind"]!="original-native-core-private-public-trust"
        or type(doc["heads"]) is not dict
        or set(doc["heads"])!=set(_QUERIES)
    ):
        raise OriginalPublisherHeadDenied("invalid externally pinned Core trust witness")
    for item in doc["heads"].values():
        if (
            type(item) is not dict
            or set(item)!={"count","last_id","sha256"}
            or type(item["count"]) is not int
            or not 0<=item["count"]<=_MAX_EVENTS
            or type(item["last_id"]) is not int
            or not 0<=item["last_id"]<=9223372036854775807
            or not (item["count"]==0)==(item["last_id"]==0)
            or type(item["sha256"]) is not str
            or not _SHA.fullmatch(item["sha256"])
        ):
            raise OriginalPublisherHeadDenied("unbounded external original trust head")
    return doc


def _read_pinned(root:Path, file:Path, sha256:str, *,
                 forbid:tuple[Path,...]=())->dict:
    _external_location(root,file,forbid=forbid)
    if type(sha256) is not str or not _SHA.fullmatch(sha256):
        raise OriginalPublisherHeadDenied(
            "independently operator-retained exact SHA256 head required"
        )
    try:
        fd=os.open(str(file),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
        try:
            before=os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid!=os.geteuid()
                or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)!=0o600
                or not 2<=before.st_size<=_MAX_DOC
            ):
                raise OriginalPublisherHeadDenied("private external original head unsafe")
            raw=os.read(fd,before.st_size+1)
            after=os.fstat(fd)
            if (
                len(raw)!=before.st_size
                or tuple((before.st_dev,before.st_ino,before.st_size,
                          before.st_mtime_ns,before.st_ctime_ns))!=
                   tuple((after.st_dev,after.st_ino,after.st_size,
                          after.st_mtime_ns,after.st_ctime_ns))
            ):
                raise OriginalPublisherHeadDenied("external witness changed during read")
        finally:
            os.close(fd)
    except OSError as exc:
        raise OriginalPublisherHeadDenied(
            "external publisher rollback witness inaccessible"
        ) from exc
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),sha256):
        raise OriginalPublisherHeadDenied(
            "independent publisher witness SHA pin mismatch"
        )
    try:
        doc=_validate_doc(json.loads(
            raw.decode("utf-8"),object_pairs_hook=_unique_pairs,
        ))
    except (UnicodeDecodeError,ValueError,TypeError) as exc:
        raise OriginalPublisherHeadDenied(
            "invalid original publisher witness JSON"
        ) from exc
    if raw!=_canonical(doc)+b"\n":
        raise OriginalPublisherHeadDenied("noncanonical independent witness bytes")
    return doc


def verify_publisher_head(
    *,source_core:Path,head_file:Path,pinned_sha256:str,
    forbidden_roots:tuple[Path,...]=(),
)->dict:
    doc=_read_pinned(source_core,head_file,pinned_sha256,
                     forbid=forbidden_roots)
    original=_attest(source_core,witness=doc["heads"])
    for key in _QUERIES:
        if original[key]!=doc["heads"][key]:
            raise OriginalPublisherHeadDenied(
                "original publisher trust or signed package archive rolled behind external pin"
            )
    current=_attest(source_core)
    return {
        "ok":True,"external_sha_pin_verified":True,
        "original_trust_and_package_history_preserved":True,
        "checkpoint_equals_current_head":current==doc["heads"],
        "trust_audit_pinned_events":doc["heads"]["trust_audit"]["count"],
        "package_audit_pinned_events":doc["heads"]["package_audit"]["count"],
        "historical_public_keys_pinned":doc["heads"]["historical_public"]["count"],
        "signed_plugin_execution_admitted":False,
        "smtp_send_possible":False,"live_cutover_authorized":False,
    }


def export_publisher_head(
    *,source_core:Path,destination:Path,stopped_confirmed:bool,
    authorized_operator:str,operator_confirmed:bool,
)->dict:
    """One-time explicit nonroot host export; preserve pin OUTSIDE source."""
    if (
        stopped_confirmed is not True
        or operator_confirmed is not True
        or type(authorized_operator) is not str
        or not 1<=len(authorized_operator)<=128
        or authorized_operator.startswith("plugin:")
    ):
        raise OriginalPublisherHeadDenied(
            "trusted stopped original Core and explicit owner approval required"
        )
    _external_location(source_core,destination)
    # Verify original entire private source, including ZIP Ed25519,
    # before witnessing the publisher trust timeline.
    from v10_native_core_private_recovery import (
        _complete_native_state,_exact_fingerprint,
    )
    _complete_native_state(source_core)
    initial=_exact_fingerprint(source_core)
    doc={
        "format":1,"semantics":_SEMANTICS,
        "trusted_source_kind":"original-native-core-private-public-trust",
        "heads":_attest(source_core),
    }
    _validate_doc(doc)
    raw=_canonical(doc)+b"\n"
    if len(raw)>_MAX_DOC:
        raise OriginalPublisherHeadDenied("original publisher witness too large")
    if _exact_fingerprint(source_core)!=initial:
        raise OriginalPublisherHeadDenied(
            "original private Core changed during witness collection"
        )
    try:
        fd=os.open(str(destination),
            os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),
            0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        raise OriginalPublisherHeadDenied(
            "new original publisher witness must be one-time exclusive file"
        ) from exc
    sha=hashlib.sha256(raw).hexdigest()
    verify_publisher_head(
        source_core=source_core,head_file=destination,pinned_sha256=sha,
    )
    return {
        "ok":True,
        "external_head_sha256":sha,
        "sha_must_be_retained_separately_from_witness_and_core":True,
        "original_trust_events_pinned":doc["heads"]["trust_audit"]["count"],
        "signed_package_events_pinned":doc["heads"]["package_audit"]["count"],
        "historic_pubkey_rows_pinned":doc["heads"]["historical_public"]["count"],
        "signed_plugin_execution_admitted":False,
        "smtp_send_possible":False,"live_cutover_authorized":False,
    }


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--export-head",action="store_true")
    mode.add_argument("--verify-head",action="store_true")
    parser.add_argument("--source-core",type=Path,required=True)
    parser.add_argument("--head-file",type=Path,required=True)
    parser.add_argument("--pinned-head-sha256")
    parser.add_argument("--stopped-confirmed",action="store_true")
    parser.add_argument("--authorized-operator")
    parser.add_argument("--operator-confirmed",action="store_true")
    args=parser.parse_args(argv)
    try:
        if args.export_head:
            result=export_publisher_head(
                source_core=args.source_core,destination=args.head_file,
                stopped_confirmed=args.stopped_confirmed,
                authorized_operator=args.authorized_operator,
                operator_confirmed=args.operator_confirmed,
            )
        else:
            result=verify_publisher_head(
                source_core=args.source_core,head_file=args.head_file,
                pinned_sha256=args.pinned_head_sha256,
            )
        print(json.dumps(result,sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "detail":"original independent publisher rollback witness not verified",
            "signed_plugin_execution_admitted":False,
            "smtp_send_possible":False,"live_cutover_authorized":False,
        },sort_keys=True))
        return 2


if __name__=="__main__":
    raise SystemExit(main())


__all__=[
    "OriginalPublisherHeadDenied","export_publisher_head",
    "verify_publisher_head",
]
