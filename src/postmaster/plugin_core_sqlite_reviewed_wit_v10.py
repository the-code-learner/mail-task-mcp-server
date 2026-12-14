"""Opt-in host-key authenticated SQLite WIT review store across Core workers.

This is NOT a durable permission-grant store: it retains *reviewed publisher
contracts* only. A second Core process / restart MUST explicitly adopt the
record with its own authenticated administrator action and its own verified
publisher + trusted service implementations. Nothing is auto-restored.

Owner-only 0700 parent and 0600 non-symlink SQLite file, BEGIN IMMEDIATE
cross-process CAS, keyed review-row MAC, keyed audit hash chain and signed
head guard. Never exposes a DB handle, host key or root object to WASM/MCP.

The external 32-byte host key is a *separate* trusted deployment secret.
Full database rollback cannot be detected without an independent monotonic
witness; do NOT treat this experimental store as production-ready KMS.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import stat
import threading
import time

from .plugin_core_reviewed_wit_policy_v10 import (
    CoreReviewedSignedWitPolicy, ReviewedSignedWitContract,
)
from .plugin_core_wit_import_catalog_v10 import CoreWitImportCatalog
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier, VerifiedSignedWasm,
)
from .plugin_tool_catalog_v10 import TENANT_RE, TrustedCaller

_DOMAIN=b"postmaster.v10.reviewed-wit-sqlite-policy.v1\0"
_ZERO="0"*64
_MAX_AUDIT=8192
_COLUMNS=(
    "tenant_id","plugin_id","publisher_id","publisher_key_id",
    "manifest_sha256","review_id","reviewer_id","builds_json",
    "active","revision","created_ns","modified_ns",
)


class DurableWitReviewDenied(SurfaceDenied):
    """Refused a stale, tampered, unverified or unsafe signed Core review."""


def _wire(obj:object)->bytes:
    return json.dumps(
        obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


class CoreSqliteReviewedWitPolicy(CoreReviewedSignedWitPolicy):
    """Cross-process reviewed WIT policy ledger with fail-closed re-attest.

    `service_build_fingerprints` are explicitly trusted host release review
    metadata: exact 64-char SHA256 digest for every approved implementation.
    They are NOT supplied by the signed plugin or an MCP request. Object
    identity is additionally checked within each Core process, using the
    inherited in-memory base policy.
    """

    def __init__(
        self,*,db_path:Path,host_key:bytes,
        service_build_fingerprints:dict[tuple[str,str],str],
        verifier:CoreSignedWasmPackageVerifier,
        catalog:CoreWitImportCatalog,
        explicit_extensions_disabled:bool=False,
    )->None:
        super().__init__(verifier=verifier,catalog=catalog)
        if (
            os.name!="posix" or not hasattr(os,"geteuid")
            or os.geteuid()==0
            or type(host_key) is not bytes or len(host_key)!=32
            or type(service_build_fingerprints) is not dict
            or type(explicit_extensions_disabled) is not bool
            or (not service_build_fingerprints and not explicit_extensions_disabled)
            or (explicit_extensions_disabled and (
                service_build_fingerprints or catalog._services.definitions_by_host()
            ))
        ):
            raise DurableWitReviewDenied(
                "nonroot Core, external 32-byte policy key and host code inventory required"
            )
        import re
        for key,digest in service_build_fingerprints.items():
            if (
                type(key) is not tuple or len(key)!=2
                or any(type(x) is not str or not re.fullmatch(
                    r"[a-z][a-z0-9_]{0,47}",x,
                ) for x in key)
                or type(digest) is not str
                or not re.fullmatch(r"[a-f0-9]{64}",digest)
            ):
                raise DurableWitReviewDenied("invalid trusted Core service build SHA")
        self._extensions_disabled=explicit_extensions_disabled
        self._build_fingerprints=dict(service_build_fingerprints)
        self._key_bytes=host_key
        path=Path(db_path)
        if not path.is_absolute() or path.name in ("",".",".."):
            raise DurableWitReviewDenied("absolute private reviewed WIT SQLite path required")
        parent=path.parent
        try:
            meta=os.lstat(parent)
            if (
                not stat.S_ISDIR(meta.st_mode)
                or meta.st_uid!=os.geteuid()
                or stat.S_IMODE(meta.st_mode)!=0o700
                or parent.resolve(strict=True)!=parent
            ):
                raise DurableWitReviewDenied(
                    "owner-only nonsymlink 0700 reviewed WIT directory required"
                )
            flags=os.O_RDWR|os.O_NOFOLLOW|getattr(os,"O_CLOEXEC",0)
            try:
                fd=os.open(str(path),flags|os.O_CREAT|os.O_EXCL,0o600)
            except FileExistsError:
                fd=os.open(str(path),flags)
            try:
                filemeta=os.fstat(fd)
                if (
                    not stat.S_ISREG(filemeta.st_mode)
                    or filemeta.st_uid!=os.geteuid()
                    or stat.S_IMODE(filemeta.st_mode)!=0o600
                    or filemeta.st_nlink!=1
                ):
                    raise DurableWitReviewDenied("unsafe WIT SQLite file mode, owner or link")
                self._file_identity=(filemeta.st_dev,filemeta.st_ino)
            finally:
                os.close(fd)
        except (OSError,ValueError) as exc:
            raise DurableWitReviewDenied("unsafe Core WIT review filesystem") from exc
        self._path=path
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_wit_policy_guard (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    seq INTEGER NOT NULL,
                    head TEXT NOT NULL,
                    mac TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS v10_wit_policy_review (
                    tenant_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    publisher_id TEXT NOT NULL,
                    publisher_key_id TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    review_id TEXT NOT NULL,
                    reviewer_id TEXT NOT NULL,
                    builds_json TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0,1)),
                    revision INTEGER NOT NULL CHECK(revision>=1),
                    created_ns INTEGER NOT NULL,
                    modified_ns INTEGER NOT NULL,
                    mac TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id,plugin_id,publisher_id,
                        publisher_key_id,manifest_sha256
                    )
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_v10_wit_policy_review_id
                ON v10_wit_policy_review(review_id);
                CREATE TABLE IF NOT EXISTS v10_wit_policy_audit (
                    seq INTEGER PRIMARY KEY,
                    action TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    review_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_ns INTEGER NOT NULL,
                    prev_mac TEXT NOT NULL,
                    mac TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS v10_wit_publisher_tombstone (
                    tenant_id TEXT NOT NULL,
                    publisher_id TEXT NOT NULL,
                    publisher_key_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    created_ns INTEGER NOT NULL,
                    mac TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,publisher_id,publisher_key_id)
                );
            """)
            db.execute("BEGIN IMMEDIATE")
            guard=db.execute(
                "SELECT seq,head,mac FROM v10_wit_policy_guard WHERE id=1"
            ).fetchone()
            if guard is None:
                rows=db.execute(
                    "SELECT COUNT(*) FROM v10_wit_policy_review"
                ).fetchone()[0]
                audit=db.execute(
                    "SELECT COUNT(*) FROM v10_wit_policy_audit"
                ).fetchone()[0]
                fences=db.execute(
                    "SELECT COUNT(*) FROM v10_wit_publisher_tombstone"
                ).fetchone()[0]
                if rows or audit or fences:
                    raise DurableWitReviewDenied(
                        "missing sealed Core WIT key guard for nonempty database"
                    )
                db.execute(
                    "INSERT INTO v10_wit_policy_guard(id,seq,head,mac) "
                    "VALUES(1,0,?,?)",
                    (_ZERO,self._head_mac(0,_ZERO)),
                )
            self._verify_database(db)
            if self._extensions_disabled and db.execute(
                "SELECT seq FROM v10_wit_policy_guard WHERE id=1"
            ).fetchone()[0]!=0:
                raise DurableWitReviewDenied("first-party-only Core requires empty WIT history")
            db.commit()

    def _mac(self,label:bytes,doc:object)->str:
        return hmac.new(
            self._key_bytes,_DOMAIN+label+b"\0"+_wire(doc),hashlib.sha256,
        ).hexdigest()

    def _head_mac(self,seq:int,head:str)->str:
        return self._mac(b"head",{"seq":seq,"head":head})

    def _row_mac(self,row:tuple)->str:
        return self._mac(b"review",dict(zip(_COLUMNS,row)))

    def _publisher_mac(
        self,tenant_id:str,publisher_id:str,publisher_key_id:str,
        actor:str,created_ns:int,
    )->str:
        return self._mac(b"publisher-tombstone",{
            "tenant":tenant_id,"publisher":publisher_id,
            "key":publisher_key_id,"actor":actor,"created_ns":created_ns,
        })

    def _publisher_fenced(
        self,db:sqlite3.Connection,tenant_id:str,
        publisher_id:str,publisher_key_id:str,
    )->bool:
        return db.execute(
            "SELECT 1 FROM v10_wit_publisher_tombstone "
            "WHERE tenant_id=? AND publisher_id=? AND publisher_key_id=?",
            (tenant_id,publisher_id,publisher_key_id),
        ).fetchone() is not None

    def _audit_mac(self,seq:int,action:str,scope:str,review_id:str,
                   actor:str,event_ns:int,prev:str)->str:
        return self._mac(b"audit",{
            "seq":seq,"action":action,"scope":scope,
            "review_id":review_id,"actor":actor,"event_ns":event_ns,
            "previous":prev,
        })

    def _assert_path(self)->None:
        try:
            meta=os.lstat(self._path)
            parent=os.lstat(self._path.parent)
            if (
                not stat.S_ISREG(meta.st_mode)
                or (meta.st_dev,meta.st_ino)!=self._file_identity
                or meta.st_uid!=os.geteuid()
                or stat.S_IMODE(meta.st_mode)!=0o600
                or meta.st_nlink!=1
                or not stat.S_ISDIR(parent.st_mode)
                or parent.st_uid!=os.geteuid()
                or stat.S_IMODE(parent.st_mode)!=0o700
            ):
                raise DurableWitReviewDenied("Core WIT SQLite path changed or became unsafe")
        except OSError as exc:
            raise DurableWitReviewDenied("private WIT SQLite path unavailable") from exc

    @contextmanager
    def _connect(self):
        self._assert_path()
        try:
            db=sqlite3.connect(
                str(self._path),timeout=2,isolation_level=None,
                factory=OwnedSQLiteConnection,
            )
        except sqlite3.Error as exc:
            raise DurableWitReviewDenied("private WIT SQLite connection unavailable") from exc
        try:
            db.execute("PRAGMA busy_timeout=2000")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.row_factory=sqlite3.Row
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise
        finally:
            db.close()

    def _verify_database(self,db:sqlite3.Connection)->None:
        guard=db.execute(
            "SELECT seq,head,mac FROM v10_wit_policy_guard WHERE id=1"
        ).fetchone()
        if (
            guard is None or type(guard["seq"]) is not int
            or not 0<=guard["seq"]<=_MAX_AUDIT
            or not hmac.compare_digest(
                guard["mac"],self._head_mac(guard["seq"],guard["head"]),
            )
        ):
            raise DurableWitReviewDenied("WIT policy key mismatch or guard tamper")
        previous=_ZERO
        expected_seq=0
        publisher_audit_keys=set()
        for audit in db.execute(
            "SELECT * FROM v10_wit_policy_audit ORDER BY seq"
        ):
            expected_seq+=1
            if (
                audit["seq"]!=expected_seq
                or audit["prev_mac"]!=previous
                or not hmac.compare_digest(
                    audit["mac"],self._audit_mac(
                        audit["seq"],audit["action"],audit["scope"],
                        audit["review_id"],audit["actor"],
                        audit["event_ns"],audit["prev_mac"],
                    ),
                )
            ):
                raise DurableWitReviewDenied("signed WIT review audit chain tampered")
            if audit["action"]=="retire_publisher_key":
                try:
                    key=tuple(json.loads(audit["scope"]))
                except (ValueError,TypeError) as exc:
                    raise DurableWitReviewDenied(
                        "malformed HMAC publisher retirement audit scope"
                    ) from exc
                if (
                    len(key)!=3
                    or any(type(v) is not str for v in key)
                    or key in publisher_audit_keys
                ):
                    raise DurableWitReviewDenied(
                        "duplicated or malformed signed publisher revocation"
                    )
                publisher_audit_keys.add(key)
            previous=audit["mac"]
        if guard["seq"]!=expected_seq or guard["head"]!=previous:
            raise DurableWitReviewDenied("signed WIT review audit head mismatch")
        if db.execute(
            "SELECT COUNT(*) FROM v10_wit_policy_review"
        ).fetchone()[0]>self._MAX_SCOPES:
            raise DurableWitReviewDenied("signed WIT review capacity exceeded")
        for row in db.execute(
            "SELECT * FROM v10_wit_policy_review"
        ):
            self._checked_review_row(row)
        publisher_rows=db.execute(
            "SELECT * FROM v10_wit_publisher_tombstone"
        ).fetchall()
        if len(publisher_rows)>self._MAX_SCOPES:
            raise DurableWitReviewDenied(
                "Core publisher tombstone capacity exceeded"
            )
        publisher_row_keys=set()
        for row in publisher_rows:
            key=(row["tenant_id"],row["publisher_id"],row["publisher_key_id"])
            publisher_row_keys.add(key)
            if not hmac.compare_digest(
                row["mac"],self._publisher_mac(
                    *key,row["actor"],row["created_ns"],
                ),
            ):
                raise DurableWitReviewDenied(
                    "signed publisher tombstone authentication failed"
                )
        if publisher_row_keys!=publisher_audit_keys:
            raise DurableWitReviewDenied(
                "Core publisher tombstone/audit history mismatch"
            )

    def _checked_review_row(self,row:sqlite3.Row)->None:
        if (
            row["active"] not in (0,1)
            or row["revision"]<1
            or not hmac.compare_digest(
                row["mac"],
                self._row_mac(tuple(row[column] for column in _COLUMNS)),
            )
        ):
            raise DurableWitReviewDenied("Core WIT review row authentication failed")

    def _witness_prepare_by_host(
        self,db:sqlite3.Connection,*,
        previous_seq:int,previous_head:str,
        next_seq:int,next_head:str,
    )->None:
        """Base development store has no independent anti-rollback witness.

        The externally witnessed subclass must CAS its independent
        monotonic authority BEFORE SQLite COMMIT while BEGIN IMMEDIATE
        still serializes other Core workers. A crash in between fails
        CLOSED: witness ahead of DB, never silently reusing stale grants.
        """

    def _audit_append(
        self,db:sqlite3.Connection,*,action:str,
        scope:tuple[str,...],review_id:str,actor:str,
    )->None:
        guard=db.execute(
            "SELECT seq,head FROM v10_wit_policy_guard WHERE id=1"
        ).fetchone()
        seq=guard["seq"]+1
        if seq>_MAX_AUDIT:
            raise DurableWitReviewDenied(
                "Core WIT audit capacity reached; maintenance requires offline review"
            )
        timestamp=time.time_ns()
        scope_json=_wire(list(scope)).decode("ascii")
        mac=self._audit_mac(
            seq,action,scope_json,review_id,actor,timestamp,guard["head"],
        )
        db.execute(
            "INSERT INTO v10_wit_policy_audit "
            "(seq,action,scope,review_id,actor,event_ns,prev_mac,mac) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (seq,action,scope_json,review_id,actor,timestamp,guard["head"],mac),
        )
        db.execute(
            "UPDATE v10_wit_policy_guard SET seq=?,head=?,mac=? WHERE id=1",
            (seq,mac,self._head_mac(seq,mac)),
        )
        # The external witness advances under this live SQLite write lock
        # and ahead of COMMIT; a crash before COMMIT deliberately requires
        # manual recovery, not implicit rollback of publisher revocation.
        self._witness_prepare_by_host(
            db,previous_seq=seq-1,previous_head=guard["head"],
            next_seq=seq,next_head=mac,
        )

    def _builds(self,verified:VerifiedSignedWasm)->str:
        if self._extensions_disabled:
            raise DurableWitReviewDenied("first-party-only Core denies WIT imports")
        inventory=[]
        services=self._catalog._services
        with services._lock:
            for entry in verified.wit_contract.imports:
                service=(entry.service,entry.operation)
                if (
                    service not in self._build_fingerprints
                    or service not in services._services
                ):
                    raise DurableWitReviewDenied(
                        "reviewed Core service build inventory incomplete"
                    )
                inventory.append([
                    service[0],service[1],self._build_fingerprints[service],
                ])
        return _wire(inventory).decode("ascii")

    def _scope(self,review:ReviewedSignedWitContract)->tuple[str,...]:
        return (
            review.tenant_id,review.plugin_id,review.publisher_id,
            review.publisher_key_id,review.manifest_sha256,
        )

    def _stored_row(self,db,scope:tuple[str,...])->sqlite3.Row|None:
        row=db.execute(
            "SELECT * FROM v10_wit_policy_review "
            "WHERE tenant_id=? AND plugin_id=? AND publisher_id=? "
            "AND publisher_key_id=? AND manifest_sha256=?",
            scope,
        ).fetchone()
        if row is not None:
            self._checked_review_row(row)
        return row

    def review_by_host(
        self,*,caller:TrustedCaller,tenant_id:str,
        verified:VerifiedSignedWasm,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->ReviewedSignedWitContract:
        if self._extensions_disabled:
            raise DurableWitReviewDenied("first-party-only Core denies WIT review")
        # Base validates signature, actor, exact 3..8 scalar service schemas,
        # and captures process-local Core service implementation object IDs.
        with self._lock:
            review=super().review_by_host(
                caller=caller,tenant_id=tenant_id,verified=verified,
                host_authenticated=host_authenticated,
                host_is_administrator=host_is_administrator,
                user_confirmed=user_confirmed,
            )
            scope=self._scope(review)
            try:
                builds=self._builds(verified)
                with self._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    self._verify_database(db)
                    if self._publisher_fenced(
                        db,tenant_id,verified.manifest.publisher_id,
                        verified.manifest.publisher_key_id,
                    ):
                        raise DurableWitReviewDenied(
                            "publisher signing key permanently blocked for this tenant"
                        )
                    existing=self._stored_row(db,scope)
                    if existing is not None and existing["active"]==1:
                        raise DurableWitReviewDenied(
                            "original signed WIT contract approved in another Core process"
                        )
                    if existing is None:
                        if db.execute(
                            "SELECT COUNT(*) FROM v10_wit_policy_review"
                        ).fetchone()[0]>=self._MAX_SCOPES:
                            raise DurableWitReviewDenied("shared Core WIT review scope limit")
                        revision=1
                        created=time.time_ns()
                    else:
                        revision=existing["revision"]+1
                        created=existing["created_ns"]
                    changed=time.time_ns()
                    values=(
                        *scope,review.review_id,review.reviewer_id,
                        builds,1,revision,created,changed,
                    )
                    mac=self._row_mac(values)
                    db.execute(
                        "INSERT INTO v10_wit_policy_review "
                        "("+",".join(_COLUMNS)+",mac) VALUES("+",".join(
                            ["?"]*13
                        )+") ON CONFLICT(tenant_id,plugin_id,publisher_id,"
                        "publisher_key_id,manifest_sha256) DO UPDATE SET "
                        "review_id=excluded.review_id,"
                        "reviewer_id=excluded.reviewer_id,"
                        "builds_json=excluded.builds_json,"
                        "active=1,revision=excluded.revision,"
                        "created_ns=excluded.created_ns,"
                        "modified_ns=excluded.modified_ns,mac=excluded.mac",
                        (*values,mac),
                    )
                    self._audit_append(
                        db,action="approve" if existing is None else "reapprove",
                        scope=scope,review_id=review.review_id,
                        actor=caller.principal_id,
                    )
                    db.commit()
            except Exception:
                self._approved.pop(self._key(tenant_id,verified),None)
                raise
            return review

    def resume_by_host(
        self,*,caller:TrustedCaller,tenant_id:str,
        verified:VerifiedSignedWasm,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->ReviewedSignedWitContract:
        """Explicit re-attestation; never restore a stopped Core automatically.

        The restarted Core must trust the original signing key and locally
        register identical reviewed service *build fingerprints* and types.
        No user grants, actor ACLs, installation activation or WIT leases are
        constructed here.
        """
        if (
            not isinstance(caller,TrustedCaller)
            or type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
            or caller.tenant_id!=tenant_id
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
            or host_authenticated is not True
            or host_is_administrator is not True
            or user_confirmed is not True
            or not isinstance(verified,VerifiedSignedWasm)
        ):
            raise DurableWitReviewDenied(
                "explicit authenticated host re-attestation required after restart"
            )
        self._verifier.assert_verified_current(verified)
        self._catalog._check_services(verified.wit_contract)
        if (
            verified.artifact.plugin_id!="com.postmaster.multi-service"
            or verified.wit_contract.contract_version!=2
            or not 3<=len(verified.wit_contract.imports)<=8
        ):
            raise DurableWitReviewDenied("only previously reviewed bounded WIT v2")
        scope=self._key(tenant_id,verified)
        builds=self._builds(verified)
        services=self._catalog._services
        with services._lock:
            bindings=tuple((
                item.service,item.operation,
                services._services.get((item.service,item.operation)),
            ) for item in verified.wit_contract.imports)
        with self._lock:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                self._verify_database(db)
                if self._publisher_fenced(
                    db,tenant_id,verified.manifest.publisher_id,
                    verified.manifest.publisher_key_id,
                ):
                    raise DurableWitReviewDenied(
                        "publisher key revoked in shared Core policy"
                    )
                row=self._stored_row(db,scope)
                if (
                    row is None or row["active"]!=1
                    or row["builds_json"]!=builds
                ):
                    raise DurableWitReviewDenied(
                        "signed WIT contract not approved or host service build changed"
                    )
                review=ReviewedSignedWitContract(
                    tenant_id,verified.artifact.plugin_id,
                    verified.manifest.publisher_id,
                    verified.manifest.publisher_key_id,
                    verified.wit_contract.digest,verified.wit_contract.abi,
                    verified.wit_contract.contract_version,
                    tuple(e.max_value for e in verified.wit_contract.imports),
                    review_id=row["review_id"],
                    reviewer_id=row["reviewer_id"],
                    _publisher_root=verified._root,
                    _service_bindings=bindings,
                )
                previous=self._approved.get(scope)
                if previous is not None and previous.review_id!=review.review_id:
                    raise DurableWitReviewDenied(
                        "local Core has stale signed WIT review; retire installation"
                    )
                self._approved[scope]=previous or review
            return self._approved[scope]

    def assert_current_by_host(
        self,review:ReviewedSignedWitContract,*,
        tenant_id:str,verified:VerifiedSignedWasm,
    )->None:
        with self._lock:
            super().assert_current_by_host(
                review,tenant_id=tenant_id,verified=verified,
            )
            self._assert_path()
            with self._connect() as db:
                # Coherent SQLite cross-process snapshot for review + audit;
                # a concurrent retire must serialize before/after this fence.
                db.execute("BEGIN IMMEDIATE")
                self._verify_database(db)
                if self._publisher_fenced(
                    db,tenant_id,verified.manifest.publisher_id,
                    verified.manifest.publisher_key_id,
                ):
                    raise DurableWitReviewDenied(
                        "publisher key revoked by another Core process"
                    )
                row=self._stored_row(db,self._scope(review))
                if (
                    row is None or row["active"]!=1
                    or row["review_id"]!=review.review_id
                    or row["builds_json"]!=self._builds(verified)
                ):
                    raise DurableWitReviewDenied(
                        "original shared Core WIT policy review retired or replaced"
                    )

    def retire_by_host(
        self,review:ReviewedSignedWitContract,*,
        caller:TrustedCaller,host_authenticated:bool,
        host_is_administrator:bool,user_confirmed:bool,
    )->bool:
        if (
            not isinstance(review,ReviewedSignedWitContract)
            or not isinstance(caller,TrustedCaller)
            or caller.tenant_id!=review.tenant_id
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
            or host_authenticated is not True
            or host_is_administrator is not True
            or user_confirmed is not True
        ):
            raise DurableWitReviewDenied(
                "explicit authenticated shared WIT policy revocation required"
            )
        scope=self._scope(review)
        with self._lock:
            if self._approved.get(scope) is not review:
                return False
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                self._verify_database(db)
                row=self._stored_row(db,scope)
                if (
                    row is None or row["active"]!=1
                    or row["review_id"]!=review.review_id
                ):
                    return False
                values=(
                    *scope,row["review_id"],row["reviewer_id"],
                    row["builds_json"],0,row["revision"]+1,
                    row["created_ns"],time.time_ns(),
                )
                db.execute(
                    "UPDATE v10_wit_policy_review SET active=0,revision=?,"
                    "modified_ns=?,mac=? WHERE tenant_id=? AND plugin_id=? "
                    "AND publisher_id=? AND publisher_key_id=? AND manifest_sha256=? "
                    "AND review_id=? AND active=1",
                    (
                        values[9],values[11],self._row_mac(values),
                        *scope,review.review_id,
                    ),
                )
                self._audit_append(
                    db,action="retire",scope=scope,
                    review_id=review.review_id,
                    actor=caller.principal_id,
                )
                db.commit()
            # Persistent revocation FIRST; after a crash every Core instance
            # denies even if this process still holds a local live witness.
            self._approved.pop(scope,None)
        return True

    def assert_publisher_key_available_by_host(
        self,*,tenant_id:str,verified:VerifiedSignedWasm,
    )->None:
        """Trusted preflight before staging/showing a signer for review.

        A signed package may remain in an installed host inventory after
        blocking its publisher key, but must never create a new draft.
        """
        if (
            type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
            or not isinstance(verified,VerifiedSignedWasm)
        ):
            raise DurableWitReviewDenied(
                "trusted reviewed signed publisher context required"
            )
        self._verifier.assert_verified_current(verified)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._verify_database(db)
            if self._publisher_fenced(
                db,tenant_id,verified.manifest.publisher_id,
                verified.manifest.publisher_key_id,
            ):
                raise DurableWitReviewDenied(
                    "tenant publisher signing key permanently blocked"
                )

    def block_publisher_key_for_tenant_by_host(
        self,*,caller:TrustedCaller,verified:VerifiedSignedWasm,
        host_authenticated:bool,host_is_administrator:bool,
        user_confirmed:bool,
    )->bool:
        """Permanently tombstone one signing key for a tenant, cross-Core.

        One irreversible host action fences EVERY installed/reviewed WIT
        contract under that key, including future reapproval after a
        compromised local process re-trusts the same public key. It is
        tenant-scoped: an administrator of one project group cannot
        silently revoke another tenant's signing authority.

        Correct operational order: commit this shared tombstone BEFORE
        revoking the publisher in any local Core in-memory keyring.
        """
        if (
            not isinstance(caller,TrustedCaller)
            or not caller.principal_id
            or caller.principal_id.startswith("plugin:")
            or type(caller.tenant_id) is not str
            or not TENANT_RE.fullmatch(caller.tenant_id)
            or host_authenticated is not True
            or host_is_administrator is not True
            or user_confirmed is not True
            or not isinstance(verified,VerifiedSignedWasm)
        ):
            raise DurableWitReviewDenied(
                "explicit authenticated tenant Core publisher-key block required"
            )
        # Validate original publisher identity before signing-key review
        # storage; raw browser strings or WIT guest data are NEVER accepted.
        self._verifier.assert_verified_current(verified)
        key=(
            caller.tenant_id,verified.manifest.publisher_id,
            verified.manifest.publisher_key_id,
        )
        with self._verifier.trust._lock,self._lock:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                self._verify_database(db)
                if self._publisher_fenced(db,*key):
                    return False
                current=db.execute(
                    "SELECT COUNT(*) FROM v10_wit_publisher_tombstone"
                ).fetchone()[0]
                if current>=self._MAX_SCOPES:
                    raise DurableWitReviewDenied(
                        "trusted Core publisher tombstone capacity exceeded"
                    )
                rows=db.execute(
                    "SELECT * FROM v10_wit_policy_review "
                    "WHERE tenant_id=? AND publisher_id=? "
                    "AND publisher_key_id=? AND active=1",
                    key,
                ).fetchall()
                for row in rows:
                    scope=tuple(row[x] for x in (
                        "tenant_id","plugin_id","publisher_id",
                        "publisher_key_id","manifest_sha256",
                    ))
                    values=(
                        *scope,row["review_id"],row["reviewer_id"],
                        row["builds_json"],0,row["revision"]+1,
                        row["created_ns"],time.time_ns(),
                    )
                    changed=db.execute(
                        "UPDATE v10_wit_policy_review SET active=0,revision=?,"
                        "modified_ns=?,mac=? WHERE "
                        "tenant_id=? AND plugin_id=? AND publisher_id=? "
                        "AND publisher_key_id=? AND manifest_sha256=? "
                        "AND review_id=? AND active=1",
                        (
                            values[9],values[11],self._row_mac(values),
                            *scope,row["review_id"],
                        ),
                    ).rowcount
                    if changed!=1:
                        raise DurableWitReviewDenied(
                            "publisher block original review CAS mismatch"
                        )
                timestamp=time.time_ns()
                db.execute(
                    "INSERT INTO v10_wit_publisher_tombstone"
                    "(tenant_id,publisher_id,publisher_key_id,actor,created_ns,mac)"
                    " VALUES(?,?,?,?,?,?)",
                    (*key,caller.principal_id,timestamp,
                     self._publisher_mac(
                        *key,caller.principal_id,timestamp,
                     )),
                )
                self._audit_append(
                    db,action="retire_publisher_key",scope=key,
                    review_id=verified.manifest.publisher_key_id,
                    actor=caller.principal_id,
                )
                db.commit()
            for review_key in tuple(self._approved):
                if (
                    review_key[0]==key[0]
                    and review_key[2]==key[1]
                    and review_key[3]==key[2]
                ):
                    del self._approved[review_key]
        return True

    def blocked_publisher_keys_for_tenant_by_host(
        self,tenant_id:str,
    )->tuple[dict,...]:
        """Trusted admin-only read; no guest/MCP publishing of policy rows."""
        if type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id):
            raise DurableWitReviewDenied("invalid tenant publisher review")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._verify_database(db)
            rows=db.execute(
                "SELECT publisher_id,publisher_key_id,actor,created_ns "
                "FROM v10_wit_publisher_tombstone WHERE tenant_id=? "
                "ORDER BY publisher_id,publisher_key_id",
                (tenant_id,),
            ).fetchall()
            return tuple({
                "publisher_id":row["publisher_id"],
                "publisher_key_id":row["publisher_key_id"],
                "authorized_actor":row["actor"],
                "created_ns":row["created_ns"],
            } for row in rows)

    def reviewed_count_by_host(self)->int:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._verify_database(db)
            return db.execute(
                "SELECT COUNT(*) FROM v10_wit_policy_review WHERE active=1"
            ).fetchone()[0]

    def reviews_for_tenant_by_host(self, tenant_id:str)->tuple[dict,...]:
        """Trusted host-only UI metadata; never a guest/MCP discovery API.

        The caller MUST have an authenticated active administrator session
        held by the Core console before invoking this method. No grant,
        provider URL, Core contact ID or user credential is exported.
        """
        if type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id):
            raise DurableWitReviewDenied("invalid reviewed WIT tenant")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._verify_database(db)
            rows=db.execute(
                "SELECT plugin_id,publisher_id,publisher_key_id,"
                "manifest_sha256,review_id,reviewer_id,revision,modified_ns "
                "FROM v10_wit_policy_review "
                "WHERE tenant_id=? AND active=1 "
                "ORDER BY plugin_id,publisher_id,manifest_sha256 LIMIT 257",
                (tenant_id,),
            ).fetchall()
            if len(rows)>self._MAX_SCOPES:
                raise DurableWitReviewDenied(
                    "trusted reviewed WIT scope capacity exceeded"
                )
            return tuple({
                "plugin_id":r["plugin_id"],
                "publisher_id":r["publisher_id"],
                "publisher_key_id":r["publisher_key_id"],
                "manifest_sha256":r["manifest_sha256"],
                "review_id":r["review_id"],
                "reviewer_id":r["reviewer_id"],
                "revision":r["revision"],
                "modified_ns":r["modified_ns"],
            } for r in rows)

    def audit_status_by_host(self)->dict:
        """Host-only aggregate, no raw review IDs, publisher keys or secrets."""
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._verify_database(db)
            row=db.execute(
                "SELECT seq,head FROM v10_wit_policy_guard WHERE id=1"
            ).fetchone()
            count=db.execute(
                "SELECT COUNT(*) FROM v10_wit_policy_review WHERE active=1"
            ).fetchone()[0]
            return {"events":row["seq"],"chain_head":row["head"],
                    "active_reviews":count}


__all__=["CoreSqliteReviewedWitPolicy","DurableWitReviewDenied"]
