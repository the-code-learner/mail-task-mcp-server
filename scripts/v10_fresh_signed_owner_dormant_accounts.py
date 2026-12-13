"""Signed original fresh Core owner onboarding; encrypted but NEVER transport-enabled.

A genuine first-party original MailAccountStore row, owner+tenant binding and
domain-separated HMAC audit event commit atomically in that SAME SQLite WAL.
The original enabled flag remains zero, no SMTP/IMAP process or tracking may
be started, passwords are never returned, and no legacy environment import
or guest MCP action may create an account.

Only the original trusted Core may build this object with a separately
host-held HMAC key and Cloudflare Access RS256 JWT/session bridge. The
first-party HTTPS owner page consumes one ephemeral, one-use host CSRF
challenge; no browser/password secret is written to the HMAC event.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime,timezone
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from typing import Any,Mapping

from postmaster.account_store import MailAccountStore
from postmaster.plugin_access_jwt_v10 import (
    CoreAccessSessionBridge,CoreRequestIdentity,
)

_DOMAIN=b"postmaster.v10.first-party.fresh.owner-dormant-mail.v1\0"
_EMAIL=re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}\Z")
_HOST=re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_NAME=re.compile(r"[\w .@-]{1,120}\Z")
_MAX=128
_FIELDS=frozenset((
    "label","email_address","imap_host","imap_port",
    "imap_username","imap_password","smtp_host","smtp_port",
    "smtp_username","smtp_password","imap_security","smtp_security",
))


class FreshDormantAccountDenied(PermissionError):
    """Fixed refusal: never echo email, password, JWT, source or host."""


def _deny()->None:
    raise FreshDormantAccountDenied(
        "signed owner dormant encrypted account onboarding denied"
    )


def _json(obj:dict[str,Any])->bytes:
    return json.dumps(
        obj,ensure_ascii=True,separators=(",",":"),sort_keys=True,
        allow_nan=False,
    ).encode("ascii")


class SignedFreshDormantAccountEnrollment:
    """Signed Core host-only lease. No send, credential retrieval or guest grant."""

    def __init__(
        self,*,accounts:MailAccountStore,
        access_bridge:CoreAccessSessionBridge,
        original_host_hmac_key:bytes,
    ):
        if (
            not isinstance(accounts,MailAccountStore)
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or type(original_host_hmac_key) is not bytes
            or len(original_host_hmac_key)!=32
            or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            _deny()
        self._accounts=accounts
        self._bridge=access_bridge
        self._key=original_host_hmac_key
        self._owner_pid=os.getpid()
        self._lock=threading.RLock()
        self._challenges:dict[str,tuple[str,str,str,int]]={}
        try:
            with closing(self._accounts._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""
                    CREATE TABLE IF NOT EXISTS v10_fresh_account_owners(
                        account_id TEXT PRIMARY KEY,
                        principal_id TEXT NOT NULL,
                        tenant_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY(account_id) REFERENCES mail_accounts(id)
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS v10_fresh_account_owner_events(
                        seq INTEGER PRIMARY KEY,
                        account_id TEXT NOT NULL UNIQUE,
                        principal_id TEXT NOT NULL,
                        tenant_id TEXT NOT NULL,
                        row_sha256 TEXT NOT NULL,
                        previous_mac TEXT NOT NULL,
                        event_mac TEXT NOT NULL
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS v10_fresh_account_credential_rotations(
                        seq INTEGER PRIMARY KEY,
                        account_id TEXT NOT NULL,
                        principal_id TEXT NOT NULL,
                        tenant_id TEXT NOT NULL,
                        previous_row_sha256 TEXT NOT NULL,
                        row_sha256 TEXT NOT NULL,
                        previous_mac TEXT NOT NULL,
                        event_mac TEXT NOT NULL,
                        FOREIGN KEY(account_id) REFERENCES mail_accounts(id)
                    )
                """)
                db.commit()
            self.audit_by_host()
        except BaseException:
            _deny()

    def _active(self)->None:
        if (
            os.getpid()!=self._owner_pid or os.geteuid()!=65532
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or type(self._key) is not bytes or len(self._key)!=32
        ):
            _deny()

    def signed_owner(self,headers:Mapping[str,str])->CoreRequestIdentity:
        self._active()
        try:
            if (
                not isinstance(headers,Mapping)
                or set(headers)!={"Cf-Access-Jwt-Assertion"}
                or type(headers["Cf-Access-Jwt-Assertion"]) is not str
            ):
                _deny()
            identity=self._bridge.authenticate_headers(headers)
            if (
                not isinstance(identity,CoreRequestIdentity)
                or not identity.caller.principal_id
                or not identity.caller.tenant_id
                or not identity.host_session_id
            ):
                _deny()
            return identity
        except BaseException:
            _deny()

    def issue_one_use_csrf(self,*,headers:Mapping[str,str])->str:
        identity=self.signed_owner(headers)
        with self._lock:
            self.audit_by_host()
            if len(self._challenges)>=32:
                _deny()
            token=secrets.token_urlsafe(32)
            digest=hmac.new(
                self._key,
                _DOMAIN+b"csrf\0"+token.encode("ascii")+
                b"\0"+identity.host_session_id.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            self._challenges[digest]=(
                identity.caller.principal_id,
                identity.caller.tenant_id,
                identity.host_session_id,
                int(time.time())+600,
            )
            return token

    def _consume_csrf(self,identity:CoreRequestIdentity,token:str)->None:
        if (
            type(token) is not str or len(token)!=43
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}",token)
        ):
            _deny()
        digest=hmac.new(
            self._key,
            _DOMAIN+b"csrf\0"+token.encode("ascii")+
            b"\0"+identity.host_session_id.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        pending=self._challenges.pop(digest,None)
        if (
            pending is None
            or pending[:3]!=(
                identity.caller.principal_id,
                identity.caller.tenant_id,
                identity.host_session_id,
            )
            or pending[3]<int(time.time())
        ):
            _deny()

    @staticmethod
    def _canonical_form(fields:Mapping[str,str])->dict[str,Any]:
        if not isinstance(fields,Mapping) or set(fields)!=_FIELDS:
            _deny()
        def string(name:str,bound:int=256)->str:
            value=fields.get(name)
            if (
                type(value) is not str or not 1<=len(value)<=bound
                or "\x00" in value or "\r" in value or "\n" in value
            ):
                _deny()
            return value
        email=string("email_address",254)
        if (
            not _EMAIL.fullmatch(email) or email.startswith(".")
            or ".." in email or email.split("@")[1].startswith(".")
            or ".." in email.split("@")[1]
        ):
            _deny()
        label=string("label",120)
        if not _NAME.fullmatch(label):
            _deny()
        imap_host=string("imap_host",253).lower()
        smtp_host=string("smtp_host",253).lower()
        if (
            not _HOST.fullmatch(imap_host) or not _HOST.fullmatch(smtp_host)
            or "." not in imap_host or "." not in smtp_host
            or imap_host.startswith("-") or smtp_host.startswith("-")
            or any(part.startswith("-") or part.endswith("-")
                   for host in (imap_host,smtp_host) for part in host.split("."))
        ):
            _deny()
        def port(name:str)->int:
            raw=string(name,5)
            if not raw.isascii() or not raw.isdecimal():
                _deny()
            p=int(raw)
            if not 1<=p<=65535:
                _deny()
            return p
        imap_security=string("imap_security",8).lower()
        smtp_security=string("smtp_security",8).lower()
        if (
            imap_security not in ("ssl","starttls")
            or smtp_security not in ("ssl","starttls")
        ):
            _deny()
        credentials={}
        for name in ("imap_password","smtp_password"):
            password=string(name,2048)
            if len(password)<8:
                _deny()
            credentials[name]=password
        return {
            "label":label,"email_address":email,
            "imap_host":imap_host,"imap_port":port("imap_port"),
            "imap_security":imap_security,
            "imap_username":string("imap_username",254),
            "smtp_host":smtp_host,"smtp_port":port("smtp_port"),
            "smtp_security":smtp_security,
            "smtp_username":string("smtp_username",254),
            **credentials,
        }

    def _mac(
        self,*,seq:int,account_id:str,principal:str,tenant:str,
        row_sha:str,previous:str,
    )->str:
        return hmac.new(self._key,_DOMAIN+b"event\0"+_json({
            "seq":seq,"account_id":account_id,
            "principal_id":principal,"tenant_id":tenant,
            "row_sha256":row_sha,"previous_mac":previous,
        }),hashlib.sha256).hexdigest()

    def _rotation_mac(
        self,*,seq:int,account_id:str,principal:str,tenant:str,
        previous_row_sha:str,row_sha:str,previous:str,
    )->str:
        return hmac.new(self._key,_DOMAIN+b"credential-rotate\0"+_json({
            "seq":seq,"account_id":account_id,
            "principal_id":principal,"tenant_id":tenant,
            "previous_row_sha256":previous_row_sha,
            "row_sha256":row_sha,"previous_mac":previous,
        }),hashlib.sha256).hexdigest()

    @staticmethod
    def _row_sha(row:sqlite3.Row)->str:
        return hashlib.sha256(_json(dict(row))).hexdigest()

    def _audit(self,db:sqlite3.Connection)->int:
        if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
            _deny()
        originals=db.execute("SELECT * FROM mail_accounts ORDER BY id").fetchall()
        bindings=db.execute(
            "SELECT * FROM v10_fresh_account_owners ORDER BY account_id"
        ).fetchall()
        events=db.execute(
            "SELECT * FROM v10_fresh_account_owner_events ORDER BY seq"
        ).fetchall()
        rotations=db.execute(
            "SELECT * FROM v10_fresh_account_credential_rotations ORDER BY seq"
        ).fetchall()
        if len(rotations)>512:
            _deny()
        if len(originals)>_MAX or len(originals)!=len(bindings) or len(bindings)!=len(events):
            _deny()
        binding_by_id={str(row["account_id"]):row for row in bindings}
        original_by_id={str(row["id"]):row for row in originals}
        if (
            len(binding_by_id)!=len(bindings)
            or len(original_by_id)!=len(originals)
            or set(binding_by_id)!=set(original_by_id)
        ):
            _deny()
        prior="0"*64
        seen=set()
        current_sha={}
        current_mac={}
        revision_counts={}
        for seq,event in enumerate(events,1):
            account_id=event["account_id"]
            binding=binding_by_id.get(account_id)
            original=original_by_id.get(account_id)
            if (
                event["seq"]!=seq or account_id in seen
                or binding is None or original is None
                or event["principal_id"]!=binding["principal_id"]
                or event["tenant_id"]!=binding["tenant_id"]
                or event["previous_mac"]!=prior
                or event["event_mac"]!=self._mac(
                    seq=seq,account_id=account_id,
                    principal=binding["principal_id"],
                    tenant=binding["tenant_id"],
                    row_sha=event["row_sha256"],previous=prior,
                )
                or original["enabled"]!=0
                or original["is_default"]!=0
                or original["tracking_default"]!=0
                or original["amp_enabled"]!=0
                or original["amp_registered"]!=0
                or original["amp_tested"]!=0
                or original["email_address"].strip()==""
                or original["imap_security"] not in ("ssl","starttls")
                or original["smtp_security"] not in ("ssl","starttls")
            ):
                _deny()
            for column in ("imap_password_enc","smtp_password_enc"):
                try:
                    if not self._accounts._fernet.decrypt(
                        original[column].encode("ascii"),
                    ):
                        _deny()
                except BaseException:
                    _deny()
            seen.add(account_id)
            current_sha[account_id]=event["row_sha256"]
            current_mac[account_id]=event["event_mac"]
            revision_counts[account_id]=0
            prior=event["event_mac"]
        # The creation ledger is immutable. Every later password change is
        # appended to a separate SAME-WAL keyed chain rooted in that exact
        # original account event; it never replaces the initial signature.
        for seq,event in enumerate(rotations,1):
            account_id=event["account_id"]
            binding=binding_by_id.get(account_id)
            if (
                event["seq"]!=seq or binding is None
                or event["principal_id"]!=binding["principal_id"]
                or event["tenant_id"]!=binding["tenant_id"]
                or event["previous_row_sha256"]!=current_sha[account_id]
                or event["previous_mac"]!=current_mac[account_id]
                or revision_counts[account_id]>=8
                or event["event_mac"]!=self._rotation_mac(
                    seq=seq,account_id=account_id,
                    principal=binding["principal_id"],
                    tenant=binding["tenant_id"],
                    previous_row_sha=current_sha[account_id],
                    row_sha=event["row_sha256"],
                    previous=current_mac[account_id],
                )
            ):
                _deny()
            current_sha[account_id]=event["row_sha256"]
            current_mac[account_id]=event["event_mac"]
            revision_counts[account_id]+=1
        for account_id,original in original_by_id.items():
            if current_sha.get(account_id)!=self._row_sha(original):
                _deny()
        return len(originals)

    def audit_by_host(self)->dict[str,Any]:
        self._active()
        try:
            with self._lock,closing(self._accounts._connect(read_only=True)) as db:
                count=self._audit(db)
            return {
                "signed_original_owner_dormant_accounts":count,
                "every_account_owner_tenant_bound_same_WAL_HMAC":True,
                "every_account_disabled_without_SMTP_or_IMAP":True,
                "passwords_accessible_to_guest_or_MCP":False,
                "tracking_or_AMP_authorized":False,
                "production_ready":False,
            }
        except BaseException:
            _deny()

    def list_own_verified_by_host(
        self,*,signed_identity:CoreRequestIdentity,
    )->tuple[dict[str,str],...]:
        """Trusted Core-only read inside its already-validated session guard.

        The caller MUST bind the real JWT in the original Core access
        bridge and hold _original_session_guard(signed_identity) BEFORE
        entering this method. Rebinding the JWT while that guard holds
        the Core authority SQLite BEGIN IMMEDIATE would self-deadlock.
        Guest arguments never include or construct signed_identity.
        """
        self._active()
        try:
            if (
                not isinstance(signed_identity,CoreRequestIdentity)
                or not signed_identity.host_session_id
                or not signed_identity.caller.principal_id
                or not signed_identity.caller.tenant_id
                or signed_identity.caller.principal_id.startswith("plugin:")
            ):
                _deny()
            with self._lock,closing(self._accounts._connect(read_only=True)) as db:
                self._audit(db)
                rows=db.execute("""
                    SELECT a.id,a.label,a.email_address
                    FROM mail_accounts AS a
                    JOIN v10_fresh_account_owners AS o ON o.account_id=a.id
                    WHERE o.principal_id=? AND o.tenant_id=?
                    ORDER BY a.created_at,a.id
                """,(
                    signed_identity.caller.principal_id,
                    signed_identity.caller.tenant_id,
                )).fetchall()
                if len(rows)>_MAX:
                    _deny()
                return tuple({
                    "id":row["id"],"label":row["label"],
                    "email_address":row["email_address"],
                    "state":"encrypted-dormant-no-provider",
                } for row in rows)
        except BaseException:
            _deny()

    def list_own(self,*,headers:Mapping[str,str])->tuple[dict[str,str],...]:
        identity=self.signed_owner(headers)
        result=self.list_own_verified_by_host(signed_identity=identity)
        if self.signed_owner(headers)!=identity:
            _deny()
        return result

    def create_dormant(
        self,*,headers:Mapping[str,str],
        csrf:str,fields:Mapping[str,str],
    )->dict[str,Any]:
        identity=self.signed_owner(headers)
        canonical=self._canonical_form(fields)
        with self._lock:
            self._consume_csrf(identity,csrf)
            try:
                self.audit_by_host()
                if self.signed_owner(headers)!=identity:
                    _deny()
                account_id="fresh_"+secrets.token_hex(16)
                now=datetime.now(timezone.utc).isoformat()
                p=identity.caller.principal_id
                tenant=identity.caller.tenant_id
                with closing(self._accounts._connect()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    if self._audit(db)>=_MAX:
                        _deny()
                    # No duplicate mailbox identity across owners. This
                    # original instance-global DB cannot silently assign
                    # the same email account to another tenant/project.
                    existing=db.execute(
                        "SELECT 1 FROM mail_accounts WHERE "
                        "email_address=? COLLATE NOCASE LIMIT 1",
                        (canonical["email_address"],),
                    ).fetchone()
                    if existing:
                        _deny()
                    db.execute("""
                        INSERT INTO mail_accounts(
                            id,label,email_address,imap_host,imap_port,
                            imap_security,imap_username,imap_password_enc,
                            smtp_host,smtp_port,smtp_security,smtp_username,
                            smtp_password_enc,enabled,is_default,
                            tracking_default,created_at,updated_at
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,(
                        account_id,canonical["label"],canonical["email_address"],
                        canonical["imap_host"],canonical["imap_port"],
                        canonical["imap_security"],canonical["imap_username"],
                        self._accounts._enc(canonical["imap_password"]),
                        canonical["smtp_host"],canonical["smtp_port"],
                        canonical["smtp_security"],canonical["smtp_username"],
                        self._accounts._enc(canonical["smtp_password"]),
                        0,0,0,now,now,
                    ))
                    db.execute(
                        "INSERT INTO v10_fresh_account_owners("
                        "account_id,principal_id,tenant_id,created_at)"
                        "VALUES(?,?,?,?)",(account_id,p,tenant,now),
                    )
                    row=db.execute(
                        "SELECT * FROM mail_accounts WHERE id=?",
                        (account_id,),
                    ).fetchone()
                    last=db.execute(
                        "SELECT seq,event_mac FROM v10_fresh_account_owner_events "
                        "ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    seq=last["seq"]+1 if last else 1
                    prev=last["event_mac"] if last else "0"*64
                    digest=self._row_sha(row)
                    mac=self._mac(
                        seq=seq,account_id=account_id,principal=p,
                        tenant=tenant,row_sha=digest,previous=prev,
                    )
                    db.execute(
                        "INSERT INTO v10_fresh_account_owner_events("
                        "seq,account_id,principal_id,tenant_id,row_sha256,"
                        "previous_mac,event_mac)VALUES(?,?,?,?,?,?,?)",
                        (seq,account_id,p,tenant,digest,prev,mac),
                    )
                    if self._audit(db)!=seq:
                        _deny()
                    if self.signed_owner(headers)!=identity:
                        _deny()
                    db.commit()
                self.audit_by_host()
                return {
                    "id":account_id,
                    "state":"encrypted-dormant-no-provider",
                    "owner_scope_verified":True,
                    "passwords_returned":False,
                    "smtp_imap_enabled":False,
                    "tracking_enabled":False,
                }
            except BaseException:
                _deny()

    def rotate_dormant_credentials(
        self,*,headers:Mapping[str,str],csrf:str,account_id:str,
        imap_password:str,smtp_password:str,
    )->dict[str,Any]:
        """Replace only two encrypted passwords, never promote send/network."""
        identity=self.signed_owner(headers)
        if (
            type(account_id) is not str
            or re.fullmatch(r"fresh_[0-9a-f]{32}",account_id) is None
        ):
            _deny()
        for password in (imap_password,smtp_password):
            if (
                type(password) is not str or not 8<=len(password)<=2048
                or "\x00" in password or "\r" in password
                or "\n" in password
            ):
                _deny()
        with self._lock:
            self._consume_csrf(identity,csrf)
            try:
                self.audit_by_host()
                if self.signed_owner(headers)!=identity:
                    _deny()
                principal=identity.caller.principal_id
                tenant=identity.caller.tenant_id
                with closing(self._accounts._connect()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    self._audit(db)
                    existing=db.execute("""
                        SELECT a.* FROM mail_accounts a
                        JOIN v10_fresh_account_owners o ON o.account_id=a.id
                        WHERE a.id=? AND o.principal_id=? AND o.tenant_id=?
                    """,(account_id,principal,tenant)).fetchone()
                    if existing is None:
                        _deny()
                    prior=db.execute("""
                        SELECT seq,event_mac FROM v10_fresh_account_credential_rotations
                        ORDER BY seq DESC LIMIT 1
                    """).fetchone()
                    count=db.execute("""
                        SELECT COUNT(*) FROM v10_fresh_account_credential_rotations
                        WHERE account_id=?
                    """,(account_id,)).fetchone()[0]
                    if count>=8 or (prior is not None and prior["seq"]>=512):
                        _deny()
                    origin=db.execute("""
                        SELECT event_mac FROM v10_fresh_account_owner_events
                        WHERE account_id=?
                    """,(account_id,)).fetchone()
                    recent=db.execute("""
                        SELECT event_mac FROM v10_fresh_account_credential_rotations
                        WHERE account_id=? ORDER BY seq DESC LIMIT 1
                    """,(account_id,)).fetchone()
                    if origin is None:
                        _deny()
                    prev_mac=recent["event_mac"] if recent else origin["event_mac"]
                    previous_sha=self._row_sha(existing)
                    new_imap=self._accounts._enc(imap_password)
                    new_smtp=self._accounts._enc(smtp_password)
                    updated=db.execute("""
                        UPDATE mail_accounts
                        SET imap_password_enc=?,smtp_password_enc=?,updated_at=?
                        WHERE id=? AND enabled=0 AND is_default=0
                          AND tracking_default=0 AND amp_enabled=0
                    """,(
                        new_imap,new_smtp,
                        datetime.now(timezone.utc).isoformat(),account_id,
                    ))
                    if updated.rowcount!=1:
                        _deny()
                    new_row=db.execute(
                        "SELECT * FROM mail_accounts WHERE id=?",(account_id,),
                    ).fetchone()
                    new_sha=self._row_sha(new_row)
                    seq=prior["seq"]+1 if prior else 1
                    signature=self._rotation_mac(
                        seq=seq,account_id=account_id,
                        principal=principal,tenant=tenant,
                        previous_row_sha=previous_sha,row_sha=new_sha,
                        previous=prev_mac,
                    )
                    db.execute("""
                        INSERT INTO v10_fresh_account_credential_rotations(
                            seq,account_id,principal_id,tenant_id,
                            previous_row_sha256,row_sha256,previous_mac,event_mac
                        ) VALUES(?,?,?,?,?,?,?,?)
                    """,(
                        seq,account_id,principal,tenant,previous_sha,new_sha,
                        prev_mac,signature,
                    ))
                    self._audit(db)
                    if self.signed_owner(headers)!=identity:
                        _deny()
                    db.commit()
                self.audit_by_host()
                return {
                    "state":"encrypted-dormant-no-provider",
                    "owner_scope_verified":True,
                    "credential_rotation_HMAC_committed":True,
                    "smtp_imap_enabled":False,"passwords_returned":False,
                }
            except BaseException:
                _deny()


__all__=("SignedFreshDormantAccountEnrollment","FreshDormantAccountDenied")
