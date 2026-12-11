"""Private original-source media resolver: opaque Wasmtime intent -> Core egress.

PREPRODUCTION / OSS only. This module never executes or imports guest source,
never reads an arbitrary Core file and never exposes a URL or provider key
through an MCP/WIT response. The Core's authenticated provider event verifier
MUST independently HMAC-attest every source record with its private event key.
A plugin cannot choose a URL, source owner, tenant, artifact or network lease.

The original event metadata is encrypted at rest (AES-256-GCM), and its
opaque SQLite state is independently HMAC-sealed in FULL synchronous WAL.
A source reference is irreversibly SPENT before the actual Core media broker
can make any external TLS request. Crash before broker issuance is no replay.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass,field
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import threading
import time
from typing import Any,Iterator,Mapping

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from .plugin_core_media_egress_v10 import (
    CoreMediaEgressPlanner,_safe_media_url,CoreMediaEgressDenied,
)
from .plugin_tool_catalog_v10 import (
    TrustedCaller,VerifiedArtifact,TENANT_RE,DIGEST_RE,
)
from .plugin_core_egress_policy_v10 import _DEST

_ABI="postmaster.whatsapp.media.source-handle.v1"
_PLUGIN="postmaster.whatsapp"
_VERSION="postmaster.v10.core.whatsapp.verified-media-source.v1"
_EVENT_DOMAIN=b"postmaster.v10.whatsapp.authenticated-provider-origin.v1\0"
_AAD=b"postmaster.v10.whatsapp.source.encrypted.v1\0"
_DB="authenticated-whatsapp-media.sqlite3"
_SOURCE=re.compile(r"wme_[0-9a-f]{32}\Z")
_EVENT=re.compile(r"wmevent_[0-9a-f]{32}\Z")
_TYPES=frozenset(("image","video","audio","document","sticker"))
_MAX_ROWS=150000
_MAX_SEALED=16384
_MAX_MEDIA=64*1024*1024-1024


class CoreMediaSourceDenied(RuntimeError):
    """Fixed redacted deny: no CDN URL, key, recipient or source identity."""


def _deny()->None:
    raise CoreMediaSourceDenied(
        "Core original authenticated media source cannot be admitted"
    )


def _json(data:Mapping[str,Any],limit:int=_MAX_SEALED)->bytes:
    try:
        blob=json.dumps(
            data,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
        if not 1<=len(blob)<=limit:
            _deny()
        return blob
    except (TypeError,ValueError,UnicodeError,OverflowError,RecursionError):
        _deny()


def _key(key:object)->bytes:
    if type(key) is not bytes or len(key)!=32:
        _deny()
    return key


def _private_dir(path:Path)->None:
    if not isinstance(path,Path) or not path.is_absolute():
        _deny()
    try:
        state=path.lstat()
        if (
            not stat.S_ISDIR(state.st_mode)
            or path.is_symlink()
            or state.st_uid!=os.geteuid()
            or stat.S_IMODE(state.st_mode)!=0o700
        ):
            _deny()
    except OSError:
        _deny()


def _private_db(path:Path)->None:
    try:
        state=path.lstat()
        if (
            not stat.S_ISREG(state.st_mode) or path.is_symlink()
            or state.st_uid!=os.geteuid()
            or stat.S_IMODE(state.st_mode)!=0o600
            or state.st_nlink!=1
            or state.st_size>128*1024*1024
        ):
            _deny()
    except OSError:
        _deny()


@dataclass(frozen=True,repr=False)
class OriginalVerifiedWhatsAppMediaV10:
    """Trusted Core provider record; no authorizing constructor from guest."""

    original_source_event_id:str
    caller:TrustedCaller
    artifact:VerifiedArtifact
    runner_generation:int
    media_type:str
    media_url:str=field(repr=False)
    encrypted_sha256:bytes=field(repr=False)
    plaintext_sha256:bytes=field(repr=False)
    media_key_sha256:bytes=field(repr=False)
    plaintext_length:int
    resource_id:str="whatsapp_media"

    def __post_init__(self)->None:
        if (
            type(self.original_source_event_id) is not str
            or _EVENT.fullmatch(self.original_source_event_id) is None
            or not isinstance(self.caller,TrustedCaller)
            or not isinstance(self.artifact,VerifiedArtifact)
            or self.artifact.plugin_id!=_PLUGIN
            or type(self.caller.tenant_id) is not str
            or TENANT_RE.fullmatch(self.caller.tenant_id) is None
            or type(self.caller.principal_id) is not str
            or not 1<=len(self.caller.principal_id)<=180
            or type(self.runner_generation) is not int
            or self.runner_generation<1
            or type(self.media_type) is not str
            or self.media_type not in _TYPES
            or type(self.plaintext_length) is not int
            or not 0<=self.plaintext_length<=_MAX_MEDIA
            or type(self.resource_id) is not str
            or self.resource_id!="whatsapp_media"
            or _DEST.fullmatch(self.resource_id) is None
        ):
            _deny()
        for value in (self.encrypted_sha256,self.plaintext_sha256,
                      self.media_key_sha256):
            if type(value) is not bytes or len(value)!=32:
                _deny()
        _safe_media_url(self.media_url)

    def private_original_fields(self)->dict[str,Any]:
        return {
            "version":_VERSION,
            "original_source_event_id":self.original_source_event_id,
            "principal_id":self.caller.principal_id,
            "tenant_id":self.caller.tenant_id,
            "plugin_id":self.artifact.plugin_id,
            "installation_id":self.artifact.installation_id,
            "artifact_sha256":self.artifact.artifact_sha256,
            "runner_generation":self.runner_generation,
            "media_type":self.media_type,
            "url":self.media_url,
            "encrypted_sha256":self.encrypted_sha256.hex(),
            "plaintext_sha256":self.plaintext_sha256.hex(),
            "media_key_sha256":self.media_key_sha256.hex(),
            "plaintext_length":self.plaintext_length,
            "resource_id":self.resource_id,
        }

    def descriptor_sha256(self)->str:
        fields=self.private_original_fields()
        signed={
            "media_type":fields["media_type"],
            "url":fields["url"],
            "encrypted_sha256":fields["encrypted_sha256"],
            "plaintext_sha256":fields["plaintext_sha256"],
            "media_key_sha256":fields["media_key_sha256"],
            "plaintext_length":fields["plaintext_length"],
        }
        # Exact byte-compatible with separate postmaster-plugin-whatsapp
        # media_intent.py source-derived descriptor hashing contract.
        return hashlib.sha256(
            (_ABI+"\0"+_PLUGIN+"\0").encode("ascii")+_json(signed),
        ).hexdigest()


def authenticated_origin_message_for_host(
    original:OriginalVerifiedWhatsAppMediaV10,
)->bytes:
    """Message an independent *trusted* provider verifier must attest.

    This function does not mint a signature or grant. Its output includes
    private source URL/keys and MUST stay host-only, never return to WIT.
    """
    if not isinstance(original,OriginalVerifiedWhatsAppMediaV10):
        _deny()
    return _EVENT_DOMAIN+_json(original.private_original_fields())


@dataclass(frozen=True,repr=False)
class CoreMediaSourceHandleV10:
    """Only these opaque fields may cross Wasm guest request boundary."""

    abi:str
    source_handle:str
    descriptor_sha256:str

    def __post_init__(self)->None:
        if (
            self.abi!=_ABI
            or type(self.source_handle) is not str
            or _SOURCE.fullmatch(self.source_handle) is None
            or type(self.descriptor_sha256) is not str
            or DIGEST_RE.fullmatch(self.descriptor_sha256) is None
        ):
            _deny()

    def untrusted_wit_fields(self)->dict[str,str]:
        return {
            "abi":self.abi,
            "source_handle":self.source_handle,
            "descriptor_sha256":self.descriptor_sha256,
        }


class CoreOriginalWhatsAppMediaSourceLedgerV10:
    """Encrypted host-only event evidence, durable consume-before-egress."""

    def __init__(
        self,*,private_root:Path,
        host_event_mac_key:bytes,host_aead_key:bytes,host_hmac_key:bytes,
        explicit_create:bool=False,
        explicit_development_opt_in:bool=False,
    )->None:
        if (
            explicit_development_opt_in is not True
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.name!="posix" or os.geteuid()==0
        ):
            _deny()
        _private_dir(private_root)
        self._event=_key(host_event_mac_key)
        self._aead=_key(host_aead_key)
        self._hmac=_key(host_hmac_key)
        if len({self._event,self._aead,self._hmac})!=3:
            _deny()
        self.root=private_root
        self.path=private_root/_DB
        self._lock=threading.RLock()
        if type(explicit_create) is not bool:
            _deny()
        if explicit_create:
            try:
                fd=os.open(
                    self.path,
                    os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,
                )
                os.close(fd)
            except OSError:
                _deny()
        _private_db(self.path)
        if explicit_create:
            try:
                with self._connect() as db:
                    db.execute("PRAGMA journal_mode=WAL")
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("""
                        CREATE TABLE original_sources (
                            source_handle TEXT PRIMARY KEY NOT NULL,
                            event_fingerprint TEXT NOT NULL UNIQUE,
                            iv BLOB NOT NULL,
                            ciphertext BLOB NOT NULL,
                            phase TEXT NOT NULL,
                            revision INTEGER NOT NULL,
                            created_unix INTEGER NOT NULL,
                            spent_unix INTEGER,
                            row_hmac TEXT NOT NULL
                        )
                    """)
                    db.execute("COMMIT")
            except sqlite3.Error:
                _deny()

    @contextmanager
    def _connect(self)->Iterator[sqlite3.Connection]:
        _private_dir(self.root)
        _private_db(self.path)
        db=sqlite3.connect(
            "file:"+self.path.as_posix()+"?mode=rw",
            uri=True,timeout=10,isolation_level=None,
        )
        try:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            yield db
        finally:
            db.close()

    def _mac(self,fields:dict)->str:
        return hmac.new(
            self._hmac,(_VERSION+"\0").encode("ascii")+_json(fields,4*_MAX_SEALED),
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _fields(row:sqlite3.Row)->dict:
        return {
            "source_handle":row["source_handle"],
            "event_fingerprint":row["event_fingerprint"],
            "iv":row["iv"].hex(),
            "ciphertext":row["ciphertext"].hex(),
            "phase":row["phase"],
            "revision":row["revision"],
            "created_unix":row["created_unix"],
            "spent_unix":row["spent_unix"],
        }

    def _check(self,row:sqlite3.Row)->dict:
        try:
            if (
                row is None
                or type(row["source_handle"]) is not str
                or _SOURCE.fullmatch(row["source_handle"]) is None
                or type(row["event_fingerprint"]) is not str
                or DIGEST_RE.fullmatch(row["event_fingerprint"]) is None
                or type(row["iv"]) is not bytes
                or len(row["iv"])!=12
                or type(row["ciphertext"]) is not bytes
                or not 17<=len(row["ciphertext"])<=_MAX_SEALED
                or row["phase"] not in ("held","spent")
                or type(row["revision"]) is not int
                or row["revision"]!=(1 if row["phase"]=="held" else 2)
                or type(row["created_unix"]) is not int
                or (row["phase"]=="held" and row["spent_unix"] is not None)
                or (row["phase"]=="spent" and
                    (type(row["spent_unix"]) is not int
                     or row["spent_unix"]<row["created_unix"]))
                or type(row["row_hmac"]) is not str
                or not hmac.compare_digest(
                    row["row_hmac"],self._mac(self._fields(row)),
                )
            ):
                _deny()
            decrypted=AESGCM(self._aead).decrypt(
                row["iv"],row["ciphertext"],
                _AAD+row["source_handle"].encode("ascii"),
            )
            if len(decrypted)>_MAX_SEALED:
                _deny()
            def unique(pairs):
                obj={}
                for key,value in pairs:
                    if key in obj:
                        _deny()
                    obj[key]=value
                return obj
            original=json.loads(decrypted,object_pairs_hook=unique)
            if type(original) is not dict:
                _deny()
            if original.get("version")!=_VERSION:
                _deny()
            if original.get("plugin_id")!=_PLUGIN:
                _deny()
            if original.get("resource_id")!="whatsapp_media":
                _deny()
            if _safe_media_url(original.get("url")) is None:
                _deny()
            if any(type(original.get(k)) is not str or
                   DIGEST_RE.fullmatch(original[k]) is None
                   for k in (
                       "encrypted_sha256","plaintext_sha256",
                       "media_key_sha256","artifact_sha256",
                   )):
                _deny()
            return original
        except (ValueError,TypeError,KeyError,AttributeError,InvalidTag):
            _deny()

    def _event_fingerprint(self,original:dict)->str:
        # Even stable provider event IDs and tenant/user names are not
        # visible in database rows or debugging tools.
        return hmac.new(
            self._hmac,b"original-whatsapp-source-unique\0"+_json({
                "original_source_event_id":original["original_source_event_id"],
                "tenant_id":original["tenant_id"],
                "plugin_id":original["plugin_id"],
                "installation_id":original["installation_id"],
            }),hashlib.sha256,
        ).hexdigest()

    def record_from_authenticated_host(
        self,original:OriginalVerifiedWhatsAppMediaV10,*,
        origin_attestation_hmac:bytes,
    )->CoreMediaSourceHandleV10:
        """Trusted provider verifier's HMAC required; NEVER accept guest bool."""
        try:
            if (
                not isinstance(original,OriginalVerifiedWhatsAppMediaV10)
                or type(origin_attestation_hmac) is not bytes
                or len(origin_attestation_hmac)!=32
                or not hmac.compare_digest(
                    hmac.new(
                        self._event,authenticated_origin_message_for_host(original),
                        hashlib.sha256,
                    ).digest(),origin_attestation_hmac,
                )
            ):
                _deny()
            fields=original.private_original_fields()
            descriptor=original.descriptor_sha256()
            event_fingerprint=self._event_fingerprint(fields)
            handle="wme_"+secrets.token_hex(16)
            iv=os.urandom(12)
            ciphertext=AESGCM(self._aead).encrypt(
                iv,_json(fields),_AAD+handle.encode("ascii"),
            )
            record={
                "source_handle":handle,
                "event_fingerprint":event_fingerprint,
                "iv":iv.hex(),
                "ciphertext":ciphertext.hex(),
                "phase":"held",
                "revision":1,
                "created_unix":int(time.time()),
                "spent_unix":None,
            }
            mac=self._mac(record)
            with self._lock,self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "INSERT INTO original_sources("
                    "source_handle,event_fingerprint,iv,ciphertext,phase,"
                    "revision,created_unix,spent_unix,row_hmac)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    (handle,event_fingerprint,iv,ciphertext,"held",1,
                     record["created_unix"],None,mac),
                )
                db.execute("COMMIT")
            return CoreMediaSourceHandleV10(
                abi=_ABI,source_handle=handle,
                descriptor_sha256=descriptor,
            )
        except (sqlite3.Error,OSError,ValueError,TypeError,InvalidTag):
            _deny()

    def spend_original_wit_request_by_host(
        self,*,request:Mapping[str,str],
        caller:TrustedCaller,artifact:VerifiedArtifact,
        runner_generation:int,host_session_id:str,
        planner:CoreMediaEgressPlanner,
    )->str:
        """One irreversible SQLite COMMIT BEFORE private egress lease issue.

        The guest can only supply the opaque 3-field intent. Every URL,
        digest, sender/owner, tenant, artifact and resource is independently
        retrieved from host-encrypted original source metadata.
        """
        try:
            if (
                not isinstance(request,Mapping)
                or set(request)!={"abi","source_handle","descriptor_sha256"}
                or not isinstance(caller,TrustedCaller)
                or not isinstance(artifact,VerifiedArtifact)
                or type(runner_generation) is not int or runner_generation<1
                or not isinstance(planner,CoreMediaEgressPlanner)
                or type(host_session_id) is not str
                or not host_session_id
            ):
                _deny()
            supplied=CoreMediaSourceHandleV10(
                request["abi"],request["source_handle"],
                request["descriptor_sha256"],
            )
            with self._lock,self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute(
                    "SELECT * FROM original_sources WHERE source_handle=?",
                    (supplied.source_handle,),
                ).fetchone()
                if row is None:
                    _deny()
                original=self._check(row)
                recomputed=OriginalVerifiedWhatsAppMediaV10(
                    original_source_event_id=original["original_source_event_id"],
                    caller=TrustedCaller(
                        original["principal_id"],original["tenant_id"],
                    ),
                    artifact=VerifiedArtifact(
                        original["plugin_id"],original["installation_id"],
                        original["artifact_sha256"],
                    ),
                    runner_generation=original["runner_generation"],
                    media_type=original["media_type"],
                    media_url=original["url"],
                    encrypted_sha256=bytes.fromhex(original["encrypted_sha256"]),
                    plaintext_sha256=bytes.fromhex(original["plaintext_sha256"]),
                    media_key_sha256=bytes.fromhex(original["media_key_sha256"]),
                    plaintext_length=original["plaintext_length"],
                    resource_id=original["resource_id"],
                )
                if (
                    row["phase"]!="held"
                    or not hmac.compare_digest(
                        supplied.descriptor_sha256,
                        recomputed.descriptor_sha256(),
                    )
                    or caller!=recomputed.caller
                    or artifact!=recomputed.artifact
                    or runner_generation!=recomputed.runner_generation
                ):
                    _deny()
                new=dict(self._fields(row))
                new["phase"]="spent"
                new["revision"]=2
                new["spent_unix"]=int(time.time())
                updated=db.execute(
                    "UPDATE original_sources SET phase='spent',revision=2,"
                    "spent_unix=?,row_hmac=? WHERE source_handle=? "
                    "AND phase='held' AND revision=1",
                    (new["spent_unix"],self._mac(new),supplied.source_handle),
                ).rowcount
                if updated!=1:
                    _deny()
                db.execute("COMMIT")
            # No failure here reopens this source: a crashed/incomplete
            # attempt stays spent, even when no TLS bytes were sent.
            return planner.prepare_by_host(
                caller=caller,artifact=artifact,
                runner_generation=runner_generation,
                host_session_id=host_session_id,
                resource_id=recomputed.resource_id,
                source_media_url=recomputed.media_url,
                expected_encrypted_sha256=recomputed.encrypted_sha256,
                expected_plaintext_length=recomputed.plaintext_length,
            )
        except CoreMediaSourceDenied:
            raise
        except Exception:
            # Even a trusted Core broker may raise an exception containing
            # provider-sensitive context. Suppress the cause and never
            # expose a URL, source owner or token through the guest path.
            raise CoreMediaSourceDenied(
                "Core signed original media handle cannot be redeemed"
            ) from None

    def audit_by_host(self)->dict[str,Any]:
        """No raw source, URL, recipient, identity, key or resumable handle."""
        try:
            with self._lock,self._connect() as db:
                if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                    _deny()
                rows=db.execute(
                    "SELECT * FROM original_sources "
                    "ORDER BY source_handle LIMIT ?",(_MAX_ROWS+1,),
                ).fetchall()
                if len(rows)>_MAX_ROWS:
                    _deny()
                counts={"held":0,"spent":0}
                for row in rows:
                    self._check(row)
                    counts[row["phase"]]+=1
                return {
                    "kind":_VERSION,
                    "authenticated_provider_origin_host_hmac_required":True,
                    "source_metadata_aes256_gcm_encrypted_at_rest":True,
                    "private_row_hmac_full_sqlite_wal":True,
                    "original_media_sources":len(rows),
                    "unclaimed":counts["held"],
                    "spent_no_replay":counts["spent"],
                    "network_or_file_access_on_audit":False,
                    "user_guest_replay_authorized":False,
                    "production_ready":False,
                    "live_cutover_authorized":False,
                }
        except (sqlite3.Error,ValueError,TypeError,InvalidTag):
            _deny()


__all__=[
    "CoreMediaSourceDenied",
    "OriginalVerifiedWhatsAppMediaV10",
    "CoreMediaSourceHandleV10",
    "authenticated_origin_message_for_host",
    "CoreOriginalWhatsAppMediaSourceLedgerV10",
]
