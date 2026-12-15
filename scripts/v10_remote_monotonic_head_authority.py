"""Independent TLS-only durable monotonic v10 HEAD authority (preproduction).

This is a genuine external-authority *service process*, NOT a source-v9
SQLite writer and not an in-Core journal. Place it in a different security
and rollback domain than the v10 Core. This module has no Docker/Portainer,
SMTP, plugin, service-install or v9 DATA access. Never run in the same
snapshot domain and call it rollback-resistant; CI uses independent processes
on localhost to prove the protocol, NOT a deployed remote trust service.

Operator-owned Ed25519 signs every nonce-bound read/advance. BEGIN IMMEDIATE
and FULL-sync SQLite WAL make the generation CAS durable and single-winner.
An uncertain timeout is NOT success or permission to replay a Core effect.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import ipaddress
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import socket
import ssl
import stat
import threading
from typing import Any
from urllib.parse import parse_qs,urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_KIND="postmaster.v10.preproduction.independent-remote-monotonic-head.v1"
_RECORD="postmaster.v10.preproduction.independent-remote-monotonic-record.v1"
_HEX=re.compile(r"[0-9a-f]{64}\Z")
_MAX_GENERATIONS=128
_ZERO="0"*64
_PRIVATE_MAX_CONNECTIONS=8
_PRIVATE_IDLE_SECONDS=2
_PRIVATE_CONNECTION_SECONDS=6
_PRIVATE_NETWORKS=tuple(ipaddress.IPv4Network(n) for n in
                        ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))


def _private_ipv4(value):
    """Literal RFC1918 only, never DNS, wildcard or loopback."""
    try:
        if type(value) is not str:
            return False
        addr=ipaddress.IPv4Address(value)
        return str(addr)==value and any(addr in n for n in _PRIVATE_NETWORKS)
    except ValueError:
        return False


class V10RemoteHeadAuthorityDenied(PermissionError):
    """Fixed diagnostic, no installation, journal, operator or secret data."""


def _deny()->None:
    raise V10RemoteHeadAuthorityDenied("independent v10 HEAD authority denied")


def _bytes(value:dict[str,Any])->bytes:
    return json.dumps(value,ensure_ascii=True,allow_nan=False,
                      sort_keys=True,separators=(",",":")).encode("ascii")


def _strict(raw:bytes)->dict[str,Any]:
    if len(raw)>1024 or not raw or raw[:1]!=b"{":
        _deny()
    def unique(pairs):
        obj={}
        for k,v in pairs:
            if k in obj:
                _deny()
            obj[k]=v
        return obj
    try:
        value=json.loads(raw,object_pairs_hook=unique,
                         parse_constant=lambda _: _deny())
        if type(value) is not dict or _bytes(value)!=raw:
            _deny()
        return value
    except (TypeError,ValueError,UnicodeError,OverflowError):
        _deny()


def _head(stream:str,generation:int,head:str|None,previous:str)->str:
    if (
        type(stream) is not str or _HEX.fullmatch(stream) is None
        or type(generation) is not int or generation<0
        or generation>_MAX_GENERATIONS
        or (head is None)!=(generation==0)
        or (head is not None and (
            type(head) is not str or _HEX.fullmatch(head) is None))
        or type(previous) is not str or _HEX.fullmatch(previous) is None
    ):
        _deny()
    return hashlib.sha256(_bytes({
        "kind":_RECORD,"stream":stream,"generation":generation,
        "head":head,"previous_checkpoint":previous,
    })).hexdigest()


class V10RemoteMonotonicAuthority:
    """Different-PID signer and FULL WAL; no caller can edit old records."""

    def __init__(
        self,*,directory:Path,signer:Ed25519PrivateKey,
        operator_token:str,
    )->None:
        if (
            os.name!="posix" or os.geteuid()==0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or not isinstance(directory,Path) or not directory.is_absolute()
            or directory.is_symlink() or not directory.is_dir()
            or not isinstance(signer,Ed25519PrivateKey)
            or type(operator_token) is not str
            or _HEX.fullmatch(operator_token) is None
        ):
            _deny()
        st=directory.stat()
        if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:
            _deny()
        self._directory=directory
        self._signer=signer
        self._token=operator_token
        self._owner=os.getpid()
        self._db=directory/"monotonic-heads.sqlite3"
        if self._db.is_symlink():
            _deny()
        # This is the REMOTE service's own private DB, not v9 or any
        # Core/Runner volume. SQLite's dedicated WAL is FULL-synchronous.
        with closing(self._connection()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS original_v10_heads (
                  stream TEXT NOT NULL,
                  generation INTEGER NOT NULL,
                  head TEXT NOT NULL,
                  predecessor TEXT NOT NULL,
                  checkpoint TEXT NOT NULL,
                  PRIMARY KEY (stream,generation)
                )
            """)
        if self._db.is_symlink() or stat.S_IMODE(self._db.stat().st_mode)!=0o600:
            _deny()

    def _connection(self):
        if self._owner!=os.getpid() or self._db.is_symlink():
            _deny()
        # Created with 0600 from process umask; enforce on every open.
        if self._db.exists():
            st=self._db.lstat()
            if (
                not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1
            ):
                _deny()
        else:
            old_umask=os.umask(0o077)
            try:
                # sqlite3.connect() creates 0600 when process umask is 077.
                return self._open_db()
            finally:
                os.umask(old_umask)
        return self._open_db()

    def _open_db(self):
        db=sqlite3.connect(str(self._db),timeout=2,
                           isolation_level=None,check_same_thread=False)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=2000")
        return db

    @staticmethod
    def _latest(db,stream:str)->tuple[int,str|None,str]:
        if type(stream) is not str or _HEX.fullmatch(stream) is None:
            _deny()
        last_gen=0
        last_head=None
        last_check=_head(stream,0,None,_ZERO)
        rows=db.execute(
            "SELECT generation,head,predecessor,checkpoint "
            "FROM original_v10_heads WHERE stream=? ORDER BY generation",
            (stream,),
        ).fetchall()
        if len(rows)>_MAX_GENERATIONS:
            _deny()
        for generation,head,previous,checkpoint in rows:
            if (
                type(generation) is not int
                or generation!=last_gen+1
                or type(head) is not str
                or type(previous) is not str
                or type(checkpoint) is not str
                or not hmac.compare_digest(previous,last_check)
                or not hmac.compare_digest(
                    checkpoint,_head(stream,generation,head,previous)
                )
            ):
                _deny()
            last_gen,last_head,last_check=generation,head,checkpoint
        return last_gen,last_head,last_check

    def _attest(self,stream:str,nonce:str,latest:tuple)->dict[str,Any]:
        if type(nonce) is not str or _HEX.fullmatch(nonce) is None:
            _deny()
        generation,head,checkpoint=latest
        body={
            "kind":_KIND,"stream":stream,"nonce":nonce,
            "generation":generation,"head":head,
            "checkpoint":checkpoint,
        }
        return {
            "receipt":body,
            "signature":self._signer.sign(_bytes(body)).hex(),
        }

    def read(self,*,stream:str,nonce:str)->dict[str,Any]:
        with closing(self._connection()) as db:
            latest=self._latest(db,stream)
        return self._attest(stream,nonce,latest)

    def advance(
        self,*,stream:str,nonce:str,expected_generation:int,
        expected_head:str|None,expected_checkpoint:str,
        next_generation:int,next_head:str,
    )->dict[str,Any]:
        if (
            type(expected_generation) is not int
            or type(next_generation) is not int
            or next_generation!=expected_generation+1
            or type(expected_checkpoint) is not str
            or _HEX.fullmatch(expected_checkpoint) is None
            or type(next_head) is not str or _HEX.fullmatch(next_head) is None
            or type(nonce) is not str or _HEX.fullmatch(nonce) is None
        ):
            _deny()
        db=self._connection()
        try:
            db.execute("BEGIN IMMEDIATE")
            gen,head,checkpoint=self._latest(db,stream)
            if (
                gen!=expected_generation or head!=expected_head
                or not hmac.compare_digest(checkpoint,expected_checkpoint)
            ):
                _deny()
            new_check=_head(stream,next_generation,next_head,checkpoint)
            db.execute(
                "INSERT INTO original_v10_heads VALUES (?,?,?,?,?)",
                (stream,next_generation,next_head,checkpoint,new_check),
            )
            db.execute("COMMIT")
            # Must sign only after durable COMMIT. A dropped response
            # never authorizes client-side replay.
            return self._attest(stream,nonce,
                                (next_generation,next_head,new_check))
        except BaseException:
            try: db.execute("ROLLBACK")
            except sqlite3.Error: pass
            _deny()
        finally:
            db.close()


class _HTTPSHandler(BaseHTTPRequestHandler):
    server_version="Postmaster-v10-independent-head-preprod"
    protocol_version="HTTP/1.1"

    def log_message(self,*_args):
        # No client token, stream ID, address or message contents in logs.
        return

    def _response(self,code:int,body:dict|None=None):
        data=_bytes(body) if body is not None else b"{}"
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(data)))
        if self.server.private_network:
            self.close_connection=True
            self.send_header("Connection","close")
        self.end_headers()
        self.wfile.write(data)

    def handle_expect_100(self):
        if self.server.private_network:
            self._response(417)
            return False
        return super().handle_expect_100()

    def _authorized(self)->bool:
        if self.server.private_network and (
            len(self.headers.get_all("Authorization",[]))!=1
            or self.headers.get_all("Transfer-Encoding",[])
            or len(self.headers.get_all("Content-Length",[]))>1
            or (self.command=="GET" and self.headers.get("Content-Length","0")!="0")
        ):
            return False
        header=self.headers.get("Authorization","")
        expected="Bearer "+self.server.operator_token
        return (
            type(header) is str and len(header)==len(expected)
            and hmac.compare_digest(header,expected)
        )

    def do_GET(self):
        if not self._authorized():
            self._response(401);return
        try:
            uri=urlsplit(self.path)
            q=parse_qs(uri.query,strict_parsing=True)
            if (
                uri.path!="/v1/head" or
                set(q)!={"stream","nonce"} or
                any(len(x)!=1 for x in q.values())
            ):
                _deny()
            self.server.require_stream(q["stream"][0])
            out=self.server.authority.read(
                stream=q["stream"][0],nonce=q["nonce"][0],
            )
            self._response(200,out)
        except BaseException:
            self._response(400)

    def do_POST(self):
        if not self._authorized():
            self._response(401);return
        try:
            if self.path!="/v1/advance":
                _deny()
            raw_size=self.headers.get("Content-Length","")
            if not raw_size.isascii() or not raw_size.isdecimal():
                _deny()
            size=int(raw_size)
            if not 1<=size<=1024:
                _deny()
            raw=self.rfile.read(size)
            value=_strict(raw)
            if set(value)!={
                "stream","nonce","expected_generation","expected_head",
                "expected_checkpoint","next_generation","next_head",
            }:
                _deny()
            self.server.require_stream(value["stream"])
            out=self.server.authority.advance(**value)
            self._response(200,out)
        except BaseException:
            # Constant generic refusal, not an "already sent" answer.
            self._response(409)


class V10RemoteMonotonicHTTPServer(ThreadingHTTPServer):
    """Preproduction TLS server; test localhost is not an off-host deploy."""

    daemon_threads=True
    allow_reuse_address=False

    def __init__(
        self,*,authority:V10RemoteMonotonicAuthority,
        tls:ssl.SSLContext,operator_token:str,
        bind_host:str="127.0.0.1",
        bind_port:int=0,
        allowed_stream:str|None=None,
        explicit_private_network_preproduction:bool=False,
    ):
        private=explicit_private_network_preproduction is True
        if (
            type(explicit_private_network_preproduction) is not bool
            or type(bind_port) is not int
            or (private and (not _private_ipv4(bind_host) or not 1024<=bind_port<=65535
                or type(allowed_stream) is not str or _HEX.fullmatch(allowed_stream) is None))
            or (not private and (bind_host!="127.0.0.1" or bind_port!=0 or allowed_stream is not None))
        ):
            _deny()
        if (
            not isinstance(authority,V10RemoteMonotonicAuthority)
            or not isinstance(tls,ssl.SSLContext)
            or tls.protocol!=ssl.PROTOCOL_TLS_SERVER
            or type(operator_token) is not str
            or not hmac.compare_digest(operator_token,authority._token)
            or (private and tls.minimum_version!=ssl.TLSVersion.TLSv1_3)
        ):
            _deny()
        super().__init__((bind_host,bind_port),_HTTPSHandler,bind_and_activate=False)
        self.allowed_stream=allowed_stream
        self.authority=authority
        self.operator_token=operator_token
        self.private_network=private
        self._tls=tls
        self._slots=threading.BoundedSemaphore(_PRIVATE_MAX_CONNECTIONS)
        if private:
            # No TLS handshake on the accepting thread. A bounded worker
            # owns each accepted socket; restart may reclaim the same port
            # (not SO_REUSEPORT, never a second active listener).
            self.allow_reuse_address=True
            self.request_queue_size=_PRIVATE_MAX_CONNECTIONS
        try:
            self.server_bind()
            if not private:
                self.socket=tls.wrap_socket(self.socket,server_side=True)
            self.server_activate()
        except BaseException:
            self.server_close()
            _deny()


    def process_request(self,request,client_address):
        if not self.private_network:
            return super().process_request(request,client_address)
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,client_address)
        except BaseException:
            self._slots.release()
            raise

    @staticmethod
    def _expire(sock):
        # Interrupt only this socket, even during slow trickled headers.
        # This is not a transaction rollback or permission to replay CAS.
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def process_request_thread(self,request,client_address):
        if not self.private_network:
            return super().process_request_thread(request,client_address)
        conn=request
        deadline=None
        try:
            request.settimeout(_PRIVATE_IDLE_SECONDS)
            conn=self._tls.wrap_socket(request,server_side=True,
                                       do_handshake_on_connect=False)
            deadline=threading.Timer(_PRIVATE_CONNECTION_SECONDS,self._expire,args=(conn,))
            deadline.daemon=True
            deadline.start()
            conn.do_handshake()
            self.finish_request(conn,client_address)
        except Exception:
            # No raw traceback, address, headers or token at network edge.
            pass
        finally:
            if deadline is not None:
                deadline.cancel()
            try:
                self.shutdown_request(conn)
            finally:
                self._slots.release()

    def handle_error(self,request,client_address):
        if not self.private_network:
            super().handle_error(request,client_address)

    def require_stream(self,stream):
        if self.allowed_stream is not None and (
            type(stream) is not str or not hmac.compare_digest(stream,self.allowed_stream)
        ):
            _deny()


__all__=(
    "V10RemoteMonotonicAuthority","V10RemoteMonotonicHTTPServer",
    "V10RemoteHeadAuthorityDenied",
)
