"""Native OSS v10 IMAP HEADER-only reader; explicit local host opt-in.

Nothing is fetched, decoded or rendered from message bodies. The old v9
MailAccountStore constructor is FORBIDDEN (it creates/migrates DBs and
keys). We read only the independently SHA-pinned staged original account
SQLite and original Fernet key; no original v9 directory is written.

Actual IMAP opens TLS1.2+ with hostname validation on a DNS-pinned
PUBLIC address matching one exact original configured host. No private
IP, loopback, rebinding DNS, plaintext/STARTTLS, arbitrary mailbox,
IMAP STORE, unseen body download, SMTP, links or tracking fetch.
This is LOCAL Core-only and not a remote MCP authorization endpoint.
"""
from __future__ import annotations

from email import policy as email_policy
from email.parser import BytesHeaderParser
import imaplib
import ipaddress
import os
import re
import socket
import ssl
import stat
from typing import Any,Callable

from cryptography.fernet import Fernet,InvalidToken

from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_migrated_read import (
    NativeV10MigratedReader,NativeV10MigratedReadDenied,
)

_HOST=re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}\Z"
)
_ACCOUNT=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_BOX=re.compile(r"[A-Za-z0-9_./-]{1,80}\Z")
_URI=re.compile(r"https?://[^\s<>]+",re.IGNORECASE)
_MAX_HEADERS=20
_MAX_HEADER_BYTES=32768


class NativeV10ImapHeaderDenied(PermissionError):
    """No approved private original IMAP read or safe response is available."""


def _safe_header(value:Any)->str:
    if value is None:
        return ""
    text=str(value)
    text=_URI.sub("[remote-link-hidden]",text)
    text=" ".join(
        text.replace("\r"," ").replace("\n"," ").replace("\x00"," ").split()
    )
    return text[:255]


def _pinned_imap_connection(host:str,port:int):
    """Do DNS once, deny ALL non-global addresses, pin TCP, verify SNI."""
    try:
        resolved=socket.getaddrinfo(
            host,port,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP,
        )
        ips=[]
        for info in resolved:
            ip=ipaddress.ip_address(info[4][0])
            if not ip.is_global:
                raise NativeV10ImapHeaderDenied(
                    "IMAP DNS resolution is not globally routable"
                )
            if str(ip) not in ips:
                ips.append(str(ip))
        if not ips or len(ips)>12:
            raise NativeV10ImapHeaderDenied("IMAP DNS result ambiguous")
    except (socket.gaierror,OSError,ValueError,IndexError) as exc:
        raise NativeV10ImapHeaderDenied(
            "IMAP host not safely resolvable"
        ) from exc
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.verify_mode=ssl.CERT_REQUIRED
    context.check_hostname=True

    class _PinnedVerifiedTLS(imaplib.IMAP4_SSL):
        def __init__(self):
            self._pinned_addr=ips[0]
            super().__init__(
                host=host,port=port,ssl_context=context,timeout=10,
            )

        def _create_socket(self,timeout):
            plain=socket.create_connection(
                (self._pinned_addr,self.port),timeout=10,
            )
            try:
                return self.ssl_context.wrap_socket(
                    plain,server_hostname=self.host,
                )
            except Exception:
                plain.close()
                raise
    return _PinnedVerifiedTLS()


class NativeV10ImapHeaderRead:
    """IMAP EXAMINE + BODY.PEEK headers, never a message/attachment body."""

    def __init__(
        self,*,reader:NativeV10MigratedReader,
        caller:TrustedCaller,operator_exact_host:str,
        transport_factory:Callable[[str,int],Any]|None=None,
    )->None:
        if (
            not isinstance(reader,NativeV10MigratedReader)
            or not isinstance(caller,TrustedCaller)
            or reader._caller!=caller
            or not isinstance(operator_exact_host,str)
            or operator_exact_host!=operator_exact_host.lower()
            or not _HOST.fullmatch(operator_exact_host)
            or (transport_factory is not None
                and not callable(transport_factory))
        ):
            raise NativeV10ImapHeaderDenied(
                "trusted local exact original IMAP host approval required"
            )
        reader._require_local_instance_mail_operator()
        self._reader=reader
        self._caller=caller
        self._host=operator_exact_host
        self._transport_factory=transport_factory or _pinned_imap_connection

    def _key(self)->Fernet:
        self._reader._check()
        p=self._reader._paths["accounts_key"]
        try:
            fd=os.open(str(p),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
            try:
                original=os.fstat(fd)
                if (
                    not stat.S_ISREG(original.st_mode)
                    or original.st_nlink!=1
                    or original.st_uid!=self._reader._evidence.runtime_uid
                    or stat.S_IMODE(original.st_mode)&0o077
                    or original.st_size not in (44,45)
                ):
                    raise NativeV10ImapHeaderDenied(
                        "original Fernet account key inode unsafe"
                    )
                content=os.read(fd,46)
            finally:
                os.close(fd)
        except OSError as exc:
            raise NativeV10ImapHeaderDenied(
                "original account key is absent or not private"
            ) from exc
        # Original v9 saves a 44-byte urlsafe-base64 Fernet key plus
        # exactly ONE LF. Do not silently strip any other key bytes.
        if len(content)==45 and content.endswith(b"\n"):
            content=content[:-1]
        if len(content)!=44:
            raise NativeV10ImapHeaderDenied(
                "original Fernet key length invalid"
            )
        try:
            return Fernet(content)
        except (ValueError,TypeError) as exc:
            raise NativeV10ImapHeaderDenied(
                "original Fernet key cannot be authenticated"
            ) from exc

    def _account(self,account_id:str)->dict:
        self._reader._require_local_instance_mail_operator()
        if not isinstance(account_id,str) or not _ACCOUNT.fullmatch(account_id):
            raise NativeV10ImapHeaderDenied("known original IMAP account required")
        with self._reader._database("accounts") as db:
            if db is None:
                raise NativeV10ImapHeaderDenied(
                    "original persisted IMAP account not present"
                )
            try:
                row=db.execute(
                    "SELECT id,enabled,imap_host,imap_port,imap_security,"
                    "imap_username,imap_password_enc,inbox_mailbox,"
                    "email_address "
                    "FROM mail_accounts WHERE id=?",
                    (account_id,),
                ).fetchone()
            except Exception as exc:
                raise NativeV10ImapHeaderDenied(
                    "original IMAP metadata schema unsupported"
                ) from exc
        if (
            row is None or row["enabled"]!=1
            or not isinstance(row["imap_host"],str)
            or row["imap_host"].lower()!=self._host
            or row["imap_host"]!=self._host
            or row["imap_security"]!="ssl"
            or type(row["imap_port"]) is not int
            or not 1<=row["imap_port"]<=65535
            or not isinstance(row["inbox_mailbox"],str)
            or not _BOX.fullmatch(row["inbox_mailbox"])
        ):
            raise NativeV10ImapHeaderDenied(
                "original IMAP host/strict TLS/mailbox not locally approved"
            )
        username=row["imap_username"] or row["email_address"]
        if (
            not isinstance(username,str) or not username
            or len(username)>255
            or any(ord(c)<32 or ord(c)==127 for c in username)
        ):
            raise NativeV10ImapHeaderDenied(
                "original IMAP username invalid"
            )
        token=row["imap_password_enc"]
        if not isinstance(token,str) or not 1<=len(token)<=8192:
            raise NativeV10ImapHeaderDenied(
                "original encrypted IMAP token invalid"
            )
        try:
            password=self._key().decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken,UnicodeError,TypeError,ValueError) as exc:
            raise NativeV10ImapHeaderDenied(
                "original account credentials cannot be decrypted"
            ) from exc
        if not password or len(password)>2048:
            raise NativeV10ImapHeaderDenied(
                "original IMAP credential length invalid"
            )
        return {
            "account_id":row["id"],
            "host":row["imap_host"],"port":row["imap_port"],
            "username":username,"password":password,
            "inbox":row["inbox_mailbox"],
        }

    @staticmethod
    def _response(status:Any,parts:Any)->None:
        if status!="OK" or not isinstance(parts,(list,tuple)):
            raise NativeV10ImapHeaderDenied(
                "original IMAP read-only operation failed"
            )

    def recent_headers(self,*,account_id:str,limit:int=10)->dict:
        self._reader._require_local_instance_mail_operator()
        if type(limit) is not int or not 1<=limit<=_MAX_HEADERS:
            raise NativeV10ImapHeaderDenied(
                "IMAP header page must be 1..20 messages"
            )
        original=self._account(account_id)
        # TLS credential is available only in the trusted local call;
        # never returned to MCP, logged, saved in the Core, or passed
        # into the other SMTP client from the old v9 runtime.
        try:
            conn=self._transport_factory(
                original["host"],original["port"],
            )
            try:
                status,items=conn.login(
                    original["username"],original["password"],
                )
                self._response(status,items)
                status,items=conn.select(
                    original["inbox"],readonly=True,
                )
                self._response(status,items)
                if len(items)!=1 or not isinstance(items[0],bytes):
                    raise NativeV10ImapHeaderDenied(
                        "untrusted IMAP mailbox size"
                    )
                try:
                    count=int(items[0])
                except (TypeError,ValueError) as exc:
                    raise NativeV10ImapHeaderDenied(
                        "invalid original IMAP EXISTS count"
                    ) from exc
                if count<0 or count>2**31:
                    raise NativeV10ImapHeaderDenied(
                        "unbounded IMAP message sequence number"
                    )
                entries=[]
                if count:
                    first=max(1,count-limit+1)
                    # No BODY[], RFC822, mark-seen or links. EXAMINE+
                    # PEEK is read-only even on real IMAP servers.
                    status,items=conn.fetch(
                        f"{first}:{count}",
                        "(UID BODY.PEEK[HEADER.FIELDS (FROM DATE SUBJECT MESSAGE-ID)])",
                    )
                    self._response(status,items)
                    total_bytes=0
                    seen=set()
                    for entry in items:
                        if not isinstance(entry,tuple):
                            continue
                        if len(entry)!=2 or not isinstance(entry[0],bytes) or not isinstance(entry[1],bytes):
                            raise NativeV10ImapHeaderDenied(
                                "unrecognized IMAP header frame"
                            )
                        meta,raw=entry
                        total_bytes+=len(meta)+len(raw)
                        if (
                            len(raw)>_MAX_HEADER_BYTES
                            or total_bytes>_MAX_HEADERS*_MAX_HEADER_BYTES
                            or len(entries)>=limit
                        ):
                            raise NativeV10ImapHeaderDenied(
                                "IMAP header data too large"
                            )
                        found=re.search(rb"\bUID[ ]+([0-9]{1,19})\b",meta)
                        if not found:
                            raise NativeV10ImapHeaderDenied(
                                "IMAP header missing immutable UID"
                            )
                        uid=int(found[1])
                        if uid<1 or uid in seen:
                            raise NativeV10ImapHeaderDenied(
                                "IMAP duplicate/invalid UID"
                            )
                        seen.add(uid)
                        header=BytesHeaderParser(
                            policy=email_policy.default,
                        ).parsebytes(raw)
                        entries.append({
                            "uid":str(uid),
                            "from":_safe_header(header.get("From")),
                            "subject":_safe_header(header.get("Subject")),
                            "date":_safe_header(header.get("Date")),
                            "message_id":_safe_header(header.get("Message-ID")),
                        })
                return {
                    "ok":True,"account_id":original["account_id"],
                    "mailbox":"INBOX" if original["inbox"].upper()=="INBOX"
                    else "configured-original-inbox",
                    "total_exists":count,"headers":entries,
                    "header_limit":limit,
                    "read_only_examine":True,
                    "body_peek_headers_only":True,
                    "no_message_body_or_remote_content_fetched":True,
                    "untrusted_header_urls_redacted":True,
                    "no_email_marked_seen_by_this_client":True,
                    "smtp_send_possible":False,
                    "live_cutover_authorized":False,
                }
            finally:
                try:
                    conn.logout()
                except Exception:
                    pass
        except NativeV10ImapHeaderDenied:
            raise
        except (imaplib.IMAP4.error,OSError,ssl.SSLError,ValueError,
                TypeError) as exc:
            raise NativeV10ImapHeaderDenied(
                "original IMAP TLS read-only request failed"
            ) from exc


__all__=[
    "NativeV10ImapHeaderRead","NativeV10ImapHeaderDenied",
]
