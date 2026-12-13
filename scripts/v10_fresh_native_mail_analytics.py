"""Real first-party MailAccountStore+EmailAnalyticsStore in a ZERO-v9 fresh Core.

Original native SQLite schema and real Fernet/analytics keys, not v9-shaped
fixtures. Only new private encrypted EMPTY stores. No provider, IMAP, SMTP,
public tracker, legacy environment import, account write, or delivery writes.

This is SOURCE-FREE persistence plumbing; owner-authorized account
provisioning and provider/analytics services remain separately gated.
Never an MCP/HTTP/plugin endpoint, runtime CLI or production deployment.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import closing
import fcntl
import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import stat

from cryptography.fernet import Fernet

from postmaster.account_store import MailAccountStore
from postmaster.email_analytics import EmailAnalyticsStore

_DB=("mail_accounts.db","email_analytics.db")
_KEYS=("mail_accounts.key","email_analytics.key")
_ALLOWED=_DB+_KEYS
_MAX_DB=512*1024*1024


class V10FreshNativeMailAnalyticsDenied(PermissionError):
    """Fixed redacted no-provider, no-legacy, no-secret disclosure."""


def _deny()->None:
    raise V10FreshNativeMailAnalyticsDenied(
        "source-free first-party encrypted mail and analytics Core denied"
    )


def _owner_dir(root:Path)->None:
    try:
        s=root.lstat()
        if (
            not root.is_absolute() or root.is_symlink()
            or root.resolve(strict=True)!=root
            or not stat.S_ISDIR(s.st_mode)
            or s.st_uid!=os.geteuid()
            or stat.S_IMODE(s.st_mode)!=0o700
        ):
            _deny()
    except (OSError,ValueError,TypeError):
        _deny()


def _pinned_private_file(path:Path,*,db:bool)->bytes:
    fd=-1
    try:
        _owner_dir(path.parent)
        before=path.lstat()
        if (
            path.is_symlink() or path.resolve(strict=True)!=path
            or not stat.S_ISREG(before.st_mode)
            or before.st_uid!=os.geteuid() or before.st_nlink!=1
            or stat.S_IMODE(before.st_mode)!=0o600
            or (not 512<=before.st_size<=_MAX_DB if db else
                (before.st_size!=(45 if path.name=="mail_accounts.key" else 32)))
        ):
            _deny()
        fd=os.open(
            path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,
        )
        opened=os.fstat(fd)
        fields=lambda s:(
            s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,
            s.st_size,s.st_mtime_ns,s.st_ctime_ns,
        )
        if fields(before)!=fields(opened):
            _deny()
        if db:
            if os.read(fd,16)!=b"SQLite format 3\x00":
                _deny()
            result=b""
        else:
            result=b""
            while len(result)<=64:
                block=os.read(fd,65-len(result))
                if not block:
                    break
                result+=block
            if len(result)!=before.st_size:
                _deny()
            if path.name=="mail_accounts.key":
                if not result.endswith(b"\n"):
                    _deny()
                try:
                    Fernet(result[:-1])
                except Exception:
                    _deny()
        if fields(os.fstat(fd))!=fields(before) or fields(path.lstat())!=fields(before):
            _deny()
        return result
    except (OSError,ValueError,TypeError):
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


def _new_or_existing(path:Path,*,data:bytes|None)->None:
    """Exclusive first creation. Strict existing mode before any original SQL."""
    fd=-1
    try:
        _owner_dir(path.parent)
        try:
            fd=os.open(
                path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                0o600,
            )
        except FileExistsError:
            if data is None:
                _pinned_private_file(path,db=True)
            else:
                _pinned_private_file(path,db=False)
            return
        with os.fdopen(fd,"wb") as stream:
            fd=-1
            if data is not None:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            else:
                stream.flush()
                os.fsync(stream.fileno())
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except (OSError,ValueError,TypeError):
        _deny()
    finally:
        if fd>=0:
            os.close(fd)


class _FreshOriginalAccountStore(MailAccountStore):
    """Original first-party encrypted store, no inherited v7 auto-import."""

    def _load_or_create_key(self)->bytes:
        raw=_pinned_private_file(Path(self.key_path),db=False)
        # Pin the actual in-memory original Fernet key at construction.
        # Another syntactically valid 0600 key cannot silently replace
        # it while the Core is serving authenticated MCP requests.
        self._fresh_original_key_sha256=hashlib.sha256(raw).digest()
        return raw.strip()

    def _migrate_legacy_env(self)->None:
        # Legacy single-account env migration would grant source-v9
        # credential authority to a genuinely new v10 deployment.
        with closing(self._connect(read_only=True)) as db:
            if (
                db.execute("SELECT COUNT(*) FROM mail_accounts").fetchone()[0]!=0
                or db.execute(
                    "SELECT COUNT(*) FROM mail_accounts_meta "
                    "WHERE key='legacy_env_import'"
                ).fetchone()[0]!=0
            ):
                _deny()

    def _connect(self,*,read_only:bool=False):
        db=super()._connect(read_only=read_only)
        try:
            if not read_only:
                db.execute("PRAGMA synchronous=FULL")
                if db.execute("PRAGMA synchronous").fetchone()[0]!=2:
                    _deny()
            return db
        except BaseException:
            db.close()
            raise

    def save_account(self,*args,**kwargs): _deny()
    def delete_account(self,*args,**kwargs): _deny()
    def set_default(self,*args,**kwargs): _deny()
    def set_amp_state(self,*args,**kwargs): _deny()
    def settings(self,*args,**kwargs): _deny()


class _FreshOriginalAnalyticsStore(EmailAnalyticsStore):
    """Original analytics tables/secret with all remote tracking disabled."""

    def _load_key(self)->bytes:
        raw=_pinned_private_file(Path(self.key_path),db=False)
        self._fresh_original_key_sha256=hashlib.sha256(raw).digest()
        return raw

    def _connect(self,*,read_only:bool=False):
        db=super()._connect(read_only=read_only)
        try:
            if not read_only:
                db.execute("PRAGMA synchronous=FULL")
                if db.execute("PRAGMA synchronous").fetchone()[0]!=2:
                    _deny()
            return db
        except BaseException:
            db.close()
            raise

    def create_campaign(self,*args,**kwargs): _deny()
    def create_delivery(self,*args,**kwargs): _deny()
    def mark_sent(self,*args,**kwargs): _deny()
    def render_for_recipient(self,*args,**kwargs): _deny()
    def record_open(self,*args,**kwargs): _deny()
    def record_inline_image_open(self,*args,**kwargs): _deny()
    def record_amp_view(self,*args,**kwargs): _deny()


@dataclass(frozen=True)
class FreshNativeMailAnalytics:
    accounts:MailAccountStore
    analytics:EmailAnalyticsStore
    private_root:Path
    owner_pid:int
    production_ready:bool=False
    public_tracking_allowed:bool=False
    smtp_imap_transport_allowed:bool=False
    old_v9_credentials_imported:bool=False

    def audit_empty_source_free_by_host(self)->dict[str,object]:
        if (
            os.getpid()!=self.owner_pid or os.geteuid()!=65532
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or type(self.accounts) is not _FreshOriginalAccountStore
            or type(self.analytics) is not _FreshOriginalAnalyticsStore
            or self.accounts.db_path!=str(self.private_root/"mail_accounts.db")
            or self.accounts.key_path!=str(self.private_root/"mail_accounts.key")
            or self.analytics.db_path!=str(self.private_root/"email_analytics.db")
            or self.analytics.key_path!=str(self.private_root/"email_analytics.key")
            or any((self.private_root/n).is_symlink() for n in _ALLOWED)
        ):
            _deny()
        _owner_dir(self.private_root)
        for name in _DB:
            _pinned_private_file(self.private_root/name,db=True)
        account_key=_pinned_private_file(
            self.private_root/"mail_accounts.key",db=False,
        )
        analytics_key=_pinned_private_file(
            self.private_root/"email_analytics.key",db=False,
        )
        if (
            not hmac.compare_digest(
                hashlib.sha256(account_key).digest(),
                self.accounts._fresh_original_key_sha256,
            )
            or not hmac.compare_digest(
                hashlib.sha256(analytics_key).digest(),
                self.analytics._fresh_original_key_sha256,
            )
            or not hmac.compare_digest(
                analytics_key,self.analytics._fingerprint_key,
            )
        ):
            _deny()
        try:
            with closing(self.accounts._connect(read_only=True)) as db:
                if (
                    db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                    or db.execute("SELECT COUNT(*) FROM mail_accounts").fetchone()[0]!=0
                    or db.execute(
                        "SELECT COUNT(*) FROM mail_accounts_meta "
                        "WHERE key='legacy_env_import'"
                    ).fetchone()[0]!=0
                ):
                    _deny()
            with closing(self.analytics._connect(read_only=True)) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
                for table in (
                    "tracking_campaigns","tracking_deliveries","tracking_opens",
                ):
                    if db.execute(
                        "SELECT COUNT(*) FROM "+table
                    ).fetchone()[0]!=0:
                        _deny()
        except (sqlite3.Error,OSError,ValueError,TypeError):
            _deny()
        return {
            "actual_first_party_encrypted_MailAccountStore_bound":True,
            "actual_first_party_EmailAnalyticsStore_bound":True,
            "original_v9_mail_accounts_or_credentials_imported":False,
            "real_IMAP_SMTP_provider_or_public_tracking_started":False,
            "native_email_accounts":0,
            "native_email_campaigns":0,
            "native_email_deliveries":0,
            "native_email_tracking_events":0,
            "owner_provisioning_not_yet_authorized":True,
            "production_ready":False,
        }


def assemble_fresh_first_party_mail_analytics_by_host(
    *,private_root:Path,exclusive_host_root_fd:int,
    explicit_development_opt_in:bool=False,
)->FreshNativeMailAnalytics:
    """One trusted fresh source-free host, before any provider account exists."""
    try:
        if (
            explicit_development_opt_in is not True
            or os.name!="posix" or os.geteuid()!=65532
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.path.exists("/data") or os.path.exists("/var/run/docker.sock")
            or any(os.getenv(k) for k in (
                "MAIL_EMAIL","MAIL_PASSWORD","IMAP_HOST","SMTP_HOST",
                "PUBLIC_EMAIL_BASE_URL",
            ))
            or not isinstance(private_root,Path)
            or private_root!=private_root.resolve(strict=True)
            or type(exclusive_host_root_fd) is not int
            or exclusive_host_root_fd<0
        ):
            _deny()
        _owner_dir(private_root)
        current=private_root.lstat()
        locked=os.fstat(exclusive_host_root_fd)
        if (
            (current.st_dev,current.st_ino)!=(locked.st_dev,locked.st_ino)
            or fcntl.flock(exclusive_host_root_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
               is not None
        ):
            _deny()
        _new_or_existing(
            private_root/"mail_accounts.key",
            data=Fernet.generate_key()+b"\n",
        )
        _new_or_existing(
            private_root/"email_analytics.key",
            data=os.urandom(32),
        )
        for name in _DB:
            path=private_root/name
            if not path.exists():
                _new_or_existing(path,data=None)
            elif path.is_symlink():
                _deny()
        result=FreshNativeMailAnalytics(
            accounts=_FreshOriginalAccountStore(
                db_path=str(private_root/"mail_accounts.db"),
                key_path=str(private_root/"mail_accounts.key"),
            ),
            analytics=_FreshOriginalAnalyticsStore(
                db_path=str(private_root/"email_analytics.db"),
                key_path=str(private_root/"email_analytics.key"),
            ),
            private_root=private_root,
            owner_pid=os.getpid(),
        )
        result.audit_empty_source_free_by_host()
        return result
    except BaseException:
        _deny()


__all__=(
    "FreshNativeMailAnalytics","V10FreshNativeMailAnalyticsDenied",
    "assemble_fresh_first_party_mail_analytics_by_host",
)
