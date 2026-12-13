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
from urllib.parse import quote

from cryptography.fernet import Fernet

from postmaster.account_store import MailAccountStore
from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.delivery_reliability import ReliabilityStore
from postmaster.mailbox_cache_v963 import MailboxCacheStore
from postmaster.contacts_v984 import ContactBook
from postmaster.tracking_policy_v984 import TrackingApprovalStore
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection
from postmaster.plugin_access_jwt_v10 import CoreAccessSessionBridge
from v10_fresh_signed_owner_dormant_accounts import (
    SignedFreshDormantAccountEnrollment,
)

_DB=(
    "mail_accounts.db","email_analytics.db",
    "mailbox_cache.db","contacts.db","tracking_approvals.db",
)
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
                db.execute(
                    "SELECT COUNT(*) FROM mail_accounts_meta "
                    "WHERE key='legacy_env_import'"
                ).fetchone()[0]!=0
            ):
                _deny()
            # A signed v10 owner may have previously enrolled DISABLED
            # first-party credentials after a clean signed generation.
            # Their complete same-WAL HMAC/tenant audit runs before the
            # Core ASGI opens; never treat them as v7 environment state.
            if db.execute(
                "SELECT COUNT(*) FROM mail_accounts WHERE enabled!=0"
            ).fetchone()[0]!=0:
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

    def list_accounts(self,*args,**kwargs):
        # The original v9 API is INSTANCE-GLOBAL, without tenant ACL.
        # It may only be used to see a genuinely empty NEW installation;
        # after a signed owner enrolls, the sole permitted list endpoint
        # is the JWT-scoped enrollment.list_own() path.
        with closing(self._connect(read_only=True)) as db:
            if db.execute(
                "SELECT COUNT(*) FROM mail_accounts"
            ).fetchone()[0]!=0:
                _deny()
        return super().list_accounts(*args,**kwargs)

    def resolve_id(self,*args,**kwargs): _deny()
    def get_account(self,*args,**kwargs): _deny()
    def _dec(self,*args,**kwargs): _deny()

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


class _FreshOriginalReliabilityStore(ReliabilityStore):
    """Actual original ninth service shares analytics SQLite, NEVER transport.

    Original schema still enforces the real suppressions, attempts,
    bounce/conversation and delivery-state columns. New source-free
    install has ZERO historical rows, no SMTP, retries or DSN ingest.
    """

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

    def record_attempt(self,*args,**kwargs): _deny()
    def suppress(self,*args,**kwargs): _deny()
    def unsuppress(self,*args,**kwargs): _deny()
    def record_bounce(self,*args,**kwargs): _deny()
    def correlate_delivery(self,*args,**kwargs): _deny()
    def process_inbound(self,*args,**kwargs): _deny()


class _FreshOriginalMailboxCacheStore(MailboxCacheStore):
    """Real original v9.6.3 header/body/resource schema, no IMAP synchronizer."""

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

    def replace_mailboxes(self,*args,**kwargs): _deny()
    def reset_mailbox(self,*args,**kwargs): _deny()
    def delete_missing_uids(self,*args,**kwargs): _deny()
    def evict_message(self,*args,**kwargs): _deny()
    def upsert_header(self,*args,**kwargs): _deny()
    def update_flags(self,*args,**kwargs): _deny()
    def finish_sync(self,*args,**kwargs): _deny()
    def mark_sync_error(self,*args,**kwargs): _deny()
    def store_body(self,*args,**kwargs): _deny()
    def put_resource(self,*args,**kwargs): _deny()


class _FreshOriginalContactBook(ContactBook):
    """Real original v9.8.4 saved/ignored contacts; zero legacy identity."""

    def _conn(self,*,read_only:bool=False):
        db=super()._conn(read_only=read_only)
        try:
            if not read_only:
                db.execute("PRAGMA synchronous=FULL")
                if db.execute("PRAGMA synchronous").fetchone()[0]!=2:
                    _deny()
            return db
        except BaseException:
            db.close()
            raise

    def save(self,*args,**kwargs): _deny()
    def set_ignored(self,*args,**kwargs): _deny()


class _FreshOriginalTrackingApprovals(TrackingApprovalStore):
    """Real original v9.9 one-use approvals; never issue or consume tokens."""

    def _connect(self):
        # The original store retains SQLite's isolation_level=None with
        # explicit BEGIN IMMEDIATE/COMMIT/ROLLBACK. For fresh-only schema
        # initialization, preserve that behavior and guarantee FD close.
        db=sqlite3.connect(
            self.db_path,timeout=10.0,isolation_level=None,
            factory=OwnedSQLiteConnection,
        )
        try:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            if (
                db.execute("PRAGMA journal_mode").fetchone()[0].lower()!="wal"
                or db.execute("PRAGMA synchronous").fetchone()[0]!=2
            ):
                _deny()
            return db
        except BaseException:
            db.close()
            raise

    def create(self,*args,**kwargs): _deny()
    def consume(self,*args,**kwargs): _deny()


def _read_only_original_tracking_approvals(path:Path):
    """Never use the original write-capable TrackingApprovalStore._connect."""
    uri="file:"+quote(str(path),safe="/")+"?mode=ro"
    db=sqlite3.connect(
        uri,uri=True,timeout=5,factory=OwnedSQLiteConnection,
    )
    try:
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA foreign_keys=ON")
        if db.execute("PRAGMA query_only").fetchone()[0]!=1:
            _deny()
        return db
    except BaseException:
        db.close()
        raise


@dataclass(frozen=True)
class FreshNativeMailAnalytics:
    accounts:MailAccountStore
    analytics:EmailAnalyticsStore
    reliability:ReliabilityStore
    mailbox:MailboxCacheStore
    contacts:ContactBook
    tracking_approvals:TrackingApprovalStore
    enrollment:SignedFreshDormantAccountEnrollment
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
            or type(self.reliability) is not _FreshOriginalReliabilityStore
            or self.reliability.db_path!=str(
                self.private_root/"email_analytics.db"
            )
            or self.reliability.db_path!=self.analytics.db_path
            or type(self.mailbox) is not _FreshOriginalMailboxCacheStore
            or type(self.contacts) is not _FreshOriginalContactBook
            or type(self.tracking_approvals) is not _FreshOriginalTrackingApprovals
            or not isinstance(self.enrollment,SignedFreshDormantAccountEnrollment)
            or self.enrollment._accounts is not self.accounts
            or self.mailbox.db_path!=str(self.private_root/"mailbox_cache.db")
            or self.contacts.db_path!=str(self.private_root/"contacts.db")
            or self.tracking_approvals.db_path!=str(
                self.private_root/"tracking_approvals.db"
            )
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
            signed_enrolled=self.enrollment.audit_by_host()
            with closing(self.accounts._connect(read_only=True)) as db:
                if (
                    db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                    or db.execute("SELECT COUNT(*) FROM mail_accounts").fetchone()[0]
                       !=signed_enrolled["signed_original_owner_dormant_accounts"]
                    or db.execute(
                        "SELECT COUNT(*) FROM mail_accounts_meta "
                        "WHERE key='legacy_env_import'"
                    ).fetchone()[0]!=0
                    or signed_enrolled[
                        "every_account_owner_tenant_bound_same_WAL_HMAC"
                    ] is not True
                    or signed_enrolled[
                        "every_account_disabled_without_SMTP_or_IMAP"
                    ] is not True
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
            with closing(self.reliability._connect(read_only=True)) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
                tables={
                    str(row[0]) for row in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
                required={
                    "delivery_attempts","recipient_suppressions",
                    "suppression_events","conversation_events",
                    "tracking_deliveries",
                }
                if not required<=tables:
                    _deny()
                for table in sorted(required):
                    if db.execute(
                        "SELECT COUNT(*) FROM "+table
                    ).fetchone()[0]!=0:
                        _deny()
                delivered={
                    str(row[1]) for row in db.execute(
                        "PRAGMA table_info(tracking_deliveries)"
                    )
                }
                if not set(ReliabilityStore.DELIVERY_COLUMNS)<=delivered:
                    _deny()
            with closing(self.mailbox._connect(read_only=True)) as db:
                if db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok":
                    _deny()
                for table in (
                    "mailbox_cache_state","mailbox_cache_mailboxes",
                    "mailbox_cache_messages","mailbox_cache_remote_resources",
                ):
                    if db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]!=0:
                        _deny()
            with closing(self.contacts._conn(read_only=True)) as db:
                if (
                    db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                    or db.execute(
                        "SELECT COUNT(*) FROM contacts_v984"
                    ).fetchone()[0]!=0
                ):
                    _deny()
            with closing(_read_only_original_tracking_approvals(
                self.private_root/"tracking_approvals.db",
            )) as db:
                if (
                    db.execute("PRAGMA quick_check(1)").fetchone()[0]!="ok"
                    or db.execute(
                        "SELECT COUNT(*) FROM tracking_disable_approvals"
                    ).fetchone()[0]!=0
                ):
                    _deny()
        except (sqlite3.Error,OSError,ValueError,TypeError):
            _deny()
        return {
            "original_first_party_eight_native_store_schemas_bound":True,
            "original_first_party_ninth_ReliabilityStore_shares_analytics_SQLite":True,
            "native_delivery_reliability_attempts":0,
            "native_recipient_suppressions":0,
            "native_bounce_and_conversation_events":0,
            "native_legacy_SMTP_retry_or_transport_authorized":False,
            "actual_first_party_MailboxCacheStore_bound":True,
            "actual_first_party_ContactBook_bound":True,
            "actual_first_party_TrackingApprovalStore_bound":True,
            "native_email_cached_mailboxes":0,
            "native_email_cached_messages":0,
            "native_contacts":0,
            "native_tracking_approvals":0,
            "original_v9_reliability_mail_or_network_started":False,
            "actual_first_party_encrypted_MailAccountStore_bound":True,
            "actual_first_party_EmailAnalyticsStore_bound":True,
            "original_v9_mail_accounts_or_credentials_imported":False,
            "real_IMAP_SMTP_provider_or_public_tracking_started":False,
            "native_email_accounts":signed_enrolled[
                "signed_original_owner_dormant_accounts"
            ],
            "fresh_signed_owner_dormant_only":True,
            "fresh_signed_owner_accounts_approved_without_transport":True,
            "native_email_campaigns":0,
            "native_email_deliveries":0,
            "native_email_tracking_events":0,
            "owner_provisioning_not_yet_authorized":True,
            "production_ready":False,
        }


def assemble_fresh_first_party_mail_analytics_by_host(
    *,private_root:Path,exclusive_host_root_fd:int,
    access_bridge:CoreAccessSessionBridge,
    original_mail_owner_hmac_key:bytes,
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
                "PUBLIC_EMAIL_BASE_URL","MAILBOX_CACHE_DB_PATH",
                "POSTMASTER_MCP_PENDING_APPROVAL_DB_PATH",
            ))
            or not isinstance(private_root,Path)
            or private_root!=private_root.resolve(strict=True)
            or type(exclusive_host_root_fd) is not int
            or exclusive_host_root_fd<0
            or not isinstance(access_bridge,CoreAccessSessionBridge)
            or type(original_mail_owner_hmac_key) is not bytes
            or len(original_mail_owner_hmac_key)!=32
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
        account_store=_FreshOriginalAccountStore(
            db_path=str(private_root/"mail_accounts.db"),
            key_path=str(private_root/"mail_accounts.key"),
        )
        enrollment=SignedFreshDormantAccountEnrollment(
            accounts=account_store,access_bridge=access_bridge,
            original_host_hmac_key=original_mail_owner_hmac_key,
        )
        result=FreshNativeMailAnalytics(
            accounts=account_store,
            enrollment=enrollment,
            analytics=_FreshOriginalAnalyticsStore(
                db_path=str(private_root/"email_analytics.db"),
                key_path=str(private_root/"email_analytics.key"),
            ),
            reliability=_FreshOriginalReliabilityStore(
                db_path=str(private_root/"email_analytics.db"),
            ),
            mailbox=_FreshOriginalMailboxCacheStore(
                db_path=str(private_root/"mailbox_cache.db"),
            ),
            contacts=_FreshOriginalContactBook(
                db_path=str(private_root/"contacts.db"),
            ),
            tracking_approvals=_FreshOriginalTrackingApprovals(
                db_path=str(private_root/"tracking_approvals.db"),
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
