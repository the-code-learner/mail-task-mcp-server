"""Actual immutable v9 mailbox/analytics first-party HOST read models on staged v10 DATA.

No global singleton or legacy mutating constructor is invoked. First-party
read APIs operate on the original verified eight-DB staged source, with
immutable/query_only SQLite and per-request physical inode/byte checks.
There is NO mail-facing MCP tool, guest WebGUI/tenant authorization, IMAP,
SMTP, beacon or asynchronous synchronizer. Preproduction only.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import os
import sqlite3
import stat
import threading
from typing import Any
from urllib.parse import quote

from postmaster.mailbox_cache_v963 import MailboxCacheStore
from postmaster.email_analytics import EmailAnalyticsStore
from postmaster.sqlite_owned_connection_v10 import OwnedSQLiteConnection
from v10_original_stage_sqlite_core_mount import (
    OriginalV10MountedEightSQLiteSource, _identity,
)


class V10OriginalMigratedReadModelDenied(RuntimeError):
    """Fixed redacted refusal: never include mail, token, DB or host path."""


def _deny() -> None:
    raise V10OriginalMigratedReadModelDenied(
        "original migrated Core mailbox and analytics read-only service denied"
    )


class _OriginalPhysicalReadModel:
    """Same-PID, same mount, real inode + full bytes, no SQLite/WAL writers."""

    def __init__(
        self, mount: OriginalV10MountedEightSQLiteSource, name: str,
        *, explicit_development_opt_in: bool = False,
    ) -> None:
        if (
            explicit_development_opt_in is not True
            or not isinstance(mount, OriginalV10MountedEightSQLiteSource)
            or not mount.open or os.name != "posix" or os.geteuid() == 0
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or os.getpid() != mount._owner_pid
            or name not in ("mailbox_cache", "analytics", "scheduler", "mail_accounts", "contacts", "tracking_approvals")
        ):
            _deny()
        try:
            if mount.audit_by_core()["actual_migrated_sqlite_connections_open"] != 8:
                _deny()
            self._mount = mount
            self._item = mount._stores[name]
            self._pid = os.getpid()
            self.db_path = str(self._item.path)
            self.check()
        except BaseException:
            _deny()

    def check(self) -> None:
        item = self._item
        try:
            if (
                os.getpid() != self._pid or not self._mount.open
                or self._mount._stores.get(item.name) is not item
                or not item.path.is_relative_to(self._mount._stage / "data")
                or _identity(item.path) != item.identity
                or any(
                    item.path.with_name(item.path.name + suffix).exists()
                    or item.path.with_name(item.path.name + suffix).is_symlink()
                    for suffix in ("-wal", "-shm", "-journal")
                )
            ):
                _deny()
            pinned = os.fstat(item.fd)
            if (
                (pinned.st_dev, pinned.st_ino) !=
                (item.identity[0], item.identity[1])
                or pinned.st_nlink != 1
            ):
                _deny()
            fd = os.open(item.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                first = os.fstat(fd)
                if (
                    not stat.S_ISREG(first.st_mode)
                    or (first.st_dev, first.st_ino) !=
                    (item.identity[0], item.identity[1])
                ):
                    _deny()
                sha = hashlib.sha256()
                while chunk := os.read(fd, 1024 * 1024):
                    sha.update(chunk)
                if (
                    not hmac.compare_digest(sha.hexdigest(), item.physical_sha256)
                    or (
                        os.fstat(fd).st_dev, os.fstat(fd).st_ino,
                        os.fstat(fd).st_size, os.fstat(fd).st_ctime_ns,
                        os.fstat(fd).st_mtime_ns, os.fstat(fd).st_nlink,
                    ) != (
                        first.st_dev, first.st_ino, first.st_size,
                        first.st_ctime_ns, first.st_mtime_ns, first.st_nlink,
                    )
                    or _identity(item.path) != item.identity
                ):
                    _deny()
            finally:
                os.close(fd)
            # Mounted SQLite connections belong to their creation thread.
            # HTTP/MCP readiness runs in asyncio.to_thread: never execute
            # SQL on the original pinned eight same-thread connections here.
            # Check every source's physical FD/path/sidecar, then open a NEW
            # immutable query-only SQLite handle in the current thread.
            stores = self._mount._stores
            if len(stores) != 8 or os.getpid() != self._mount._owner_pid:
                _deny()
            for pinned_item in stores.values():
                if (
                    _identity(pinned_item.path) != pinned_item.identity
                    or (
                        os.fstat(pinned_item.fd).st_dev,
                        os.fstat(pinned_item.fd).st_ino,
                        os.fstat(pinned_item.fd).st_nlink,
                    ) != (
                        pinned_item.identity[0], pinned_item.identity[1], 1,
                    )
                    or any(
                        pinned_item.path.with_name(pinned_item.path.name + suffix).exists()
                        or pinned_item.path.with_name(pinned_item.path.name + suffix).is_symlink()
                        for suffix in ("-wal", "-shm", "-journal")
                    )
                ):
                    _deny()
        except BaseException:
            _deny()

    def connect_readonly(self) -> sqlite3.Connection:
        self.check()
        db = None
        try:
            uri = "file:" + quote(self.db_path, safe="/") + "?mode=ro&immutable=1"
            db = sqlite3.connect(
                uri, uri=True, timeout=5, factory=OwnedSQLiteConnection,
            )
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            if db.execute("PRAGMA query_only").fetchone()[0] != 1:
                _deny()
            self.check()
            return db
        except BaseException:
            if db is not None:
                db.close()
            _deny()


class OriginalV10MigratedReadOnlyMailboxCacheStore(MailboxCacheStore):
    """Actual original mailbox SQL reader, never starts IMAP/sync/schema init."""

    def __init__(self, source: _OriginalPhysicalReadModel) -> None:
        if not isinstance(source, _OriginalPhysicalReadModel) or source._item.name != "mailbox_cache":
            _deny()
        self._source = source
        self.db_path = source.db_path
        self._lock = threading.RLock()

    def _connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        if read_only is not True:
            _deny()
        return self._source.connect_readonly()

    def _init_db(self, *args, **kwargs): _deny()
    def replace_mailboxes(self, *args, **kwargs): _deny()
    def reset_mailbox(self, *args, **kwargs): _deny()
    def delete_missing_uids(self, *args, **kwargs): _deny()
    def evict_message(self, *args, **kwargs): _deny()
    def upsert_header(self, *args, **kwargs): _deny()
    def update_flags(self, *args, **kwargs): _deny()
    def finish_sync(self, *args, **kwargs): _deny()
    def mark_sync_error(self, *args, **kwargs): _deny()
    def store_body(self, *args, **kwargs): _deny()
    def put_resource(self, *args, **kwargs): _deny()


class OriginalV10MigratedReadOnlyEmailAnalyticsStore(EmailAnalyticsStore):
    """Original tracking rows, no key creation, link issuance or open beacon."""

    def __init__(self, source: _OriginalPhysicalReadModel) -> None:
        if not isinstance(source, _OriginalPhysicalReadModel) or source._item.name != "analytics":
            _deny()
        self._source = source
        self.db_path = source.db_path
        self.key_path = None
        self._fingerprint_key = None

    def _connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        if read_only is not True:
            _deny()
        return self._source.connect_readonly()

    def _init_db(self, *args, **kwargs): _deny()
    def _load_key(self, *args, **kwargs): _deny()
    def create_campaign(self, *args, **kwargs): _deny()
    def create_delivery(self, *args, **kwargs): _deny()
    def mark_sent(self, *args, **kwargs): _deny()
    def render_for_recipient(self, *args, **kwargs): _deny()
    def _record_delivery_event(self, *args, **kwargs): _deny()
    def record_open(self, *args, **kwargs): _deny()
    def record_inline_image_open(self, *args, **kwargs): _deny()
    def record_amp_view(self, *args, **kwargs): _deny()
    def validate_public_base_url(self, *args, **kwargs): _deny()
    def tracking_pixel_url(self, *args, **kwargs): _deny()
    def amp_status_url(self, *args, **kwargs): _deny()
    def get_delivery(self, *args, **kwargs): _deny()
    def get_delivery_by_tracking_token(self, *args, **kwargs): _deny()
    def get_delivery_by_amp_token(self, *args, **kwargs): _deny()

    def status(self) -> dict[str, Any]:
        # Original v9 status exposes a physical db_path and requires public
        # tracking host configuration; neither belongs in a readiness receipt.
        with closing(self._connect(read_only=True)) as db:
            campaigns = db.execute("SELECT COUNT(*) FROM tracking_campaigns").fetchone()[0]
            deliveries = db.execute("SELECT COUNT(*) FROM tracking_deliveries").fetchone()[0]
            opens = db.execute("SELECT COUNT(*) FROM tracking_opens").fetchone()[0]
        return {
            "ok": True, "campaigns": campaigns, "deliveries": deliveries,
            "open_events": opens, "read_only": True, "production_ready": False,
        }


@dataclass(frozen=True)
class OriginalV10MigratedMailAndTrackingBinding:
    mailbox_cache: OriginalV10MigratedReadOnlyMailboxCacheStore
    analytics: OriginalV10MigratedReadOnlyEmailAnalyticsStore
    _mount: OriginalV10MountedEightSQLiteSource
    signed_owner_mailbox_tools_enabled: bool = False
    smtp_or_imap_network_enabled: bool = False
    tracking_beacons_enabled: bool = False
    production_ready: bool = False

    def verify_by_host(self) -> dict[str, Any]:
        # Only counts; no account IDs, subjects, tokens or paths.
        try:
            if (
                self.mailbox_cache._source._mount is not self._mount
                or self.analytics._source._mount is not self._mount
            ):
                _deny()
            self.mailbox_cache._source.check()
            self.analytics._source.check()
            with closing(self.mailbox_cache._connect(read_only=True)) as db:
                cached = db.execute(
                    "SELECT COUNT(*) FROM mailbox_cache_messages"
                ).fetchone()[0]
                folders = db.execute(
                    "SELECT COUNT(*) FROM mailbox_cache_mailboxes"
                ).fetchone()[0]
            tracking = self.analytics.status()
            self.mailbox_cache._source.check()
            self.analytics._source.check()
            if any(type(n) is not int or n < 0 for n in (
                cached, folders, tracking["campaigns"],
                tracking["deliveries"], tracking["open_events"],
            )):
                _deny()
            return {
                "kind": "postmaster.v10.preproduction.original-migrated-mailbox-analytics-readonly.v1",
                "actual_first_party_original_mailbox_cache": True,
                "actual_first_party_original_analytics": True,
                "cached_mailbox_messages": cached,
                "cached_mailbox_folders": folders,
                "original_tracking_campaigns": tracking["campaigns"],
                "original_tracking_deliveries": tracking["deliveries"],
                "original_tracking_open_events": tracking["open_events"],
                "application_mailbox_http_or_mcp_routes_enabled": False,
                "production_ready": False,
                "smtp_or_imap_network_enabled": False,
                "tracking_beacons_enabled": False,
            }
        except BaseException:
            _deny()


def bind_original_migrated_mailbox_and_analytics_to_core(
    *, mount: OriginalV10MountedEightSQLiteSource,
    explicit_development_opt_in: bool = False,
) -> OriginalV10MigratedMailAndTrackingBinding:
    """Host-only first-party services over the exact private eight-DB stage."""
    try:
        cache = _OriginalPhysicalReadModel(
            mount, "mailbox_cache",
            explicit_development_opt_in=explicit_development_opt_in,
        )
        tracking = _OriginalPhysicalReadModel(
            mount, "analytics",
            explicit_development_opt_in=explicit_development_opt_in,
        )
        result = OriginalV10MigratedMailAndTrackingBinding(
            mailbox_cache=OriginalV10MigratedReadOnlyMailboxCacheStore(cache),
            analytics=OriginalV10MigratedReadOnlyEmailAnalyticsStore(tracking),
            _mount=mount,
        )
        result.verify_by_host()
        return result
    except BaseException:
        _deny()
