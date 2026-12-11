"""v10 typed, persistent system configuration registry (not a process env editor).

The legacy environment is an input, never a destination. Core and plugins must
register settings before administrators can override them. Deployment identity,
paths, credentials and security boundaries are not mutable through this registry.
No v9 runtime imports this module automatically.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3

from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .system_environment_inventory_v10 import discover_runtime_environment_names


class SettingsError(ValueError):
    """Invalid or unauthorized setting mutation."""


class SettingsConflict(SettingsError):
    """The settings revision has changed since the administrator loaded it."""


@dataclass(frozen=True)
class SettingSpec:
    key: str
    default: str
    kind: str = "str"                 # str, bool, int, float
    minimum: int | float | None = None
    maximum: int | float | None = None
    mode: str = "restart"             # hot, restart, bootstrap
    group: str = "System"
    secret: bool = False
    review_required: bool = False

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,127}", self.key):
            raise SettingsError("invalid setting name")
        if self.kind not in {"str", "bool", "int", "float"}:
            raise SettingsError("invalid setting kind")
        if self.mode not in {"hot", "restart", "bootstrap"}:
            raise SettingsError("invalid setting lifecycle")


def _specs() -> dict[str, SettingSpec]:
    entries = [
        SettingSpec("FILE_STORE_MAX_BYTES", "1048576", "int", 1, 2**45, "hot", "File Store"),
        SettingSpec("FILE_STORE_MAX_TOTAL_BYTES", "104857600", "int", 1, 2**50, "hot", "File Store"),
        SettingSpec("FILE_STORE_MAX_FILES", "1000", "int", 1, 10_000_000, "hot", "File Store"),
        SettingSpec("FILE_STORE_TEXT_MAX_CHARS", "200000", "int", 1, 2_000_000, "hot", "File Store"),
        SettingSpec("FILE_STORE_REMOTE_TIMEOUT_SECONDS", "30", "int", 1, 1800, "restart", "File Store"),
        SettingSpec("FILE_STORE_REMOTE_MAX_REDIRECTS", "3", "int", 0, 10, "restart", "File Store"),
        SettingSpec("FILE_STORE_REMOTE_MAX_BATCH_FILES", "20", "int", 1, 1000, "restart", "File Store"),
        SettingSpec("MAX_MESSAGE_BYTES", "5242880", "int", 1024, 2**32, "restart", "Mail"),
        SettingSpec("MAX_ATTACHMENT_BYTES", "10485760", "int", 1, 2**32, "restart", "Mail"),
        SettingSpec("MAX_ATTACHMENT_MESSAGE_BYTES", "26214400", "int", 1, 2**32, "restart", "Mail"),
        SettingSpec("ATTACHMENT_READ_MAX_CHARS", "200000", "int", 1, 10_000_000, "restart", "Mail"),
        SettingSpec("SEARCH_CANDIDATE_LIMIT", "500", "int", 1, 100_000, "restart", "Mail"),
        SettingSpec("CONTACT_HISTORY_LIMIT", "500", "int", 1, 100_000, "restart", "Mail"),
        SettingSpec("SAVE_SENT_COPY", "true", "bool", mode="restart", group="Mail"),
        SettingSpec("ALLOW_PREVIOUS_SENT_RECIPIENTS", "true", "bool",
                    mode="restart", group="Mail", review_required=True),
        SettingSpec("SCHEDULER_POLL_SECONDS", "15", "int", 1, 3600, "restart", "Scheduler"),
        SettingSpec("CONTEXT_CHUNK_CHARS", "1200", "int", 128, 1_000_000, "restart", "Knowledge"),
        SettingSpec("CONTEXT_CHUNK_OVERLAP", "160", "int", 0, 999_999, "restart", "Knowledge"),
        SettingSpec("CONTEXT_SEMANTIC_ENABLED", "true", "bool", mode="restart", group="Knowledge"),
        SettingSpec("CONTEXT_MODEL_AUTO_PREPARE", "true", "bool", mode="restart", group="Knowledge"),
        SettingSpec("CONTEXT_MODEL_AUTO_DOWNLOAD", "true", "bool", mode="restart", group="Knowledge"),
        SettingSpec("CONTEXT_MODEL_SOURCE_FALLBACK", "true", "bool", mode="restart", group="Knowledge"),
        SettingSpec("CONTEXT_AUTO_INDEX_ON_SEARCH", "true", "bool", mode="restart", group="Knowledge"),
        SettingSpec("CONTEXT_AUTO_INDEX_LIMIT", "10000", "int", 1, 1_000_000, "restart", "Knowledge"),
        SettingSpec("CONTEXT_MODEL_DIMS", "128", "int", 1, 4096, "restart", "Knowledge"),
        *[SettingSpec(k, v, "float", 0.0, 1.0, "restart", "Knowledge") for k, v in (
            ("CONTEXT_SEMANTIC_WEIGHT", "0.60"),
            ("CONTEXT_LEXICAL_WEIGHT", "0.25"),
            ("CONTEXT_PRIORITY_WEIGHT", "0.10"),
            ("CONTEXT_SCOPE_WEIGHT", "0.05"),
        )],
    ]
    # Bootstrap keys are still shown in the catalog with their origin and
    # restart/admission policy, but their values cannot be changed here.
    bootstrap = (
        "TZ", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
        "POSTMASTER_REPO", "POSTMASTER_VERSION", "POSTMASTER_REF",
        "POSTMASTER_CHECK_UPDATES_ON_START", "POSTMASTER_FORCE_REFRESH",
        "POSTMASTER_RUNTIME_CONTROL_PATH", "MCP_HOST", "MCP_PORT",
        "PUBLIC_MCP_HOST", "PUBLIC_EMAIL_BASE_URL",
        "FILE_STORE_DB_PATH", "FILE_STORE_ROOT", "SCHEDULER_DB_PATH",
        "RECIPIENT_POLICY_DB_PATH", "MAIL_ACCOUNTS_DB_PATH",
        "MAIL_ACCOUNTS_KEY_PATH", "EMAIL_ANALYTICS_DB_PATH",
        "EMAIL_ANALYTICS_KEY_PATH", "CONTEXT_DB_PATH", "CONTEXT_MODEL_PATH",
        "CONTEXT_MODEL_URL", "CONTEXT_MODEL_SHA256", "CONTEXT_MODEL_ID",
        "CONTEXT_MODEL_SOURCE_ID", "CONTEXT_MODEL_SOURCE_REVISION",
        "DEFAULT_OWNER_ID", "DEFAULT_OWNER_NAME",
        "ENABLE_SEND", "SEND_RECIPIENT_ALLOWLIST", "ALLOW_AUTOMATIC_EMAIL_JOBS",
        "MAIL_EMAIL", "IMAP_HOST", "IMAP_PORT", "SMTP_HOST", "SMTP_PORT",
        "SMTP_STARTTLS", "INBOX_MAILBOX", "SENT_MAILBOX", "DRAFT_MAILBOX",
        "JUNK_MAILBOX", "POSTMASTER_SETTINGS_DB_PATH",
    )
    secrets = {"MAIL_PASSWORD", "IMAP_PASSWORD", "SMTP_PASSWORD"}
    # A model URL, allowlist, host, account name or path can encode private
    # credentials or infrastructure details. Default-deny display for ALL
    # bootstrap values except these explicitly reviewed harmless scalars.
    safe_bootstrap_display = {
        "TZ", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "MCP_PORT",
        "IMAP_PORT", "SMTP_PORT", "SMTP_STARTTLS",
        "POSTMASTER_CHECK_UPDATES_ON_START", "POSTMASTER_FORCE_REFRESH",
    }
    entries.extend(SettingSpec(k, "", mode="bootstrap", group="Deployment",
                               secret=k not in safe_bootstrap_display)
                   for k in (*bootstrap, *sorted(secrets)))
    return {entry.key: entry for entry in entries}


CORE_SETTINGS = _specs()


def _normalize(spec: SettingSpec, raw: Any) -> str:
    if spec.kind == "bool":
        if isinstance(raw, bool):
            return "true" if raw else "false"
        v = str(raw).strip().lower()
        if v not in {"true", "false", "1", "0"}:
            raise SettingsError(f"{spec.key}: expected true/false")
        return "true" if v in {"true", "1"} else "false"
    if spec.kind == "int":
        if isinstance(raw, bool) or not re.fullmatch(r"[+-]?[0-9]+", str(raw).strip()):
            raise SettingsError(f"{spec.key}: expected integer")
        value = int(raw)
    elif spec.kind == "float":
        try:
            value = float(raw)
        except (ValueError, TypeError) as exc:
            raise SettingsError(f"{spec.key}: expected decimal") from exc
        if not -float("inf") < value < float("inf"):
            raise SettingsError(f"{spec.key}: non-finite value")
    else:
        text = str(raw)
        if len(text) > 4096 or "\x00" in text or "\n" in text or "\r" in text:
            raise SettingsError(f"{spec.key}: invalid text value")
        return text
    if spec.minimum is not None and value < spec.minimum:
        raise SettingsError(f"{spec.key}: below minimum {spec.minimum}")
    if spec.maximum is not None and value > spec.maximum:
        raise SettingsError(f"{spec.key}: above maximum {spec.maximum}")
    return str(value) if spec.kind == "int" else format(value, ".15g")


class SystemSettingsV10:
    """SQLite-backed v10 overrides with compare-and-swap and append-only audit.

    Each read resolves DEFAULT < ENVIRONMENT < ADMIN OVERRIDE. Secrets/boot
    identity stay outside the override store. Writable plugin settings require
    explicit trusted registration, not a prefix match against os.environ.
    """

    def __init__(
        self,
        db_path: str | None = None,
        *,
        environment: Mapping[str, str] | None = None,
        specs: Mapping[str, SettingSpec] | None = None,
    ):
        self.db_path = str(db_path or os.environ.get(
            "POSTMASTER_SETTINGS_DB_PATH", "/data/postmaster-system-settings-v10.db"
        ))
        self.environment = dict(os.environ if environment is None else environment)
        self.specs = dict(CORE_SETTINGS if specs is None else specs)
        # Discover additional v10 Core literals without importing guest code,
        # enumerating live process variables or revealing their values. Until
        # reviewed by a maintainer each discovered key is immutable + redacted.
        for key in discover_runtime_environment_names(Path(__file__).parent):
            if key not in self.specs:
                self.specs[key] = SettingSpec(
                    key, "", mode="bootstrap",
                    group="Additional runtime variables (protected)",
                    secret=True,
                )
        self._lock = threading.RLock()
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def register(self, spec: SettingSpec) -> None:
        with self._lock:
            if spec.key in self.specs:
                raise SettingsError("setting already registered")
            if not spec.key.startswith("PLUGIN_"):
                raise SettingsError("extension settings must use PLUGIN_ namespace")
            self.specs[spec.key] = spec

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30, factory=OwnedSQLiteConnection)
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS system_setting_overrides (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS system_setting_meta (
                    id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO system_setting_meta(id, revision) VALUES (1,0);
                CREATE TABLE IF NOT EXISTS system_setting_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    revision INTEGER NOT NULL, created_at TEXT NOT NULL,
                    actor TEXT NOT NULL, action TEXT NOT NULL, key TEXT NOT NULL,
                    previous_source TEXT NOT NULL, new_source TEXT NOT NULL,
                    value_sha256 TEXT NOT NULL DEFAULT ''
                );
            """)
            columns = {row[1] for row in db.execute(
                "PRAGMA table_info(system_setting_audit)"
            )}
            if "value_sha256" not in columns:
                # Earlier, unreleased v10 candidate databases are upgraded
                # additively. Historical rows with no digest remain explicitly
                # unverifiable at offline cutover until independently reviewed.
                db.execute(
                    "ALTER TABLE system_setting_audit "
                    "ADD COLUMN value_sha256 TEXT NOT NULL DEFAULT ''"
                )

    def revision(self) -> int:
        with self._conn() as db:
            return int(db.execute("SELECT revision FROM system_setting_meta WHERE id=1").fetchone()[0])

    def _stored(self, db: sqlite3.Connection, key: str) -> str | None:
        row = db.execute("SELECT value FROM system_setting_overrides WHERE key=?", (key,)).fetchone()
        return str(row[0]) if row else None

    def resolve(self, key: str) -> dict[str, Any]:
        if key not in self.specs:
            raise SettingsError("unregistered setting")
        spec = self.specs[key]
        with self._conn() as db:
            override = self._stored(db, key)
        if spec.mode == "bootstrap":
            override = None
        raw = override if override is not None else self.environment.get(key, spec.default)
        source = "webgui" if override is not None else (
            "environment" if key in self.environment else "default"
        )
        # Legacy deployments may contain invalid values; report them instead
        # of silently normalizing or writing back any existing environment.
        try:
            value = _normalize(spec, raw) if raw != "" else ""
            valid = True
        except SettingsError:
            value, valid = "", False
        return {
            "key": key, "group": spec.group, "kind": spec.kind,
            "mode": spec.mode, "source": source, "valid": valid,
            "value": None if spec.secret else value,
            "configured": bool(raw) if spec.secret else None,
            "editable": spec.mode != "bootstrap" and not spec.secret,
            "restart_required": override is not None and spec.mode != "hot",
            "review_required": spec.review_required,
        }

    def get(self, key: str) -> str:
        row = self.resolve(key)
        if row["value"] is None:
            raise SettingsError("secret setting cannot be read from configuration")
        if not row["valid"]:
            raise SettingsError(f"{key}: effective value is invalid")
        return str(row["value"])

    def catalog(self) -> dict[str, Any]:
        return {"revision": self.revision(), "settings": [
            self.resolve(key) for key in sorted(self.specs, key=lambda x: (
                self.specs[x].group, x
            ))
        ]}

    def restart_overrides(self) -> dict[str, str]:
        """Safe source for the future native v10 Core restart orchestrator.

        Never mutates os.environ, never includes secrets, bootstrap identity,
        plugin namespace, or hot settings. The trusted v10 supervisor may pass
        this immutable snapshot to the new Core subprocess when restarting.
        """
        with self._conn() as db:
            rows = db.execute(
                "SELECT key,value FROM system_setting_overrides ORDER BY key"
            ).fetchall()
        staged: dict[str, str] = {}
        for row in rows:
            key = str(row["key"])
            spec = CORE_SETTINGS.get(key)
            if (spec is None or spec.mode != "restart" or spec.secret
                    or self.specs.get(key) != spec):
                continue
            staged[key] = _normalize(spec, row["value"])
        return staged

    def startup_environment(self, environment: Mapping[str, str]) -> dict[str, str]:
        """Return a NEW copy for an explicitly authorized v10 Core child.

        No in-process mutation; caller must use it during controlled startup
        before consumer imports. Hot File Store settings use direct registry
        reads instead. A bad persisted override aborts startup rather than
        silently applying a partial or unsafe environment.
        """
        candidate = dict(environment)
        candidate.update(self.restart_overrides())
        return candidate

    def update(self, changes: Mapping[str, Any], *, actor: str,
               expected_revision: int, reviewed: bool = False) -> int:
        actor = str(actor or "").strip()
        if not actor or len(actor) > 200:
            raise SettingsError("authenticated administrator identity required")
        if not changes:
            raise SettingsError("no setting changes supplied")
        clean: dict[str, str] = {}
        for key, raw in changes.items():
            spec = self.specs.get(str(key))
            if spec is None or spec.mode == "bootstrap" or spec.secret:
                raise SettingsError("setting is unknown or not administratively mutable")
            if spec.review_required and not reviewed:
                raise SettingsError(f"{key}: requires explicit security review")
            clean[key] = _normalize(spec, raw)
        with self._lock, self._conn() as db:
            db.execute("BEGIN IMMEDIATE")
            actual = int(db.execute("SELECT revision FROM system_setting_meta WHERE id=1").fetchone()[0])
            if actual != expected_revision:
                raise SettingsConflict("settings changed in another session; reload before saving")
            previous = {key: self._stored(db, key) for key in clean}
            if all(previous[k] == v for k, v in clean.items()):
                return actual
            now = datetime.now(timezone.utc).isoformat()
            revision = actual + 1
            for key, value in clean.items():
                db.execute("""INSERT INTO system_setting_overrides(key,value,updated_at)
                    VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET
                    value=excluded.value,updated_at=excluded.updated_at""",
                    (key, value, now))
                db.execute("""INSERT INTO system_setting_audit
                    (revision,created_at,actor,action,key,previous_source,new_source,value_sha256)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (revision, now, actor, "set", key,
                     "webgui" if previous[key] is not None else
                     ("environment" if key in self.environment else "default"), "webgui",
                     hashlib.sha256(value.encode("utf-8")).hexdigest()))
            db.execute("UPDATE system_setting_meta SET revision=? WHERE id=1", (revision,))
            return revision

    def reset(self, keys: list[str], *, actor: str, expected_revision: int) -> int:
        actor = str(actor or "").strip()
        if not actor or len(actor) > 200:
            raise SettingsError("authenticated administrator identity required")
        if not keys:
            raise SettingsError("explicit setting keys required")
        if any(key not in self.specs or self.specs[key].mode == "bootstrap"
               for key in keys):
            raise SettingsError("unknown or bootstrap setting")
        with self._lock, self._conn() as db:
            db.execute("BEGIN IMMEDIATE")
            actual = int(db.execute("SELECT revision FROM system_setting_meta WHERE id=1").fetchone()[0])
            if actual != expected_revision:
                raise SettingsConflict("settings changed in another session; reload before resetting")
            changed = [key for key in dict.fromkeys(keys) if self._stored(db, key) is not None]
            if not changed:
                return actual
            now = datetime.now(timezone.utc).isoformat()
            revision = actual + 1
            for key in changed:
                db.execute("DELETE FROM system_setting_overrides WHERE key=?", (key,))
                db.execute("""INSERT INTO system_setting_audit
                    (revision,created_at,actor,action,key,previous_source,new_source,value_sha256)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (revision, now, actor, "reset", key, "webgui",
                     "environment" if key in self.environment else "default", ""))
            db.execute("UPDATE system_setting_meta SET revision=? WHERE id=1", (revision,))
            return revision

    def audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._conn() as db:
            return [dict(row) for row in db.execute(
                """SELECT revision,created_at,actor,action,key,previous_source,new_source
                FROM system_setting_audit ORDER BY id DESC LIMIT ?""",
                (max(1, min(int(limit), 500)),),
            )]
