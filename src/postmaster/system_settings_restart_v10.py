"""Host-only v10 restart admission. Never imported by v9 or callable from MCP.

NO process launch, live data access, os.environ mutation or Docker action.
The trusted future supervisor must spawn synchronously inside the gate and
independently manage health, release fences and rollback.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from types import MappingProxyType
from typing import Iterator, Mapping

from .system_settings_v10 import CORE_SETTINGS, SettingsError, SystemSettingsV10, _normalize

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_SHA = re.compile(r"[a-f0-9]{64}\Z")


class RestartAdmissionDenied(RuntimeError):
    """No child start is authorized by the staged settings state."""


@dataclass(frozen=True)
class RestartTicketV10:
    """An opaque, private-HMAC ticket containing no configuration values."""
    instance_id: str
    revision: int
    expires_at: int
    nonce: str
    restart_keys: tuple[str, ...]
    proof: str


def _host_environment(source: Mapping[str, str]) -> dict[str, str]:
    if not isinstance(source, Mapping) or len(source) > 1024:
        raise RestartAdmissionDenied("invalid host environment")
    result = {}
    total = 0
    for name, value in source.items():
        if (
            type(name) is not str or len(name) > 256 or not _ENV_NAME.fullmatch(name)
            or type(value) is not str or "\x00" in value
        ):
            raise RestartAdmissionDenied("invalid host environment entry")
        size = len(value.encode("utf-8"))
        total += len(name) + size
        if size > 65536 or total > 4 * 1024 * 1024:
            raise RestartAdmissionDenied("host environment limit exceeded")
        result[name] = value
    return result


class SystemSettingsRestartGateV10:
    """Bind settings and original environment to a short, single-use admission."""

    def __init__(
        self, *, registry: SystemSettingsV10, host_key: bytes, instance_id: str,
    ) -> None:
        if (
            not isinstance(registry, SystemSettingsV10)
            or type(host_key) is not bytes or len(host_key) < 32
            or type(instance_id) is not str or not _ID.fullmatch(instance_id)
        ):
            raise TypeError("independent v10 host key, instance and registry required")
        self._registry = registry
        self._key = host_key
        self._instance_id = instance_id
        with closing(registry._conn()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS system_setting_restart_admissions (
                    nonce_sha256 TEXT PRIMARY KEY, instance_id TEXT NOT NULL,
                    settings_revision INTEGER NOT NULL, admitted_at INTEGER NOT NULL
                )
            """)

    @staticmethod
    def _snapshot(
        db: sqlite3.Connection, registry: SystemSettingsV10,
        base: Mapping[str, str],
    ) -> tuple[int, dict[str, str], dict[str, str]]:
        meta = db.execute("SELECT id,revision FROM system_setting_meta ORDER BY id").fetchall()
        if (
            len(meta) != 1 or meta[0][0] != 1 or type(meta[0][1]) is not int
            or meta[0][1] < 0
        ):
            raise RestartAdmissionDenied("invalid system settings revision")
        revision = int(meta[0][1])
        overrides = {}
        for key, value in db.execute(
            "SELECT key,value FROM system_setting_overrides ORDER BY key"
        ):
            spec = CORE_SETTINGS.get(key)
            if (
                type(key) is not str or type(value) is not str
                or spec is None or spec.secret or spec.mode == "bootstrap"
                or registry.specs.get(key) != spec
            ):
                raise RestartAdmissionDenied("protected or unreviewed setting stored")
            try:
                if _normalize(spec, value) != value:
                    raise RestartAdmissionDenied("noncanonical stored setting")
            except SettingsError as exc:
                raise RestartAdmissionDenied("invalid stored setting") from exc
            overrides[key] = value

        # Replay every revision, not just the latest digest. Missing audit
        # records and unknown settings always reject the candidate.
        last_revision = 0
        previous_id = 0
        group_keys: set[str] = set()
        replay: dict[str, str] = {}
        for row in db.execute("""
            SELECT id,revision,actor,action,key,previous_source,
                   new_source,value_sha256 FROM system_setting_audit ORDER BY id
        """):
            event_id, changed, actor, action, key, old, new, digest = tuple(row)
            spec = CORE_SETTINGS.get(key)
            if (
                type(event_id) is not int or event_id <= previous_id
                or type(changed) is not int or changed < 1 or changed > revision
                or changed not in {last_revision, last_revision + 1}
                or type(actor) is not str or not actor or len(actor) > 200
                or spec is None or spec.secret or spec.mode == "bootstrap"
                or registry.specs.get(key) != spec
                or old not in {"webgui", "default", "environment"}
                or new not in {"webgui", "default", "environment"}
                or action not in {"set", "reset"} or type(digest) is not str
            ):
                raise RestartAdmissionDenied("invalid settings audit history")
            if changed != last_revision:
                group_keys.clear()
            if key in group_keys:
                raise RestartAdmissionDenied("duplicate setting in audit revision")
            group_keys.add(key)
            if (old == "webgui") != (key in replay):
                raise RestartAdmissionDenied("audit source transition inconsistent")
            if action == "set":
                if new != "webgui" or not _SHA.fullmatch(digest):
                    raise RestartAdmissionDenied("invalid setting digest evidence")
                replay[key] = digest
            else:
                if old != "webgui" or new == "webgui" or digest != "":
                    raise RestartAdmissionDenied("invalid reset evidence")
                replay.pop(key)
            last_revision = changed
            previous_id = event_id
        if last_revision != revision:
            raise RestartAdmissionDenied("missing system settings audit revision")
        if replay != {
            key: hashlib.sha256(value.encode("utf-8")).hexdigest()
            for key, value in overrides.items()
        }:
            raise RestartAdmissionDenied("settings override and audit disagree")

        effective = {}
        for key, spec in CORE_SETTINGS.items():
            if spec.mode == "restart" and not spec.secret:
                try:
                    effective[key] = _normalize(
                        spec, overrides.get(key, base.get(key, spec.default))
                    )
                except SettingsError as exc:
                    raise RestartAdmissionDenied("invalid effective restart setting") from exc
        if int(effective["CONTEXT_CHUNK_OVERLAP"]) >= int(effective["CONTEXT_CHUNK_CHARS"]):
            raise RestartAdmissionDenied("context overlap exceeds chunk size")
        if int(effective["MAX_ATTACHMENT_BYTES"]) > int(effective["MAX_ATTACHMENT_MESSAGE_BYTES"]):
            raise RestartAdmissionDenied("attachment exceeds message envelope")
        total = sum(float(effective[key]) for key in (
            "CONTEXT_SEMANTIC_WEIGHT", "CONTEXT_LEXICAL_WEIGHT",
            "CONTEXT_PRIORITY_WEIGHT", "CONTEXT_SCOPE_WEIGHT",
        ))
        if abs(total - 1.0) > 0.000001:
            raise RestartAdmissionDenied("context ranking weights must total one")
        restart = {
            key: value for key, value in overrides.items()
            if CORE_SETTINGS[key].mode == "restart"
        }
        return revision, overrides, restart

    def _proof(
        self, revision: int, expiry: int, nonce: str, keys: tuple[str, ...],
        base: Mapping[str, str], overrides: Mapping[str, str],
    ) -> str:
        # Sensitive environment values exist ONLY in the private HMAC input,
        # never in a ticket or an offline-checkable unkeyed digest.
        payload = json.dumps({
            "domain": "postmaster-v10-settings-restart-v1",
            "instance": self._instance_id, "revision": revision,
            "expiry": expiry, "nonce": nonce, "keys": keys,
            "base": sorted(base.items()), "overrides": sorted(overrides.items()),
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def prepare(
        self, trusted_base_environment: Mapping[str, str], *, ttl_seconds: int = 120,
    ) -> RestartTicketV10:
        if type(ttl_seconds) is not int or not 5 <= ttl_seconds <= 600:
            raise RestartAdmissionDenied("invalid admission lifetime")
        base = _host_environment(trusted_base_environment)
        with closing(self._registry._conn()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            revision, overrides, restart = self._snapshot(db, self._registry, base)
        expiry = int(time.time()) + ttl_seconds
        nonce = secrets.token_hex(24)
        keys = tuple(sorted(restart))
        proof = self._proof(revision, expiry, nonce, keys, base, overrides)
        return RestartTicketV10(self._instance_id, revision, expiry, nonce, keys, proof)

    @contextmanager
    def admit(
        self, ticket: RestartTicketV10,
        trusted_base_environment: Mapping[str, str],
        *, authorized_by_host: bool = False,
    ) -> Iterator[Mapping[str, str]]:
        """Hold SQLite writer fence only during synchronous candidate spawn.

        Never hold the context for the subsequent health check or network IO.
        An exception from spawn does NOT consume the ticket. A successful
        handoff commits one nonce row and blocks ticket replay.
        """
        if authorized_by_host is not True:
            raise RestartAdmissionDenied("explicit trusted host approval required")
        if (
            type(ticket) is not RestartTicketV10
            or ticket.instance_id != self._instance_id
            or type(ticket.revision) is not int or ticket.revision < 0
            or type(ticket.expires_at) is not int
            or type(ticket.nonce) is not str
            or not re.fullmatch(r"[a-f0-9]{48}", ticket.nonce)
            or type(ticket.restart_keys) is not tuple
            or any(type(key) is not str for key in ticket.restart_keys)
            or type(ticket.proof) is not str or not _SHA.fullmatch(ticket.proof)
            or ticket.expires_at <= int(time.time())
        ):
            raise RestartAdmissionDenied("invalid or expired restart ticket")
        base = _host_environment(trusted_base_environment)
        with closing(self._registry._conn()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            revision, overrides, restart = self._snapshot(db, self._registry, base)
            if (
                revision != ticket.revision
                or tuple(sorted(restart)) != ticket.restart_keys
                or ticket.expires_at <= int(time.time())
                or not hmac.compare_digest(
                    ticket.proof, self._proof(
                        revision, ticket.expires_at, ticket.nonce,
                        ticket.restart_keys, base, overrides,
                    )
                )
            ):
                raise RestartAdmissionDenied("stale or modified restart admission")
            nonce_hash = hashlib.sha256(ticket.nonce.encode("ascii")).hexdigest()
            if db.execute(
                "SELECT 1 FROM system_setting_restart_admissions WHERE nonce_sha256=?",
                (nonce_hash,),
            ).fetchone():
                raise RestartAdmissionDenied("restart admission already consumed")
            child_environment = dict(base)
            child_environment.update(restart)
            yield MappingProxyType(child_environment)
            if ticket.expires_at <= int(time.time()):
                raise RestartAdmissionDenied("admission expired before spawn completion")
            db.execute("""
                INSERT INTO system_setting_restart_admissions
                (nonce_sha256,instance_id,settings_revision,admitted_at)
                VALUES (?,?,?,?)
            """, (nonce_hash, self._instance_id, revision, int(time.time())))


__all__ = ["RestartAdmissionDenied", "RestartTicketV10", "SystemSettingsRestartGateV10"]
