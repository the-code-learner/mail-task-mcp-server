"""v10 administrator-only System Settings WSGI surface.

Mount ONLY behind CoreSignedWitAccessGateway's signed Access JWT/session bridge.
No v9 route, public tool or unverified header grants access to this page.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from decimal import Decimal, InvalidOperation
from html import escape
from typing import Callable, Mapping
from urllib.parse import parse_qs

from .plugin_signed_wit_admin_console_v10 import AuthenticatedCoreAdmin
from .plugin_signed_wit_admin_flow_v10 import CoreSignedWitAdminReviewFlow
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .system_settings_v10 import SettingsError, SystemSettingsV10

_PATH = "/admin/v10/settings"
_UNIT_BYTES = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}
_BYTE_KEYS = frozenset({
    "FILE_STORE_MAX_BYTES", "FILE_STORE_MAX_TOTAL_BYTES",
    "MAX_MESSAGE_BYTES", "MAX_ATTACHMENT_BYTES", "MAX_ATTACHMENT_MESSAGE_BYTES",
})


class CoreSettingsAccessDenied(SurfaceDenied):
    pass


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _format_bytes(value: int) -> str:
    for unit, multiple in reversed(tuple(_UNIT_BYTES.items())):
        if value >= multiple and value % multiple == 0:
            return f"{value // multiple} {unit}"
    return f"{value} B"


class CoreSystemSettingsWSGI:
    """Trusted host-administrator registry editor, not general env mutation."""

    def __init__(
        self, *, store: SystemSettingsV10,
        admin_flow: CoreSignedWitAdminReviewFlow,
        trusted_identity: Callable[[Mapping], AuthenticatedCoreAdmin],
        allowed_origin: str,
        csrf_host_key: bytes,
        file_store_status: Callable[[], dict] | None = None,
        show_file_upload: bool = False,
    ):
        if (not isinstance(store, SystemSettingsV10)
            or not isinstance(admin_flow, CoreSignedWitAdminReviewFlow)
            or not callable(trusted_identity)
            or not isinstance(allowed_origin, str)
            or not allowed_origin.startswith("https://")
            or type(csrf_host_key) is not bytes or len(csrf_host_key) != 32
            or file_store_status is not None and not callable(file_store_status)):
            raise TypeError("paired Core admin authority, trusted identity, HTTPS and separate CSRF key required")
        self._store = store
        self._flow = admin_flow
        self._identity = trusted_identity
        self._origin = allowed_origin
        self._key = csrf_host_key
        self._file_status = file_store_status
        self._show_file_upload = show_file_upload is True

    def _csrf(self, auth: AuthenticatedCoreAdmin) -> str:
        context = json.dumps({
            "tenant": auth.caller.tenant_id,
            "actor": auth.caller.principal_id,
            "session": auth.session_id,
            "path": _PATH,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return hmac.new(
            self._key, b"postmaster.v10.system-settings.csrf.v1\0" + context,
            hashlib.sha256,
        ).hexdigest()

    def _read_post(self, env: Mapping, auth: AuthenticatedCoreAdmin) -> dict[str, str]:
        if (env.get("HTTP_ORIGIN") != self._origin
            or env.get("CONTENT_TYPE") != "application/x-www-form-urlencoded"):
            raise CoreSettingsAccessDenied("untrusted form origin or type")
        raw_length = str(env.get("CONTENT_LENGTH") or "0")
        if not raw_length.isdecimal() or not 1 <= int(raw_length) <= 8192:
            raise CoreSettingsAccessDenied("invalid form length")
        stream = env.get("wsgi.input")
        if not hasattr(stream, "read"):
            raise CoreSettingsAccessDenied("form body unavailable")
        raw = stream.read(int(raw_length) + 1)
        if not isinstance(raw, bytes) or len(raw) != int(raw_length):
            raise CoreSettingsAccessDenied("invalid form size")
        try:
            values = parse_qs(
                raw.decode("utf-8", errors="strict"), keep_blank_values=True,
                strict_parsing=True, max_num_fields=8,
            )
        except (UnicodeError, ValueError) as exc:
            raise CoreSettingsAccessDenied("invalid form encoding") from exc
        allowed = {"csrf", "action", "key", "value", "unit", "revision", "confirm", "review"}
        if (set(values) - allowed
            or any(len(v) != 1 for v in values.values())
            or not {"csrf", "action", "key", "revision"} <= set(values)):
            raise CoreSettingsAccessDenied("unrecognized or duplicated form field")
        fields = {k: v[0] for k, v in values.items()}
        if not hmac.compare_digest(fields["csrf"], self._csrf(auth)):
            raise CoreSettingsAccessDenied("expired or cross-session form")
        return fields

    @staticmethod
    def _normalize_value(fields: dict[str, str]) -> str:
        if fields["key"] not in _BYTE_KEYS:
            if "unit" in fields and fields["unit"] != "B":
                raise SettingsError("unit is not applicable to this setting")
            return fields.get("value", "")
        unit = fields.get("unit", "B")
        if unit not in _UNIT_BYTES:
            raise SettingsError("invalid size unit")
        try:
            size = Decimal(fields.get("value", "")) * _UNIT_BYTES[unit]
            if not size.is_finite() or size != size.to_integral_value():
                raise SettingsError("file limits require an exact whole number of bytes")
            return str(int(size))
        except (InvalidOperation, ValueError, OverflowError) as exc:
            raise SettingsError("invalid file size") from exc

    def _act(self, fields: dict[str, str], actor: str) -> str:
        key = fields["key"]
        try:
            revision = int(fields["revision"])
        except (ValueError, TypeError) as exc:
            raise SettingsError("invalid settings revision") from exc
        if fields["action"] == "save":
            value = self._normalize_value(fields)
            new_revision = self._store.update(
                {key: value}, actor=actor, expected_revision=revision,
                reviewed=fields.get("review") == "yes",
            )
            return f"Saved {key} at revision {new_revision}. Hot settings apply on the next operation; others require a restart."
        if fields["action"] == "reset" and fields.get("confirm") == "yes":
            new_revision = self._store.reset(
                [key], actor=actor, expected_revision=revision,
            )
            return f"Restored inherited configuration for {key} at revision {new_revision}."
        raise SettingsError("unknown or unconfirmed administrative action")

    def _status(self) -> str:
        if self._file_status is None:
            return ""
        try:
            status = self._file_status()
            if not isinstance(status, dict) or not status.get("ok"):
                return ""
            used = int(status.get("logical_bytes", 0))
            reserved = int(status.get("reserved_bytes", 0))
            total = int(status.get("max_total_bytes", 0))
            available = int(status.get("available_bytes", 0))
            eff = int(status.get("effective_max_file_bytes", 0))
            max_per_file = int(status.get("max_bytes_per_file", 0))
            slots = int(status.get("available_file_slots", 0))
            physical = status.get("filesystem_free_bytes")
            physical_note = (
                ' · Physical free: ' + _e(_format_bytes(int(physical)))
                if isinstance(physical, int) and physical >= 0
                else ' · Physical free: unavailable'
            )
            pct = min(100, max(0, round((used + reserved) * 100 / max(1, total))))
            return (
                '<section><h2>File Store capacity</h2>'
                '<p>Configured total: <strong>' + _e(_format_bytes(total)) + '</strong> · '
                'Logical used: ' + _e(_format_bytes(used)) + ' · '
                'Reserved uploads: ' + _e(_format_bytes(reserved)) + ' · '
                'Available (logical): ' + _e(_format_bytes(available))
                + physical_note + '</p>'
                '<progress max="100" value="' + str(pct) + '"></progress>'
                '<p>Configured per-file maximum: <strong>' + _e(_format_bytes(max_per_file))
                + '</strong> · Available file slots: <strong>' + str(slots) + '</strong></p>'
                '<p>Effective next-file limit: <strong>' + _e(_format_bytes(eff))
                + '</strong> (minimum of configured, logical, physical and file-count limits)</p>'
                + ('<p><a href="/admin/v10/files">Upload a file securely</a></p>'
                   if self._show_file_upload else '')
                + '</section>'
            )
        except Exception:
            return '<p>File Store diagnostics unavailable.</p>'

    def _body(self, auth: AuthenticatedCoreAdmin, message: str) -> str:
        state = self._store.catalog()
        csrf = self._csrf(auth)
        rev = str(state["revision"])
        groups: dict[str, list[str]] = {}
        for row in state["settings"]:
            key = row["key"]
            group = row["group"]
            origin = row["source"]
            mode = row["mode"]
            editable = row["editable"]
            value = row["value"]
            shown = "•••••• (write-only / managed elsewhere)" if value is None else str(value)
            if key in _BYTE_KEYS and value and row["valid"]:
                shown = _format_bytes(int(value))
            head = (
                '<div class="setting"><div class="name"><code>' + _e(key) + '</code>'
                '<small>Source: ' + _e(origin) + ' · ' + _e(mode)
                + (' · restart required' if row["restart_required"] else '')
                + (' · invalid inherited value' if not row["valid"] else '')
                + '</small></div>'
            )
            if not editable:
                panel = '<span class="readonly">Managed at deployment / protected: ' + _e(shown) + '</span>'
            else:
                value_string = "" if value is None else str(value)
                unit = "B"
                if key in _BYTE_KEYS and row["valid"] and value_string:
                    for unit_name, multiplier in reversed(tuple(_UNIT_BYTES.items())):
                        if int(value_string) % multiplier == 0:
                            unit = unit_name
                            value_string = str(int(value_string) // multiplier)
                            break
                selector = ""
                if key in _BYTE_KEYS:
                    selector = '<select name="unit">' + "".join(
                        '<option value="' + u + '"' + (' selected' if u == unit else '') + '>' + u + '</option>'
                        for u in _UNIT_BYTES
                    ) + '</select>'
                if row["kind"] == "bool":
                    value_field = '<select name="value">' + "".join(
                        '<option value="' + choice + '"' +
                        (' selected' if choice == value_string else '') + '>' + choice + '</option>'
                        for choice in ("true", "false")
                    ) + '</select>'
                else:
                    value_field = (
                        '<input aria-label="' + _e(key) + '" name="value" required '
                        'value="' + _e(value_string) + '" '
                        'type="' + ('number' if row["kind"] in {"int", "float"} else "text")
                        + '" step="' + ('any' if row["kind"] == "float" or key in _BYTE_KEYS else "1")
                        + '">'
                    )
                common = (
                    '<input type="hidden" name="csrf" value="' + csrf + '">'
                    '<input type="hidden" name="key" value="' + _e(key) + '">'
                    '<input type="hidden" name="revision" value="' + rev + '">'
                )
                confirm = ('<label><input type="checkbox" name="review" value="yes" required>'
                           ' I reviewed the security impact</label>'
                           if row["review_required"] else "")
                panel = (
                    '<form method="post" action="' + _PATH + '">' + common
                    + '<input type="hidden" name="action" value="save">'
                    + value_field + selector + confirm
                    + '<button type="submit">Save settings</button></form>'
                    '<form method="post" action="' + _PATH + '">' + common
                    + '<input type="hidden" name="action" value="reset">'
                    '<label><input type="checkbox" name="confirm" value="yes" required>'
                    ' Confirm restore inherited value</label>'
                    '<button type="submit" class="secondary">Restore default / environment</button></form>'
                )
            groups.setdefault(group, []).append(head + panel + '</div>')
        sections = "".join(
            '<details' + (' open' if group == "File Store" else '') + '><summary>'
            + _e(group) + ' (' + str(len(items)) + ')</summary>'
            + "".join(items) + '</details>'
            for group, items in groups.items()
        )
        note = '<p role="status">' + _e(message) + '</p>' if message else ""
        return (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Postmaster v10 System Settings</title>'
            '<style>body{font:14px/1.5 system-ui;background:#f4f6fa;color:#17233a;margin:0}'
            'main{max-width:1100px;margin:0 auto;padding:24px}'
            'header{background:#173256;color:white;padding:22px;border-radius:12px}'
            'h1{margin:0;font-size:23px}p{line-height:1.55}'
            'section,details{margin-top:16px;background:white;border:1px solid #d5deea;border-radius:12px;padding:18px}'
            'summary{font-size:17px;font-weight:650;cursor:pointer}'
            '.setting{padding:14px 0;border-bottom:1px solid #e6eaf0;display:grid;grid-template-columns:270px 1fr;gap:6px 12px}'
            '.name{display:grid;align-content:start}small{display:block;color:#60718a;font-size:11px}'
            'form{display:flex;flex-wrap:wrap;align-items:center;gap:8px}input,select{padding:7px;max-width:250px}'
            'button{background:#255f9b;color:#fff;border:0;border-radius:6px;padding:9px;cursor:pointer}'
            '.secondary{background:#5b6472}.readonly{color:#56667c;overflow-wrap:anywhere}'
            'progress{width:100%;height:13px}label{font-size:12px}'
            '@media(max-width:650px){main{padding:9px}.setting{grid-template-columns:1fr}}</style>'
            '</head><body><main><header><h1>System Settings — Postmaster v10</h1>'
            '<p>Project group: ' + _e(auth.caller.tenant_id)
            + ' · Administrator: ' + _e(auth.caller.principal_id) + '</p></header>'
            + note + self._status()
            + '<p>Defaults → Docker/Portainer environment → saved administrative overrides. '
            'Hot settings take effect without restarting; other settings are staged until restart. '
            'Bootstrap and secrets remain protected and cannot be changed here.</p>'
            '<p>Configuration revision: ' + rev + '</p>'
            + sections + '</main></body></html>'
        )

    def __call__(self, environ: Mapping, start_response: Callable) -> list[bytes]:
        identity = self._identity(environ)
        if not isinstance(identity, AuthenticatedCoreAdmin):
            raise CoreSettingsAccessDenied("trusted Core identity unavailable")
        # Same exact original admin allowlist and durable Core session as WIT
        # approvals. A verified but non-admin resource owner is insufficient.
        with self._flow._authenticated(identity.caller, identity.session_id):
            method = environ.get("REQUEST_METHOD")
            if environ.get("PATH_INFO") != _PATH or method not in ("GET", "POST"):
                raise CoreSettingsAccessDenied("unsupported administrator settings route")
            message = ""
            if method == "POST":
                fields = self._read_post(environ, identity)
                try:
                    message = self._act(fields, identity.caller.principal_id)
                except SettingsError as exc:
                    message = "Settings not changed: " + str(exc)
            output = self._body(identity, message).encode("utf-8")
        start_response("200 OK", [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Cache-Control", "no-store, private, max-age=0"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Content-Security-Policy",
             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
            ("Content-Length", str(len(output))),
        ])
        return [output]


__all__ = ["CoreSystemSettingsWSGI", "CoreSettingsAccessDenied"]
