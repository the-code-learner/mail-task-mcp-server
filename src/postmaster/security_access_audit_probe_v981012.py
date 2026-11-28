"""Installation-specific anonymous Access audit capability for the existing /t/c/{token}.

A 256-bit random token is generated ON THE INSTALLATION and stored in its
persistent private data volume, never in source code, repository or YAML.
An exact match is intercepted before existing tracking handlers. All other
tokens continue through the unmodified legacy endpoint.

Do not expose the token in global JavaScript, logs, status or downloadable
audit reports. Only the authorized Settings fragment may contain the URL.
This synthetic capability never records a click, opens or serves a file.
"""
from __future__ import annotations

import inspect
import os
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Any, Callable

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

PUBLIC_AUDIT_MARKER = "tc-v1"
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_installed_probe_path = ""


def _private_token_file() -> Path:
    """Reuse the same persistent private volume as the account analytics DB."""
    return Path(os.getenv("EMAIL_ANALYTICS_DB_PATH", "/data/email_analytics.db")).parent / "postmaster-access-audit.secret"


def _read_private_token(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or meta.st_nlink != 1 or meta.st_mode & 0o077):
            raise PermissionError("Access audit token file must be private and regular")
        raw = os.read(fd, 128)
    finally:
        os.close(fd)
    value = raw.decode("ascii").strip()
    if not _TOKEN_RE.fullmatch(value):
        raise ValueError("Invalid or incomplete Access audit token file")
    return value


def _load_or_create_private_token(path: Path | None = None) -> str:
    """Atomically generate/restore one private token; no source/environment secret.

    Shares its parent volume with the existing persistent analytics store.
    Creation is atomic and owner-only. Never follow a symlink or accept
    accidentally world-readable/replaced credentials.
    """
    filename = path or _private_token_file()
    candidate = secrets.token_urlsafe(32)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        fd = os.open(filename, flags, 0o600)
    except FileExistsError:
        fd = None
    else:
        created = True
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, candidate.encode("ascii") + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)

    if not created:
        # In multi-process startup, another worker may have created the file
        # but not yet flushed its content. Retry briefly, never regenerate.
        for attempt in range(8):
            try:
                return _read_private_token(filename)
            except ValueError:
                if attempt == 7:
                    raise
                time.sleep(0.025)
        raise RuntimeError("Access audit token unavailable")
    return _read_private_token(filename)


def get_synthetic_probe_path() -> str:
    """Private session-render helper; empty if the probe was not installed."""
    return _installed_probe_path


async def synthetic_public_link_probe(request: Request) -> Response:
    """No analytics, file store, campaigns, redirects or identity lookups."""
    return Response(
        status_code=204,
        headers={
            "X-Postmaster-Audit-Probe": PUBLIC_AUDIT_MARKER,
            "Cache-Control": "no-store, max-age=0",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
    )


def install_public_link_audit_probe(app: Any, *, token_file: Path | None = None) -> None:
    """Wrap the existing /t/c/{token} route without adding public route names."""
    global _installed_probe_path
    if getattr(app.state, "_postmaster_access_audit_installed", False):
        return
    token = _load_or_create_private_token(token_file)
    routes = app.router.routes
    for index, route in enumerate(routes):
        if not isinstance(route, Route) or route.path != "/t/c/{token}":
            continue
        old_handler = route.endpoint

        async def audit_or_tracked_link(request: Request, _prior=old_handler):
            received = str(request.path_params.get("token") or "")
            if len(received) == len(token) and received.isascii() and secrets.compare_digest(received, token):
                return await synthetic_public_link_probe(request)
            existing = _prior(request)
            return await existing if inspect.isawaitable(existing) else existing

        routes[index] = Route(
            "/t/c/{token}", audit_or_tracked_link,
            methods=sorted(route.methods or {"GET"}),
            name=route.name,
        )
        # This variable is not stored in a public route table, global HTML
        # shell, status endpoint or the repository. Settings is Access-protected.
        _installed_probe_path = "/t/c/" + token
        app.state._postmaster_access_audit_installed = True
        return
    raise RuntimeError("Existing /t/c/{token} route is required for the Access audit")


__all__ = [
    "PUBLIC_AUDIT_MARKER", "_load_or_create_private_token",
    "get_synthetic_probe_path", "synthetic_public_link_probe",
    "install_public_link_audit_probe",
]
