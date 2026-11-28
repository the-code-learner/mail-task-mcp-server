"""Public, intentionally stateless synthetic Access audit probe for /t/c/*.

This endpoint has a reserved fixed path, no dynamic token, no analytics/DB
lookup and no link/file destination. A 204 with the fixed marker proves only
that this request reached this Postmaster HTTP handler. It is not a tracked
click, file handoff, recipient open or a generic authentication certificate.
"""
from __future__ import annotations

from typing import Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Mount, Route

PUBLIC_AUDIT_PATH = "/t/c/__postmaster_access_audit_v1__"
PUBLIC_AUDIT_MARKER = "tc-v1"


async def synthetic_public_link_probe(request: Request) -> Response:
    # No analytics_store, link_store, FileStore, recipient, account, scheduler
    # or logging calls. The reverse proxy/ASGI access log can still record GETs.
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


def install_public_link_audit_probe(app: Any) -> None:
    """Insert the static probe *before* every generic /t/c/{token} handler.

    All existing tracking and file routes remain unchanged. The chosen
    __postmaster_access_audit_v1__ value is outside the randomized token
    prefixes emitted by actual tracking stores; the route is never sent as an
    email campaign or included in click/open metrics.
    """
    routes = app.router.routes
    if any(isinstance(route, Route) and route.path == PUBLIC_AUDIT_PATH for route in routes):
        return
    insert_at = next(
        (
            idx for idx, route in enumerate(routes)
            if isinstance(route, Route) and route.path == "/t/c/{token}"
        ),
        next((idx for idx, route in enumerate(routes) if isinstance(route, Mount)), len(routes)),
    )
    routes.insert(
        insert_at,
        Route(PUBLIC_AUDIT_PATH, synthetic_public_link_probe, methods=["GET", "HEAD"]),
    )


__all__ = [
    "PUBLIC_AUDIT_PATH", "PUBLIC_AUDIT_MARKER",
    "synthetic_public_link_probe", "install_public_link_audit_probe",
]
