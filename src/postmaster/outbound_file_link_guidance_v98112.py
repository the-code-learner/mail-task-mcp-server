"""Actionable, non-secret MCP preflight for generic Stored File URLs in email.

The email-native mechanism is an anchor with href="postmaster-file:<FILE_ID>".
Generic /t/c/glnk_* capabilities are NOT interchangeable with it. This module
only queries existing local persistence and never fetches a URL or sends mail.
"""
from __future__ import annotations

import re
from html import unescape
from typing import Any
from urllib.parse import urlsplit

from .email_analytics import _safe_base_url

_GENERIC_URL = re.compile(
    r"""(?i)(?:https?://[^\s<>"']+|(?<![\w/])/t/c/glnk_[a-z0-9_-]+)"""
)
_TOKEN = re.compile(r"glnk_[a-zA-Z0-9_-]+", re.ASCII)


def _token_from_candidate(raw: str, public_base: str) -> str:
    try:
        parts = urlsplit(unescape(raw))
        if parts.scheme or parts.netloc:
            base = urlsplit(public_base)
            if (parts.scheme.casefold(), parts.netloc.casefold()) != (
                base.scheme.casefold(), base.netloc.casefold()
            ):
                return ""
        elif not raw.startswith("/t/c/"):
            return ""
        path = parts.path
        if not path.startswith("/t/c/"):
            return ""
        token = path[len("/t/c/"):]
        return token if _TOKEN.fullmatch(token) else ""
    except ValueError:
        return ""


def _native_file_link_error() -> dict[str, Any]:
    """Never include a real token, file ID, recipient or absolute destination."""
    return {
        "ok": False,
        "error_code": "generic_tracked_file_link_in_email",
        "error": (
            "A create_tracked_file_link URL is a generic tracked Stored File capability, "
            "not an email-native per-delivery Stored File link."
        ),
        "correction_hint": (
            "Use the ORIGINAL Stored File file_id returned by save_uploaded_file "
            "(not the generic tracked link ID or token). Set the MCP body_html parameter "
            "to an HTML anchor with href=\"postmaster-file:<FILE_ID>\", e.g. "
            "<a href=\"postmaster-file:<FILE_ID>\">Download document</a>. "
            "Remove the generic /t/c/glnk_ URL from body, body_html and body_amp. "
            "Do not work around this error by moving the generic URL into plain-text body "
            "or by disabling link/open tracking. If effective tracking is OFF, the normal "
            "fresh explicit user approval is still required."
        ),
        "example": {
            "body": "The document download link is in the HTML version of this email.",
            "body_html": '<p>Document: <a href="postmaster-file:<FILE_ID>">Download document</a></p>',
        },
        "applicable_tools": [
            "send_email", "reply_email", "follow_up_email",
            "create_draft", "create_reply_draft", "create_follow_up_draft",
        ],
        "expected_success": {
            "stored_file_download_links": True,
            "deliveries_links": "Per-recipient tracking_links entries with target_type=stored_file",
            "recording": "Actual HTTP requests on each per-delivery download URL are counted normally",
        },
        "email_sent": False,
        "draft_created": False,
    }


def preflight_generic_file_links(
    store: Any,
    *,
    body: str = "",
    body_html: str | None = None,
    body_amp: str | None = None,
    public_base: str | None = None,
) -> dict[str, Any] | None:
    """Reject known generic *file* links before approval, scheduling or SMTP.

    Unknown token-like values are rejected generically (no resource existence
    oracle); valid generic URL targets and off-origin links are not mistaken
    for Stored File references.
    """
    sources = (str(body or ""), str(body_html or ""), str(body_amp or ""))
    if not any("/t/c/glnk_" in x.casefold() for x in sources):
        return None
    if public_base is None:
        try:
            public_base = _safe_base_url()
        except Exception:
            # Base URL is not ready; relative references are still recognizable.
            public_base = ""
    seen: set[str] = set()
    for source in sources:
        for match in _GENERIC_URL.finditer(source):
            token = _token_from_candidate(match.group(0), public_base)
            if not token or token in seen:
                continue
            seen.add(token)
            try:
                link = store.get_by_token(token)
            except Exception:
                return {
                    "ok": False,
                    "error_code": "unresolved_generic_tracking_link_in_email",
                    "error": "An unresolved Postmaster generic tracking-link artifact is present in the email.",
                    "correction_hint": (
                        "Remove the unresolved /t/c/glnk_ reference. For an intended "
                        "email-native Stored File download, use the original file_id with "
                        'body_html: <a href="postmaster-file:<FILE_ID>">Download document</a>. '
                        "Do not switch to plain-text body to bypass validation."
                    ),
                    "email_sent": False,
                    "draft_created": False,
                }
            if str(link.get("target_type") or "url") == "stored_file":
                return _native_file_link_error()
    return None


__all__ = ["preflight_generic_file_links"]
