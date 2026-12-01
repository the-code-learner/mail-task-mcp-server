from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse
from typing import Any

from .inbound_inspection_rules import (
    REDIRECT_PARAMETER_NAMES,
    is_tracking_parameter,
    tracker_host_hint,
    tracker_path_hint,
)


def safe_urlparse(value: str):
    """Parse untrusted message text without letting malformed authorities abort reading."""
    try:
        parsed = urlparse(value)
        if parsed.scheme.casefold() in {"http", "https"}:
            if not parsed.hostname:
                return None
            # Accessing port also validates invalid/non-numeric/out-of-range ports.
            _ = parsed.port
        return parsed
    except (ValueError, UnicodeError):
        return None


def _visible_host(value: str) -> str:
    """Only treat explicit URLs or plausible bare hosts as visible destinations."""
    visible = value.strip()
    if not visible:
        return ""
    if "://" in visible:
        probe = visible
    elif re.fullmatch(r"(?i)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}", visible):
        if visible.rsplit(".", 1)[-1].casefold() in {
            "png", "jpg", "jpeg", "gif", "webp", "svg", "pdf", "doc", "docx",
            "xls", "xlsx", "ppt", "pptx", "zip", "txt", "csv", "eml",
        }:
            return ""
        probe = "https://" + visible
    elif visible.startswith("[") and visible.endswith("]"):
        probe = "https://" + visible
    else:
        return ""
    parsed = safe_urlparse(probe)
    return (parsed.hostname or "").casefold() if parsed else ""


def _candidate_redirect(value: str) -> str:
    candidate = unquote(value or "").strip()
    parsed = safe_urlparse(candidate)
    return candidate if parsed and parsed.scheme.casefold() in {"http", "https"} and parsed.netloc else ""


def inspect_url(url: str, *, visible_text: str = "", _depth: int = 0) -> dict[str, Any]:
    raw = (url or "").strip()
    parsed = safe_urlparse(raw)
    if parsed is None:
        return {
            "original_url": raw, "scheme": "", "host": "", "path": "",
            "query_parameter_count": 0, "tracking_parameters": [],
            "has_tracking_parameters": False, "redirector": False,
            "redirect_parameter": "", "redirect_target": "", "tracker_hint": False,
            "canonical_destination": "", "visible_text": (visible_text or "").strip(),
            "visible_host": "", "anchor_href_mismatch": False, "invalid_url": True,
        }
    scheme = parsed.scheme.casefold()
    host = (parsed.hostname or "").casefold()
    query = parse_qsl(parsed.query, keep_blank_values=True)
    tracking = sorted({name for name, _ in query if is_tracking_parameter(name)})
    redirect_target = ""
    redirect_parameter = ""
    for name, value in query:
        if name.casefold() in REDIRECT_PARAMETER_NAMES:
            target = _candidate_redirect(value)
            if target:
                redirect_target = target
                redirect_parameter = name
                break

    clean_query = [(name, value) for name, value in query if not is_tracking_parameter(name)]
    canonical = urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            urlencode(clean_query, doseq=True),
            "",
        )
    ) if scheme in {"http", "https"} else raw
    if redirect_target and _depth < 8 and redirect_target != raw:
        target_clean = inspect_url(redirect_target, _depth=_depth + 1)
        canonical = str(target_clean.get("canonical_destination") or redirect_target)

    visible = (visible_text or "").strip()
    visible_host = _visible_host(visible)
    mismatch = bool(visible_host and host and visible_host != host and not visible_host.endswith("." + host) and not host.endswith("." + visible_host))

    return {
        "original_url": raw,
        "scheme": scheme,
        "host": host,
        "path": parsed.path or "",
        "query_parameter_count": len(query),
        "tracking_parameters": tracking,
        "has_tracking_parameters": bool(tracking),
        "redirector": bool(redirect_target),
        "redirect_parameter": redirect_parameter,
        "redirect_target": redirect_target,
        "tracker_hint": bool(tracker_host_hint(host) or tracker_path_hint(parsed.path or "")),
        "canonical_destination": canonical,
        "visible_text": visible,
        "visible_host": visible_host,
        "anchor_href_mismatch": mismatch,
    }
