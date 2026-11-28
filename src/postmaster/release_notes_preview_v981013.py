"""Small, escaped GitHub Release changelog excerpt for update confirmations.

Fetch ONLY the validated target release from the configured GitHub repository.
The authenticated version-change preview already verifies the exact target;
this helper never selects versions, installs, or authorizes execution.
The optional network lookup runs off the ASGI event loop and fails soft.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import threading
import time
import urllib.request
from typing import Any
from urllib.parse import quote

from . import release_channels_v986 as channels

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_CACHE_LOCK = threading.RLock()
_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_SUCCESS_TTL = 600
_FAILURE_TTL = 45
_BODY_LIMIT = 180_000
_PREVIEW_ITEMS = 3
_PREVIEW_CHARS = 205


def _trim(value: str, limit: int) -> str:
    value = re.sub(r"\s+", " ", value).strip()
    if len(value) <= limit:
        return value
    cut = value[: limit - 1].rsplit(" ", 1)[0].rstrip()
    return (cut or value[: limit - 1]) + "…"


def _plain_markdown(value: str) -> str:
    """Treat release text as untrusted plain text, never HTML markup."""
    text = re.sub(r"!?\[([^\]]{1,300})\]\([^)]+\)", r"\1", value)
    text = re.sub(r"</?[^>]{0,250}>", "", text)
    text = text.replace("**", "").replace("__", "").replace("~~", "")
    text = text.replace(chr(96), "")
    return re.sub(r"\s+", " ", text).strip()


def _summarize(body: str) -> tuple[str, list[str]]:
    title = ""
    bullets: list[str] = []
    for line in body.splitlines()[:220]:
        line = line.strip()
        if not line or line.startswith(chr(96) * 3) or line.startswith("~~~"):
            continue
        if line.startswith("### ") and not title:
            title = _trim(_plain_markdown(line[4:]), 105)
            continue
        if line.startswith(("- ", "* ")):
            item = _trim(_plain_markdown(line[2:]), _PREVIEW_CHARS)
            if item:
                bullets.append(item)
                if len(bullets) >= _PREVIEW_ITEMS:
                    break
    return title, bullets


def _fetch_release_notes(repo: str, tag: str) -> dict[str, Any]:
    """Fetch a single published GitHub Release (bounded data, fixed API host)."""
    url = f"https://github.com/{repo}/releases/tag/{tag}"
    fallback: dict[str, Any] = {
        "available": False,
        "title": "",
        "bullets": [],
        "url": url,
        "tag": tag,
    }
    try:
        req = urllib.request.Request(
            "https://api.github.com/repos/" + repo + "/releases/tags/" +
            quote(tag, safe=""),
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "Postmaster-MCP-WebGUI-release-notes",
            },
        )
        with urllib.request.urlopen(req, timeout=3) as response:
            raw = response.read(_BODY_LIMIT + 1)
        if len(raw) > _BODY_LIMIT:
            return fallback
        obj = json.loads(raw)
        if not isinstance(obj, dict) or obj.get("draft") is True:
            return fallback
        if obj.get("tag_name") != tag:
            return fallback
        parsed = channels.parse_release_tag(tag)
        if not parsed or (obj.get("prerelease") is True) != (parsed[1] == "beta"):
            return fallback
        heading, bullets = _summarize(str(obj.get("body") or "")[:_BODY_LIMIT])
        return {
            **fallback,
            "available": bool(heading or bullets),
            "title": heading,
            "bullets": bullets,
        }
    except (OSError, ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return fallback


def _cached_release_notes(tag: str) -> dict[str, Any]:
    """Only canonical SemVer tags in the fixed GitHub API can be fetched."""
    try:
        canonical = channels.canonical_tag(tag)
    except ValueError:
        return {"available": False, "title": "", "bullets": [], "url": "", "tag": ""}
    repo = os.getenv("POSTMASTER_REPO", "the-code-learner/mail-task-mcp-server").strip()
    if not _REPO_RE.fullmatch(repo):
        return {"available": False, "title": "", "bullets": [], "url": "", "tag": canonical}
    key = (repo, canonical)
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached and now - cached[0] < (
            _SUCCESS_TTL if cached[1]["available"] else _FAILURE_TTL
        ):
            return dict(cached[1])
    result = _fetch_release_notes(repo, canonical)
    with _CACHE_LOCK:
        if len(_CACHE) >= 100:
            _CACHE.clear()
        _CACHE[key] = (time.monotonic(), result)
    return dict(result)


async def release_notes_for_preview(tag: str) -> dict[str, Any]:
    """Never block the ASGI event loop on GitHub or affect the approval gate."""
    return await asyncio.to_thread(_cached_release_notes, tag)


__all__ = ["release_notes_for_preview", "_summarize", "_cached_release_notes"]
