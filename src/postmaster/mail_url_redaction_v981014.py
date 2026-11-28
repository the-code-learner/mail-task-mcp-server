"""Prevent passive readers and URL-scanning extensions seeing raw bearer URLs.

Redaction happens BEFORE untrusted email content reaches an authenticated
WebGUI HTML fragment, including escaped diagnostics and cache snippets.
The actual MIME/URL inventory remains unchanged for explicit, authorized
on-demand inspection. No DNS, HTTP, tracking click, or file fetch occurs.
"""
from __future__ import annotations

import re
from html import escape
from html.parser import HTMLParser

URL_HIDDEN = "[URL hidden — reveal explicitly]"
_URL = re.compile(
    r"(?i)(?:\b(?:https?|ftps?)://|(?<![\w@])www\.|"
    r"(?<![\w])/t/(?:c|i|o|a)/)[^\s<>'\"()]*"
)


def hide_url_text(value: str) -> str:
    """Mask absolute, common schemeless, and relative tracked URLs as text."""
    return _URL.sub(URL_HIDDEN, str(value or ""))


class _SafeHtmlURLMask(HTMLParser):
    """Accept ONLY already-sanitized Safe Email HTML, never raw email HTML."""
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # Rebuild escaped attributes. safe_email_html() already disallows
        # active tags, remote assets, event handlers, and navigable href.
        attr = "".join(
            ' ' + escape(k, quote=True) + '="' +
            escape(hide_url_text(v or ""), quote=True) + '"'
            for k, v in attrs
        )
        self.parts.append("<" + tag + attr + ">")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        self.parts.append("</" + tag + ">")

    def handle_data(self, data: str) -> None:
        self.parts.append(escape(hide_url_text(data), quote=False))

    def handle_entityref(self, name: str) -> None:
        self.parts.append("&" + name + ";")

    def handle_charref(self, name: str) -> None:
        self.parts.append("&#" + name + ";")

    def handle_comment(self, value: str) -> None:
        return


def hide_urls_in_safe_html(sanitized_html: str) -> str:
    """Redact *visible text*, including attribute titles, without breaking tags."""
    parser = _SafeHtmlURLMask()
    try:
        parser.feed(sanitized_html or "")
        parser.close()
    except Exception:
        # Fail closed: never serve unmodified HTML containing opaque tokens.
        return escape(hide_url_text(re.sub(r"<[^>]*>", "", sanitized_html or "")))
    return "".join(parser.parts)


__all__ = ["URL_HIDDEN", "hide_url_text", "hide_urls_in_safe_html"]
