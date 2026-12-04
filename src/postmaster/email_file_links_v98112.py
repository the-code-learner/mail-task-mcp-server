"""Compose one email-native Stored File link from MCP file_id and optional text.

The returned HTML retains a private postmaster-file: reference until the
per-recipient send pipeline creates its fresh tracked URL. No HTTP request,
token or public link is generated at composition time.
"""
from __future__ import annotations

from html import escape

from .mail_extensions import _plain_to_html
from .stored_file_delivery import _stored_file_id_from_href, StoredFileMailError

# Sent only by our tool wrappers. Replaced with each recipient's actual URL
# after the Stored File tracked link is created.
AUTO_URL_LABEL = "__POSTMASTER_FILE_LINK_URL_V98112__"


def append_email_file_link(
    body: str,
    body_html: str | None,
    *,
    file_id: str | None = None,
    link_text: str | None = None,
) -> str | None:
    if file_id is None:
        if link_text is not None:
            raise StoredFileMailError("link_text_requires_file_id")
        return body_html
    value = str(file_id).strip()
    if not value:
        raise StoredFileMailError("invalid_stored_file_reference")
    validated = _stored_file_id_from_href("postmaster-file:" + value)
    if validated is None:
        raise StoredFileMailError("invalid_stored_file_reference")
    # Keep the plain body as proper HTML when callers specify only body.
    html = body_html if body_html is not None else _plain_to_html(body or "")
    text = str(link_text or "").strip() if link_text is not None else ""
    label = escape(text) if text else AUTO_URL_LABEL
    anchor = '<a href="postmaster-file:' + escape(validated, quote=True) + '">' + label + "</a>"
    return html + "<p>" + anchor + "</p>"


def reveal_generated_file_url_labels(
    html: str,
    urls: list[str],
) -> str:
    """Replace only the exact, already-instrumented anchor generated above.

    Each url is a fresh per-delivery link. Never output a generic tracking
    URL or original Stored File file_id when no link_text was supplied.
    """
    for url in urls:
        tag = '<a href="' + escape(url, quote=True) + '">' + AUTO_URL_LABEL + "</a>"
        html = html.replace(tag, '<a href="' + escape(url, quote=True) + '">' + escape(url) + "</a>", 1)
    return html
